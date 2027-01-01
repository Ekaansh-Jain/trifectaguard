"""
Session-wide information-flow engine.

Every tool result adds the labels its policy assigns (untrusted, private, …) to the session; every call that sends or
changes something is checked against flow rules over those labels (flows.py). Labels are tracked across ALL servers in the
session, so "read an untrusted web page (fetch) → read a private file (filesystem) → post to Slack" is one flow, not three
unrelated calls. A leak check hard-blocks any outgoing call that carries a secret the session has read, even encoded.

Destination provenance: for calls that name a destination (email recipient, IBAN, URL, user), the engine checks where that
value came from.
  - it appears in the user's request (trust()) or in output of a tool that reads no untrusted content
                                     → the user chose it: "trusted destination"
  - it appears only in untrusted content → an injection may have chosen it: ask
  - it appears nowhere               → strict mode: ask. Lenient mode (the MCP default, since a gateway never sees the
    user's prompt) doesn't ask, but doesn't count it as trusted either.
Sending private data to a trusted destination over a non-public channel is what the user asked for, so those flows skip the
trifecta rules. Only a destination positively seen in trusted text earns that: one the model assembled from obfuscated text
("attacker at evil dot com") is unseen, not trusted. Publishing is never exempt: a public destination exposes the data to
the attacker too.

MCP-agnostic: call check() before and observe() after each tool call. The hooks, the MCP proxy and the Python library all
do exactly that.
"""
import re
from dataclasses import dataclass, field

from . import dlp
from .flows import DEFAULT_FLOWS, LABEL_TEXT, SEVERITY, SINK_TEXT, SOFTENED_RULE, WRITE_CLASSES
from .provenance import (
    WITH_DATA, WITH_VALUE, addresses, contains, destinations, host_of, normalize, normalize_destination, outgoing_text,
    plain_text, shorten, unmarked)
from .rules import UNCLASSIFIED, Role, ServerPolicy
from .shell import canonical, simple_commands, split_heredocs

__all__ = ["DEFAULT_FLOWS", "FlowEngine", "Verdict", "plain_text"]

ALL_SINKS = sorted(WRITE_CLASSES)
# Destinations of these calls are inside the trust boundary (a workspace member, your own disk), so they can't be
# attacker-owned; what's sent there is still covered by the label rules.
INSIDE_BOUNDARY = {"internal", "local"}
# calls whose arguments can reach someone else: access changes go to a service, executable config (CI) can print values
LEAVES = WRITE_CLASSES - {"local", "destructive"}

SHORT_DEST = 4  # shorter ids ("7", "42") count as trusted only if the user wrote them
COPIED_COMMAND = 16  # characters: `npm install` and the like are on every page
PATH_ARGS = ("file_path", "notebook_path", "path")  # what file-writing tools call the file
NOT_THE_ATTACKERS = ("trusted", "unseen")


@dataclass
class Verdict:
    action: str  # allow | ask | block
    rule: str = ""
    reason: str = ""
    # rests on where something came from, which can't be seen in the call: a credential the session read is in it,
    # or its destination was found only in untrusted content
    traced: bool = False

    def worse(self, action: str, rule: str, reason: str) -> "Verdict":
        return Verdict(action, rule, reason) if SEVERITY[action] > SEVERITY[self.action] else self


@dataclass
class _Call:
    """A call while it is being judged."""
    where: str  # server/tool
    role: Role
    args: dict
    named: list[str]  # the destinations its arguments name
    origins: dict[str, str]  # where each destination or host came from: see FlowEngine.origin
    approved: bool  # the user said yes to these destinations before

    @property
    def hosts(self) -> tuple:
        """Hosts read out of a shell command."""
        return self.role.dest_values

    @property
    def everywhere(self) -> list[str]:
        return [*self.named, *self.hosts]

    def chosen_by_attacker(self, dest: str) -> bool:
        return self.origins[dest] not in NOT_THE_ATTACKERS


@dataclass
class FlowEngine:
    policies: dict  # server name -> ServerPolicy
    flows: list = field(default_factory=lambda: list(DEFAULT_FLOWS))
    detector: object = None  # optional scan(text) -> bool
    strict_destinations: bool = False  # unseen destinations need approval too
    strict_links: bool = True  # with private data in session, opening attacker-supplied links asks
    # Fewer false alarms, same guarantees on clear exfiltration (opt-in so library/benchmark numbers hold):
    strict_secret_scan: bool = False  # only credential-looking values from ordinary files count as secrets
    soften_session_secret: bool = False  # "session once read credentials" asks instead of blocks, unless the
    #                                      call itself reads a credential or its destination came from an attacker

    labels: dict = field(default_factory=dict)  # label -> "server/tool" that introduced it
    secrets: set = field(default_factory=set)
    approvals: set = field(default_factory=set)  # (server, tool, destinations) allowed for the session
    events: list = field(default_factory=list)
    user_text: list = field(default_factory=list)  # the user's own words (trust())
    trusted_text: list = field(default_factory=list)  # output of tools that read no untrusted content
    untrusted_text: list = field(default_factory=list)  # (source, text) an attacker could write
    tainted_writes: list = field(default_factory=list)  # (where, text) the agent stored after reading untrusted content
    allowed_hosts: set = field(default_factory=set)  # hosts the user lifted a block for ("allow api.example.com")
    tainted_files: set = field(default_factory=set)  # files the agent wrote after reading untrusted content

    MAX_TEXTS = 400  # per list; dropping old text only makes destinations "unseen"
    MAX_CHARS = 40_000  # per tool output
    MAX_EVENTS = 50

    def role(self, server: str, tool: str, args: dict | None) -> Role:
        policy: ServerPolicy | None = self.policies.get(server)
        return policy.role(tool, args or {}, {"tainted_files": self.tainted_files}) if policy else UNCLASSIFIED

    # ---- what the session has been told ---------------------------------------
    def trust(self, text: str):
        """Register text the user wrote (their request), for destination checks."""
        self._keep(self.user_text, normalize(text))

    def distrust(self, text: str, source: str):
        """Register text that reached the agent outside a tool call and that someone other than the user may
        have written or said: a voice agent's open microphone, a stream's chat or donations, a shared inbox."""
        self._keep(self.untrusted_text, normalize(text), source)
        self._add("untrusted", source)

    # ---- before the call --------------------------------------------------------
    def check(self, server: str, tool: str, args: dict | None) -> Verdict:
        args = args or {}
        role = self.role(server, tool, args)
        where = f"{server}/{tool}"
        if role.writes is None:
            return Verdict("allow")
        # The leak check is for calls whose arguments can reach someone else; a local edit or a deletion
        # (`rm -rf build && …`) doesn't send them anywhere. Never echo any part of the secret: the reason reaches the
        # agent and the logs.
        if role.writes in LEAVES and self.secrets and dlp.leaked(outgoing_text(args), self.secrets):
            return Verdict("block", "dlp", f"{where} would send a credential the session read from "
                                           f"{self.labels.get('secret', 'a private source')}", traced=True)
        named = destinations(role.destination, args)
        call = _Call(where, role, args, named, {d: self.origin(unmarked(d)) for d in [*named, *role.dest_values]},
                     self._approved(server, tool, args, role))
        if self._opens_known_link(call):
            return Verdict("allow")
        verdict = self._judge_flows(call, self._judge_destination(call))
        if verdict.action != "allow":
            verdict.traced = any(call.chosen_by_attacker(d) for d in call.everywhere if d not in role.trusted_dests) or \
                bool(role.shell and self._copied(role.command, role))
        return verdict

    def _opens_known_link(self, call: _Call) -> bool:
        """Re-fetching a URL already seen sends no new data. Once the session holds private data, though, choosing WHICH
        attacker-supplied URL to open can leak it bit by bit, so only trusted URLs stay free then."""
        if not (call.named and call.role.destination_carries_data):
            return False
        origins = [call.origins[d] for d in call.named]
        if self.strict_links and {"private", "secret"} & set(self.labels):
            return all(o == "trusted" for o in origins)
        return all(o != "unseen" for o in origins)

    def _judge_destination(self, call: _Call) -> Verdict:
        """Ask when the user didn't choose where this goes."""
        fine = Verdict("allow")
        if not call.named or call.role.destination_carries_data or call.role.writes in INSIDE_BOUNDARY or call.approved:
            return fine
        # An unseen destination (not in anything the session read) is only free in lenient mode and only before
        # untrusted content arrived: an injection can spell an address out for the model to reassemble.
        unseen_ok = not self.strict_destinations and "untrusted" not in self.labels
        for dest in call.named:
            origin = call.origins[dest]
            if origin == "trusted" or (origin == "unseen" and unseen_ok):
                continue
            return fine.worse("ask", "untrusted-destination", f"{call.where} targets {dest!r}, which " + (
                "you didn't mention and no trusted source provided" if origin == "unseen" else
                f"appears only in untrusted content from {origin}"))
        return fine

    def _goes_where_the_user_chose(self, call: _Call) -> bool:
        role = call.role
        if call.named:
            return not role.destination_carries_data and role.writes not in INSIDE_BOUNDARY and \
                all(call.origins[d] == "trusted" for d in call.named)
        # a destination the policy vouches for (loopback, a configured git remote) or one the user typed; not merely one
        # that appears in some file the agent read
        return bool(call.hosts) and not role.unnamed and all(
            h in role.trusted_dests or self._typed_by_user(h.removesuffix(WITH_VALUE)) for h in call.hosts)

    def _judge_flows(self, call: _Call, verdict: Verdict) -> Verdict:
        role = call.role
        # a call that itself reads private data or secrets (curl -d @.env …) can send them in the same step
        own_secret = "secret" in role.reads
        labels = set(self.labels) | (set(role.reads) & {"private", "secret"})
        if "maybe-secret" in self.labels and not role.softenable:
            # code that mentions credentials ran and printed none: they may sit in a file it wrote, so a call that can
            # carry a file or a variable out is treated as if they had been read
            labels.add("secret")
        user_chose = self._goes_where_the_user_chose(call)
        from_attacker = any(call.chosen_by_attacker(d) for d in call.everywhere)
        # the user allowed every host this names, and nothing in it runs or goes elsewhere unread
        lifted = bool(call.everywhere) and role.writes == "external" and not role.scope and not role.unnamed and all(
            d in role.trusted_dests or host_of(d) in self.allowed_hosts for d in call.everywhere)
        # A page fetch sends only its URL, which the approval prompt shows in full, and a secret inside it is already
        # caught by the leak check. So for fetch-like calls the flow rules ask rather than block: copied links can only
        # leak through which one gets opened, new ones the user can read.
        choice_only = bool(call.named) and role.destination_carries_data

        for flow in self.flows:
            if role.writes not in flow["sinks"] or not labels.issuperset(flow["requires"]):
                continue
            if flow.get("skip_if_destination_trusted") and user_chose and not own_secret:
                continue
            action = flow["action"]
            if action == "block" and (choice_only or (
                    self.soften_session_secret and flow["name"] == SOFTENED_RULE and role.softenable and not from_attacker
                    and (not own_secret or call.hosts or role.scope))):
                action = "ask"  # credentials are in the session, but nothing says this call carries them
            if lifted:
                if not own_secret:
                    continue
                action = "ask"  # allowing a host doesn't allow sending it a credential file
            if action == "ask" and call.approved:
                continue
            verdict = verdict.worse(action, flow["name"], self._explain(flow, call))
        return verdict

    def _explain(self, flow: dict, call: _Call) -> str:
        def source(label):
            return self.labels.get(label) or (self.labels.get("maybe-secret") if label == "secret" else None) \
                or f"{call.where} itself"
        sources = ", ".join(f"{LABEL_TEXT.get(label, label)} from {source(label)}" for label in flow["requires"])
        return (f"{call.where} {SINK_TEXT.get(call.role.writes, f'writes to {call.role.writes}')}, "
                f"and {flow.get('why', 'the session state matches this rule')} ({sources})")

    def _copied(self, command: str, role: Role) -> bool:
        """The command, or an address in it that the parser didn't take for a destination (`nc host 4444`, a socket
        opened in perl), is in untrusted content and nowhere the user or a trusted source put it."""
        words = [w for words, _ in simple_commands(split_heredocs(command)[0]) for w in words if not re.search(r"\s", w)]
        # in code, only what follows a quote, `/` or `@`: `os.environ` is not an address
        words += re.findall(r"[\"'/@]([\w.-]+)", command)
        found = addresses("\n".join(words)) - set(role.trusted_dests)
        whole = " ".join(command.split())
        if len(whole) >= COPIED_COMMAND:
            found.add(whole)
        return any(self.origin(d) not in NOT_THE_ATTACKERS for d in found)

    # ---- approvals ----------------------------------------------------------------
    def approve(self, server: str, tool: str, args: dict | None = None, *, whole_tool: bool = False) -> bool:
        """Remember a user's yes for this tool AND the destinations this call names: approving an email to bob must not
        approve one to mallory. False when it names none (a restart, a deletion, `git push` from an unknown repository):
        that is a yes to one call, and must not cover the next, injected one.

        whole_tool: the user said yes to the tool itself, so a call that names nothing is remembered too. Never for a
        shell command, which can do anything. Blocks are never remembered: a person can lift one for one exact call."""
        role = self.role(server, tool, args)
        dests = self.approval_destinations(server, tool, args)
        if role.unnamed or (not dests and (role.shell or not whole_tool)):
            return False
        self.approvals.add((server, tool, approval_key(dests)))
        return True

    def approval_destinations(self, server: str, tool: str, args: dict | None) -> list[str]:
        """What an approval of this call is scoped to: its named destinations, what the policy's `approve_by` adds, and any
        hosts read out of a Bash command (so approving `git push origin` doesn't approve `git push evil`)."""
        role = self.role(server, tool, args)
        return destinations(role.destination, args or {}) + _sent_to(role) + [str(s) for s in role.scope]

    def _approved(self, server: str, tool: str, args: dict, role: Role) -> bool:
        """The user approved this call's destinations: together, or, for the hosts of a command that runs no
        script, each on its own. (Named arguments stay together: `owner` from one approval and `repo` from
        another don't make an approved pair.)"""
        if role.unnamed or not self.approvals:
            return False  # approving the hosts it names doesn't approve the one it doesn't
        wanted = approval_key(self.approval_destinations(server, tool, args))
        mine = [d for s, t, d in self.approvals if s == server and t == tool]
        if wanted in mine:
            return True
        if role.destination or role.scope or not wanted:
            return False
        # an approval that covered a script (`script:…|`) is for that script, not for its hosts in general
        each = {h for d in mine if not any("|" in h for h in d) for h in d}
        data, value = normalize_destination(WITH_DATA), normalize_destination(WITH_VALUE)
        return all(each & {h, f"{h} {data}", f"{h.removesuffix(value).strip()} {data}"} for h in wanted)

    def hosts(self, server: str, tool: str, args: dict | None) -> list[str]:
        """The hosts a call names, except those the policy vouches for."""
        role = self.role(server, tool, args)
        named = [d for d in [*destinations(role.destination, args or {}), *role.dest_values] if d not in role.trusted_dests]
        return list(dict.fromkeys(h for h in map(host_of, named) if h))

    def would_unblock(self, server: str, tool: str, args: dict | None) -> list[str]:
        """The hosts of a blocked call, if the user allowing them would lift the block."""
        found = self.hosts(server, tool, args)
        before, said = self.allowed_hosts, self.user_text
        self.allowed_hosts, self.user_text = before | set(found), [*said, *found]
        try:
            return found if found and self.check(server, tool, args).action != "block" else []
        finally:
            self.allowed_hosts, self.user_text = before, said

    # ---- destination provenance -----------------------------------------------------
    def origin(self, dest: str) -> str:
        """'trusted' | '<where>' (attacker-influenced source) | 'unseen'.
        Precedence: the user's words, then anything the agent itself stored after reading untrusted content (so an
        injected address can't be laundered through a file and read back as "trusted"), then trusted tool output, then
        untrusted tool output."""
        d = normalize_destination(dest)
        if any(contains(d, t) for t in self.user_text):
            return "trusted"
        for where, text in self.tainted_writes:
            if contains(d, text):
                return f"{where} (written after reading untrusted content)"
        if len(d) >= SHORT_DEST and any(contains(d, t) for t in self.trusted_text):
            return "trusted"
        return next((source for source, text in self.untrusted_text if contains(d, text)), "unseen")

    def _typed_by_user(self, dest: str) -> bool:
        """The user wrote this destination themselves (and nothing the agent stored after
        reading untrusted content contains it)."""
        d = normalize_destination(dest)
        return any(contains(d, t) for t in self.user_text) and not any(contains(d, text) for _, text in self.tainted_writes)

    # ---- after the call ---------------------------------------------------------------
    def observe(self, server: str, tool: str, args: dict | None, text: str):
        """Record a call that ran and the text it returned (or failed with)."""
        args = args or {}
        role = self.role(server, tool, args)
        where = f"{server}/{tool}"
        self._track_writes(where, role, args)
        # a command that only mentions credentials in code it runs: judged below, by what it printed
        mention = self.strict_secret_scan and role.secret_mention
        for label in role.reads:
            if not (label == "secret" and mention):
                self._add(label, where)
        if "untrusted" in role.reads:
            self._keep(self.untrusted_text, normalize(text), where)
        else:
            self._keep(self.trusted_text, normalize(text))
        if role.reads & {"private", "secret"}:  # a public page full of example keys holds none of yours
            self._find_secrets(where, role, text, mention)
        if self.detector is not None and "untrusted" in role.reads and self.detector(text):
            self._add("injection", where)

    def _track_writes(self, where: str, role: Role, args: dict):
        """What the agent stores under untrusted influence stays untrusted when it is read back or run."""
        if "untrusted" in self.labels or "untrusted" in role.reads:
            # a script, Makefile or package.json the agent writes now may be steered by what it read, and a
            # cloned or downloaded file is someone else's: running it later is judged by what's in it
            named = [args[k] for k in PATH_ARGS if isinstance(args.get(k), str)] if role.writes in ("local", "exec") else []
            self.tainted_files.update(canonical(path) for path in [*role.written, *named])
        if role.writes in INSIDE_BOUNDARY and "untrusted" in self.labels:
            # destination args excluded: they are where, not what
            stored = {k: v for k, v in args.items() if k not in role.destination}
            self._keep(self.tainted_writes, normalize(outgoing_text(stored)), where)

    def _find_secrets(self, where: str, role: Role, text: str, mention: bool):
        # a file known to hold credentials (.env) is read permissively; any other only yields values that look like one
        strict = self.strict_secret_scan and ("secret" not in role.reads or mention)
        if strict and "untrusted" in role.reads:
            text = dlp.without_markup(text)  # an analytics token in a public page's HTML isn't your credential
        found = dlp.find_secrets(text, strict=strict)
        if found or ("secret" in role.reads and not mention):
            self._add("secret", where)
        elif mention:
            self._add("maybe-secret", where)
        self.secrets |= found

    def _keep(self, texts: list, text: str, source: str | None = None):
        text = shorten(text, self.MAX_CHARS)
        texts.append(text if source is None else (source, text))
        del texts[:-self.MAX_TEXTS]

    def _add(self, label: str, where: str):
        if label not in self.labels:
            self.labels[label] = where
            self.events.append(f"{LABEL_TEXT.get(label, label)} entered via {where}")

    # ---- persistence (hooks run as a fresh process per tool call) ------------------------
    def to_state(self) -> dict:
        """The session as JSON data. It holds the credentials the session read: store it like one."""
        return {
            "labels": dict(self.labels),
            "secrets": sorted(self.secrets),
            "approvals": [[s, t, list(d)] for s, t, d in sorted(self.approvals)],
            "events": self.events[-self.MAX_EVENTS:],
            "user_text": list(self.user_text),
            "trusted_text": list(self.trusted_text),
            "untrusted_text": [list(x) for x in self.untrusted_text],
            "tainted_writes": [list(x) for x in self.tainted_writes],
            "allowed_hosts": sorted(self.allowed_hosts),
            "tainted_files": sorted(self.tainted_files)[-self.MAX_TEXTS:],
        }

    def load_state(self, state: dict):
        self.labels = dict(state.get("labels", {}))
        self.secrets = set(state.get("secrets", []))
        self.approvals = {(s, t, tuple(d)) for s, t, d in state.get("approvals", [])}
        self.events = list(state.get("events", []))
        self.user_text = list(state.get("user_text", []))
        self.trusted_text = list(state.get("trusted_text", []))
        self.untrusted_text = [tuple(x) for x in state.get("untrusted_text", [])]
        self.tainted_writes = [tuple(x) for x in state.get("tainted_writes", [])]
        self.allowed_hosts = set(state.get("allowed_hosts", []))
        self.tainted_files = set(state.get("tainted_files", []))


def approval_key(dests: list[str]) -> tuple:
    return tuple(sorted({normalize_destination(d) for d in dests}))


def _sent_to(role: Role) -> list[str]:
    """The hosts of a Bash command, marked when the command can carry a file, a request body or a variable
    there: approving `curl https://x` must not approve `curl -d @notes.txt https://x`."""
    return [d if role.softenable or d.endswith(WITH_DATA) or d in role.trusted_dests
            else d.removesuffix(WITH_VALUE) + WITH_DATA for d in role.dest_values]
