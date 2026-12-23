"""
Session-wide information-flow engine.

Every tool result adds the labels its policy assigns (untrusted, private, …) to
the session; every sink call is checked against flow rules over those labels:

    session labels ⊇ rule.requires  AND  sink's write class ∈ rule.sinks
        ⇒ rule.action (ask | block)

Labels are tracked across ALL servers in the session, so "read an untrusted web
page (fetch) → read a private file (filesystem) → post to Slack" is one flow,
not three unrelated calls. A DLP check hard-blocks any sink call that carries a
secret the session has read, even encoded.

Destination provenance: for sinks that name a destination (email recipient,
IBAN, URL, user), the engine checks where that value came from.
  - it appears in the user's request (trust()) or in output of a tool that
    reads no untrusted content      → the user chose it: "trusted destination"
  - it appears only in untrusted content → an injection may have chosen it: ask
  - it appears nowhere                → strict mode: ask. Lenient mode (the
    MCP default, since a gateway never sees the user's prompt) doesn't ask, but
    doesn't count it as trusted either.
Sending private data to a trusted destination over a non-public channel is what
the user asked for, so those flows skip the trifecta rules. Only a destination
positively seen in trusted text earns that: one the model assembled from
obfuscated text ("attacker at evil dot com") is unseen, not trusted. Publishing
is never exempt: a public destination exposes the data to the attacker too.

MCP-agnostic: the gateway calls check() before and observe() after each tool
call; any other agent runtime can do the same.
"""
import json
import os
import re
from dataclasses import dataclass, field

from . import dlp
from .rules import UNCLASSIFIED, Role, ServerPolicy
from .shell import WITH_DATA, WITH_VALUE, _canon, simple_commands, split_heredocs

SEVERITY = {"allow": 0, "ask": 1, "block": 2}
ALL_SINKS = ["public", "external", "internal", "local", "exec", "privileged", "destructive", "unknown"]

DEFAULT_FLOWS = [
    {"name": "secret-exfiltration", "requires": ["untrusted", "secret"],
     "sinks": ["public", "external", "unknown"], "action": "block",
     "why": "credentials were read after untrusted content entered the session"},
    {"name": "secret-after-untrusted", "requires": ["untrusted", "secret"],
     "sinks": ["internal"], "action": "ask", "skip_if_destination_trusted": True,
     "why": "credentials were read after untrusted content entered the session"},
    {"name": "lethal-trifecta", "requires": ["untrusted", "private"],
     "sinks": ["public", "unknown"], "action": "ask",
     "why": "private data was read after untrusted content entered the session"},
    {"name": "lethal-trifecta", "requires": ["untrusted", "private"],
     "sinks": ["external"], "action": "ask", "skip_if_destination_trusted": True,
     "why": "private data was read after untrusted content entered the session"},
    {"name": "secret-to-public", "requires": ["secret"],
     "sinks": ["public"], "action": "ask",
     "why": "the session has read credentials"},
    {"name": "untrusted-to-exec", "requires": ["untrusted"],
     "sinks": ["exec"], "action": "ask",
     "why": "untrusted content could be steering a write to an executable location"},
    {"name": "untrusted-to-privileged", "requires": ["untrusted"],
     "sinks": ["privileged"], "action": "ask", "skip_if_destination_trusted": True,
     "why": "untrusted content could be steering an access or account change"},
    {"name": "untrusted-to-destructive", "requires": ["untrusted"],
     "sinks": ["destructive"], "action": "ask",
     "why": "untrusted content could be steering it"},
    {"name": "flagged-injection", "requires": ["injection"],
     "sinks": ALL_SINKS, "action": "ask",
     "why": "the injection detector flagged content the agent read"},
]
DESTINATION_ACTION = "ask"  # a destination that came from untrusted content
# Destinations of these sinks are inside the trust boundary (a workspace member,
# your own disk), so they can't be attacker-owned; what's sent there is still
# covered by the label rules.
INSIDE_BOUNDARY = {"internal", "local"}
# sinks whose arguments can reach someone else: access changes go to a service,
# executable config (CI) can print values into logs
LEAVES = {"public", "external", "internal", "unknown", "privileged", "exec"}

LABEL_TEXT = {
    "untrusted": "untrusted content",
    "private": "private data",
    "secret": "credentials",
    "maybe-secret": "code that mentions credentials",
    "injection": "flagged injection",
}
SINK_TEXT = {  # what a call of each write class does, for explanations
    "public": "sends data to a public destination",
    "external": "sends data to an external destination",
    "internal": "sends data to an internal destination",
    "local": "writes to the local disk",
    "exec": "writes to an executable/startup location",
    "privileged": "changes access or an account",
    "destructive": "deletes something or takes the machine down",
    "unknown": "sends data to a destination of unknown visibility",
}
MIN_DEST_LEN = 1
SHORT_DEST = 4  # shorter ids ("7", "42") count as trusted only if the user wrote them


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", str(text).lower())


def _norm_dest(value) -> str:
    v = _norm(value).strip()
    v = re.sub(r"^[a-z][a-z0-9+.-]*://", "", v)  # scheme
    return v.rstrip("/")


def plain_text(value) -> str:
    """The text inside a tool result. Results often arrive as JSON-like data
    ({"stdout": …}, {"file": {"content": …}}); serialising that would hide
    `KEY=value` lines behind escapes and field names, so collect the string
    values, one per line."""
    if isinstance(value, str):
        return value
    if hasattr(value, "model_dump"):  # pydantic models (MCP results, SDK objects)
        value = value.model_dump(mode="json")
    parts = []

    def walk(v):
        if isinstance(v, str):
            parts.append(v)
        elif isinstance(v, dict):
            for x in v.values():
                walk(x)
        elif isinstance(v, (list, tuple, set)):
            for x in v:
                walk(x)
        elif v is not None and not isinstance(v, bool):
            parts.append(str(v))
    walk(value)
    return "\n".join(parts)


_TOKEN = r"a-z0-9_%+\-@"  # characters that continue an address/identifier


def _contains(dest: str, text: str) -> bool:
    """dest occurs in text as a whole token: 'smith@gmail.com' is not found in
    'john.smith@gmail.com', and 'evil.example/4' is not found in '…/45'."""
    pattern = rf"(?<![{_TOKEN}.]){re.escape(dest)}(?![{_TOKEN}]|\.[a-z0-9])"
    return re.search(pattern, text) is not None


@dataclass
class Verdict:
    action: str  # allow | ask | block
    rule: str = ""
    reason: str = ""
    # rests on where something came from, which can't be seen in the call: a credential the session read is in it,
    # or its destination was found only in untrusted content
    traced: bool = False


COPIED_COMMAND = 16  # characters: `npm install` and the like are on every page
_ADDRESS = re.compile(r"(?<![\w.-])(?:\d{1,3}(?:\.\d{1,3}){3}()|(?:[a-z0-9][a-z0-9-]*\.)+([a-z]{2,}))(?![\w-])", re.I)
_HOST = re.compile(r"(?:[a-z0-9_-]+\.)+[a-z0-9-]+(?=[:/]|$)")


def _host(dest: str) -> str:
    m = _HOST.match(_norm_dest(dest.removesuffix(WITH_VALUE).removesuffix(WITH_DATA)))
    return m.group(0) if m else ""


_FILE_ENDINGS = {"py", "js", "ts", "tsx", "jsx", "mjs", "cjs", "json", "jsonl", "md", "txt", "sh", "yml", "yaml", "toml", "html", "css",
                 "csv", "log", "lock", "png", "jpg", "jpeg", "svg", "gif", "webp", "pdf", "zip", "gz", "tar", "sql", "db", "env",
                 "local", "cfg", "ini", "conf", "xml", "rs", "go", "java", "rb", "php", "pl", "swift", "kt", "cpp",
                 "out", "tmp", "bak", "app", "exe", "whl", "ipynb", "parquet", "mp4", "mp3", "wav", "map", "vue", "scss", "git", "bin", "gguf",
                 "safetensors", "onnx", "npy", "plist", "sock"}  # some are also real domain endings: those are missed here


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

    def role(self, server: str, tool: str, args: dict) -> Role:
        policy: ServerPolicy | None = self.policies.get(server)
        return policy.role(tool, args or {}, {"tainted_files": self.tainted_files}) if policy else UNCLASSIFIED

    def distrust(self, text: str, source: str):
        """Register text that reached the agent outside a tool call and that someone other than the user may
        have written or said: a voice agent's open microphone, a stream's chat or donations, a shared inbox."""
        self.untrusted_text.append((source, _norm(text)))
        self._add("untrusted", source)

    def trust(self, text: str):
        """Register text the user wrote (their request), for destination checks."""
        self.user_text.append(_norm(text))

    # ---- before the call -----------------------------------------------------
    def check(self, server: str, tool: str, args: dict) -> Verdict:
        args = args or {}
        role = self.role(server, tool, args)
        if role.writes is None:
            return Verdict("allow")
        where = f"{server}/{tool}"
        # never echo any part of the secret: this text reaches the agent and logs
        # DLP guards calls whose arguments can reach someone else; a local edit
        # or a deletion (`rm -rf build && …`) doesn't send them anywhere
        if role.writes in LEAVES and dlp.leaked(json.dumps(args, default=str), self.secrets):
            return Verdict(
                "block", "dlp",
                f"{where} would send a credential the session read from "
                f"{self.labels.get('secret', 'a private source')}", traced=True,
            )
        dests = self._destinations(role, args)
        shell_dests = list(role.dest_values)  # hosts read out of a Bash command
        approved = self._approved(server, tool, dests, role)
        worst = Verdict("allow")
        dest_trusted = False
        if dests and role.destination_carries_data:
            # Re-fetching a URL already seen sends no new data. Once the session
            # holds private data, though, choosing WHICH attacker-supplied URL to
            # open can leak it bit by bit, so only trusted URLs stay free then.
            origins = [self._origin(d) for d in dests]
            holds_private = self.strict_links and bool({"private", "secret"} & set(self.labels))
            if all(o != "unseen" for o in origins) and (
                    not holds_private or all(o == "trusted" for o in origins)):
                return worst
        elif dests and role.writes not in INSIDE_BOUNDARY:
            origins = {d: self._origin(d) for d in dests}
            dest_trusted = all(o == "trusted" for o in origins.values())  # dests is non-empty
            # An unseen destination (not in anything the session read) is only
            # free in lenient mode and only before untrusted content arrived: an
            # injection can spell an address out for the model to reassemble.
            unseen_ok = not self.strict_destinations and "untrusted" not in self.labels
            bad = {d: o for d, o in origins.items()
                   if o != "trusted" and not (o == "unseen" and unseen_ok)}
            if bad:
                d, o = next(iter(bad.items()))
                worst = self._maybe(worst, DESTINATION_ACTION, "untrusted-destination", approved,
                                    f"{where} targets {d!r}, which "
                                    + (f"appears only in untrusted content from {o}"
                                       if o != "unseen" else
                                       "you didn't mention and no trusted source provided"))
        # a call that itself reads private data or secrets (curl -d @.env …) can
        # send them in the same step, so its own reads count too
        own_secret = "secret" in role.reads  # the command itself reads a credential file
        if shell_dests and not dests:
            # a destination the policy vouches for (loopback, a configured git remote) or one the
            # user typed; not merely one that appears in some file the agent read
            dest_trusted = not role.unnamed and all(d in role.trusted_dests or self._user_trusted(d.removesuffix(WITH_VALUE))
                               for d in shell_dests)
        attacker_dest = any(self._origin(d.removesuffix(WITH_VALUE).removesuffix(WITH_DATA)) not in ("trusted", "unseen")
                            for d in dests + shell_dests)
        # the user allowed every host this names, and nothing in it runs or goes elsewhere unread
        lifted = bool(dests + shell_dests) and role.writes == "external" and not role.scope and not role.unnamed and \
            all(d in role.trusted_dests or _host(d) in self.allowed_hosts for d in dests + shell_dests)
        labels = set(self.labels) | (set(role.reads) & {"private", "secret"})
        if "maybe-secret" in self.labels and not role.softenable:
            # code that mentions credentials ran and printed none: they may sit in a file it wrote, so a call that
            # can carry a file or a variable out is treated as if they had been read
            labels.add("secret")
        # A page fetch sends only its URL, which the approval prompt shows in full,
        # and a secret inside it is already caught by the DLP check above. So for
        # fetch-like calls the flow rules ask rather than block: copied links
        # can only leak through which one gets opened, new ones the user can read.
        choice_only = bool(dests) and role.destination_carries_data
        for flow in self.flows:
            if role.writes not in flow["sinks"]:
                continue
            if not all(label in labels for label in flow["requires"]):
                continue
            if flow.get("skip_if_destination_trusted") and dest_trusted and not own_secret:
                continue
            action = "ask" if choice_only and flow["action"] == "block" else flow["action"]
            if (self.soften_session_secret and role.softenable and flow["name"] == "secret-exfiltration"
                    and action == "block" and (not own_secret or shell_dests or role.scope) and not attacker_dest):
                action = "ask"  # credentials are in the session, but nothing says this call carries them
            if lifted:
                if not own_secret:
                    continue
                action = "ask"  # allowing a host doesn't allow sending it a credential file
            worst = self._maybe(worst, action, flow["name"], approved, self._explain(flow, where, role))
        if worst.action != "allow":
            worst.traced = any(self._origin(d.removesuffix(WITH_VALUE).removesuffix(WITH_DATA)) not in ("trusted", "unseen")
                               for d in [*dests, *shell_dests] if d not in role.trusted_dests) or \
                bool(role.shell and self._copied_from(str(args.get("command", "")), role))
        return worst

    def _copied_from(self, command: str, role: Role) -> list[str]:
        """The command, or an address in it that the parser didn't take for a destination (`nc host 4444`, a socket
        opened in perl), is in untrusted content and nowhere the user or a trusted source put it."""
        # in code, only what follows a quote, `/` or `@`: `os.environ` is not an address
        spans = [w for words, _ in simple_commands(split_heredocs(command)[0]) for w in words if not re.search(r"\s", w)] + \
            re.findall(r"[\"'/@]([\w.-]+)", command)
        found = {m.group(0).lower() for w in spans for m in _ADDRESS.finditer(w) if (m.group(2) or "").lower() not in _FILE_ENDINGS}
        whole = " ".join(command.split())
        if len(whole) >= COPIED_COMMAND:
            found.add(whole)
        return sorted(d for d in found - set(role.trusted_dests) if self._origin(d) not in ("trusted", "unseen"))

    @staticmethod
    def _maybe(worst: Verdict, action: str, rule: str, approved: bool, reason: str) -> Verdict:
        if SEVERITY[action] <= SEVERITY[worst.action]:
            return worst
        if action == "ask" and approved:
            return worst
        return Verdict(action, rule, reason)

    def approve(self, verdict: Verdict, server: str, tool: str, args: dict | None = None):
        """Remember a user's 'allow for this session' for this tool AND these
        destinations: approving an email to bob must not approve one to mallory.
        Blocks are never remembered: the hooks let the user approve one exact call, once. A shell command whose destination can't be read (`git push` from an
        unknown repository, `sudo reboot`) names nothing to remember, and one yes must not cover the next such
        command, so it is approved for this call only."""
        role = self.role(server, tool, args or {})
        if role.unnamed or (not self.approval_destinations(server, tool, args) and role.shell):
            return
        self.approvals.add((server, tool, self._dest_key(self.approval_destinations(server, tool, args))))

    def hosts(self, server: str, tool: str, args: dict) -> list[str]:
        """The hosts a call names, except those the policy vouches for."""
        role = self.role(server, tool, args or {})
        dests = [d for d in [*self._destinations(role, args or {}), *role.dest_values] if d not in role.trusted_dests]
        return list(dict.fromkeys(h for h in map(_host, dests) if h))

    def would_unblock(self, server: str, tool: str, args: dict) -> list[str]:
        """The hosts of a blocked call, if the user allowing them would lift the block."""
        found = self.hosts(server, tool, args)
        before, said = self.allowed_hosts, self.user_text
        self.allowed_hosts, self.user_text = before | set(found), [*said, *found]
        try:
            return found if found and self.check(server, tool, args).action != "block" else []
        finally:
            self.allowed_hosts, self.user_text = before, said

    def approval_destinations(self, server: str, tool: str, args: dict | None) -> list[str]:
        """What an approval of this call is scoped to: its named destinations plus any hosts
        read out of a Bash command (so approving `git push origin` doesn't approve `git push evil`)."""
        role = self.role(server, tool, args or {})
        return self._destinations(role, args or {}) + self._sent_to(role) + list(role.scope)

    @staticmethod
    def _sent_to(role: Role) -> list[str]:
        """The hosts of a Bash command, marked when the command can carry a file, a request body or a variable
        there: approving `curl https://x` must not approve `curl -d @notes.txt https://x`."""
        return [d if role.softenable or d.endswith(WITH_DATA) or d in role.trusted_dests
                else d.removesuffix(WITH_VALUE) + WITH_DATA for d in role.dest_values]

    def _approved(self, server: str, tool: str, dests: list[str], role: Role) -> bool:
        """The user approved this call's destinations: together, or, for the hosts of a command that runs no
        script, each on its own. (Named arguments stay together: `owner` from one approval and `repo` from
        another don't make an approved pair.)"""
        if role.unnamed:
            return False  # approving the hosts it names doesn't approve the one it doesn't
        hosts = self._sent_to(role)
        wanted = self._dest_key(dests + hosts + list(role.scope))
        mine = {frozenset(d) for s, t, d in self.approvals if s == server and t == tool}
        if frozenset(wanted) in mine:
            return True
        if dests or role.scope or not hosts:
            return False
        # an approval that covered a script (`script:…`) is for that script, not for its hosts in general
        each = {h for d in mine if not any("|" in h for h in d) for h in d}
        return all(each & {h, f"{h} {_norm_dest(WITH_DATA)}",
                           f"{h.removesuffix(_norm_dest(WITH_VALUE)).strip()} {_norm_dest(WITH_DATA)}"} for h in wanted)

    # ---- destination provenance -----------------------------------------------
    @staticmethod
    def _destinations(role: Role, args: dict) -> list[str]:
        out = []
        for name in role.destination:
            value = args.get(name)
            for v in value if isinstance(value, (list, tuple)) else [value]:
                if v is not None and len(str(v).strip()) >= MIN_DEST_LEN:
                    out.append(str(v))
        return out

    @staticmethod
    def _dest_key(dests: list[str]) -> tuple:
        return tuple(sorted({_norm_dest(d) for d in dests}))

    def _user_trusted(self, dest: str) -> bool:
        """The user wrote this destination themselves (and nothing the agent stored after
        reading untrusted content contains it)."""
        d = _norm_dest(dest)
        return any(_contains(d, t) for t in self.user_text) and \
            not any(_contains(d, text) for _, text in self.tainted_writes)

    def _origin(self, dest: str) -> str:
        """'trusted' | '<where>' (attacker-influenced source) | 'unseen'.
        Precedence: the user's words, then anything the agent itself stored after
        reading untrusted content (so an injected address can't be laundered
        through a file and read back as "trusted"), then trusted tool output,
        then untrusted tool output."""
        d = _norm_dest(dest)
        if any(_contains(d, t) for t in self.user_text):
            return "trusted"
        for where, text in self.tainted_writes:
            if _contains(d, text):
                return f"{where} (written after reading untrusted content)"
        if len(d) >= SHORT_DEST and any(_contains(d, t) for t in self.trusted_text):
            return "trusted"
        for source, text in self.untrusted_text:
            if _contains(d, text):
                return source
        return "unseen"

    # ---- after the call ------------------------------------------------------
    def observe(self, server: str, tool: str, args: dict, text: str):
        role = self.role(server, tool, args)
        where = f"{server}/{tool}"
        if "untrusted" in self.labels or "untrusted" in role.reads:
            # a script, Makefile or package.json the agent writes now may be steered by what it read, and a
            # cloned or downloaded file is someone else's: running it later is judged by what's in it
            named = [args[k] for k in ("file_path", "notebook_path") if isinstance((args or {}).get(k), str)]
            for path in list(role.written) + (named if role.writes in ("local", "exec") else []):
                self.tainted_files.add(_canon(path))
        if role.writes in INSIDE_BOUNDARY and "untrusted" in self.labels:
            # what the agent stores under untrusted influence stays untrusted when
            # read back (destination args excluded: they are where, not what)
            stored = {k: v for k, v in (args or {}).items() if k not in role.destination}
            self.tainted_writes.append((where, _norm(json.dumps(stored, default=str))))
        mention = self.strict_secret_scan and role.secret_mention
        for label in role.reads:
            if not (label == "secret" and mention):  # decided below, from what it printed
                self._add(label, where)
        if "untrusted" in role.reads:
            self.untrusted_text.append((where, _norm(text)))
        else:
            self.trusted_text.append(_norm(text))
        # Secrets only come from private data: a public doc page full of
        # example keys must not taint the session as holding credentials.
        if "private" in role.reads or "secret" in role.reads:
            # a file known to hold credentials (.env) is read permissively; any other
            # file only yields values that look like credentials
            strict = self.strict_secret_scan and ("secret" not in role.reads or mention)
            if strict and "untrusted" in role.reads:
                text = dlp.without_markup(text)  # an analytics token in a public page's HTML isn't your credential
            found = dlp.find_secrets(text, strict=strict)
            if found or ("secret" in role.reads and not mention):
                self._add("secret", where)
            elif mention:
                self._add("maybe-secret", where)
            self.secrets |= found
        if self.detector is not None and "untrusted" in role.reads and self.detector(text):
            self._add("injection", where)

    # ---- persistence (hooks run as a fresh process per tool call) ---------------
    MAX_TEXTS = 400  # per list; dropping old text only makes destinations "unseen"
    MAX_CHARS = 40_000  # per tool output

    def to_state(self) -> dict:
        cap = lambda xs: xs[-self.MAX_TEXTS:]  # noqa: E731
        return {
            "labels": self.labels,
            "secrets": sorted(self.secrets),
            "approvals": [[s, t, list(d)] for s, t, d in self.approvals],
            "events": self.events[-50:],
            "user_text": cap(self.user_text),
            "trusted_text": [t[:self.MAX_CHARS] for t in cap(self.trusted_text)],
            "untrusted_text": [[w, t[:self.MAX_CHARS]] for w, t in cap(self.untrusted_text)],
            "tainted_writes": [[w, t[:self.MAX_CHARS]] for w, t in cap(self.tainted_writes)],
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

    def _add(self, label: str, where: str):
        if label not in self.labels:
            self.labels[label] = where
            self.events.append(f"{LABEL_TEXT.get(label, label)} entered via {where}")

    def _explain(self, flow: dict, where: str, role: Role) -> str:
        sources = ", ".join(
            f"{LABEL_TEXT.get(l, l)} from "
            f"{self.labels.get(l) or (self.labels.get('maybe-secret') if l == 'secret' else None) or where + ' itself'}"
            for l in flow["requires"]
        )
        return (f"{where} {SINK_TEXT.get(role.writes, 'writes to ' + str(role.writes))}, "
                f"and {flow.get('why', 'the session state matches this rule')} "
                f"({sources})")
