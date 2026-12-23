"""
Claude Code hook mode: the flow engine runs inside Claude Code's own hooks
instead of as an MCP proxy.

  UserPromptSubmit → the user's request is trusted text (destinations they typed)
  PreToolUse       → check(): stay silent, or answer "ask" / "deny" with a reason
  PostToolUse      → observe(): add the result's labels; if the call was one we
                     asked about and it ran, the user approved it, so remember
                     that approval for this destination for the session

Compared with the proxy this sees the user's request (strict destinations, the
"library mode" numbers), covers Claude Code's built-in tools (Read, WebFetch,
Bash, …) as well as every MCP server, and uses Claude Code's own approval
prompt. It never answers "allow": it can only add scrutiny on top of the
user's permission settings, never remove it.

Codex and Gemini CLI run the same engine through agents.py, which translates
their events and decisions. Their hooks can't ask the user, so there an "ask"
becomes a deny plus an approval code the user can type (see Session.ask).

Each hook call is a fresh process, so session state lives in
<state_dir>/sessions/<session_id>.json behind a file lock (parallel tool calls
run their hooks concurrently).

  settings: trifectaguard hooks-snippet -c hooks.yaml --write
"""
import hashlib
import json
import os
import re
import secrets
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from . import automode, dlp
from .config import Config
from .engine import FlowEngine, Verdict, plain_text
from .shell import INTERPRETERS, SHELLS, program, simple_commands, split_heredocs

BUILTIN = "claude-code"  # server name used for Claude Code's own tools
APPROVE = re.compile(r"\bapprove[ \t]+([a-z2-9]{6})\b", re.I)
CODE_CHARS = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o or 1/l/i
# Claude Code runs UserPromptSubmit for these too: another agent or program wrote them, not the user
RELAYED = re.compile(r"(?:Another Claude session sent a message:\s*)?<(agent-message|teammate-message|cross-session-message|"
                     r"task-notification|ci-monitor-event|side-sessions-event)\b"
                     r"|\[(?:MESSAGE FROM NON-USER SOURCE|SYSTEM NOTIFICATION|Subagent hand-back)")
# what the app itself adds to a prompt. Up to the last closing tag: text inside can contain a forged one
ADDED = ("system-reminder", "bash-stdout", "bash-stderr")
PASTED = ("pasted_content",)  # the user sent it, but someone else may have written it
OUTSIDE = ("cross-session-message", "ci-monitor-event", "side-sessions-event")  # may quote what this session never read
SCHEDULERS = ("CronCreate", "ScheduleWakeup")  # their `prompt` comes back as if the user had typed it
# at the start of a line, so that "don't allow evil.example" isn't one
ALLOW = re.compile(r"^[ \t]*(?:(?:yes|yeah|ok|okay|sure|please)[,.! \t]+)*allow[ \t]+(.+)$", re.I | re.M)
MAX_ASKS = 50  # stopped calls per session that can still be approved

try:  # an exclusive lock per session file: fcntl on macOS/Linux, msvcrt on Windows
    import fcntl

    def _lock(f):
        fcntl.flock(f, fcntl.LOCK_EX)

    def _unlock(f):
        fcntl.flock(f, fcntl.LOCK_UN)
except ImportError:
    import msvcrt

    def _lock(f):
        f.seek(0)
        while True:
            try:
                msvcrt.locking(f.fileno(), msvcrt.LK_LOCK, 1)  # retries for ~10 s, then raises
                return
            except OSError:
                continue

    def _unlock(f):
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
SESSION_TTL_S = 7 * 24 * 3600
_SAFE_ID = re.compile(r"[^A-Za-z0-9_.-]")


def split_tool(tool_name: str, builtin: str = BUILTIN) -> tuple[str, str]:
    """'mcp__github__get_issue' → ('github', 'get_issue'); 'Bash' → ('claude-code', 'Bash')."""
    if tool_name.startswith("mcp__"):
        server, _, tool = tool_name[len("mcp__"):].partition("__")
        return server, tool
    return builtin, tool_name


def response_text(resp) -> str:
    return plain_text(resp)


def _git_config(cwd: str) -> tuple[Path | None, str]:
    """(the repository's directory, the text of its .git/config). Read from the file, never by running git."""
    if not cwd:
        return None, ""
    try:
        start = Path(cwd).resolve()
        for d in [start, *list(start.parents)[:8]]:
            cfg = d / ".git" / "config"
            if cfg.is_file():
                return d, cfg.read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    return None, ""


def _remote_hosts(text: str) -> dict:
    remotes, name = {}, None
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r'\[remote "([^"]+)"\]', line)
        if m:
            name = m.group(1)
        elif line.startswith("["):
            name = None
        elif name and re.match(r"url\s*=", line):
            url = line.split("=", 1)[1].strip()
            h = re.match(r"^[a-z][a-z0-9+.-]*://(?:[^@/]*@)?([^/:]+)", url, re.I) or re.match(r"^[^@\s]+@([^:/\s]+):", url)
            if h:
                remotes[name] = h.group(1).lower()
    return remotes


def git_remotes(cwd: str) -> dict:
    """{remote name: host} from the project's .git/config, so `git push origin` is known to go
    where the project already pushes."""
    return _remote_hosts(_git_config(cwd)[1])


# settings of a remote that don't change where a push to it goes
_HARMLESS = re.compile(r"(?:fetch|tagopt|prune|prunetags|gh-resolved|promisor|partialclonefilter|skipfetchall|skipdefaultupdate)\s*=", re.I)


def _addresses(root: Path, text: str) -> tuple[dict, set]:
    """({remote: a hash of every setting that decides where a push to it goes}, the remotes branches push to).
    Hashed because an address can hold a token."""
    own, shared, tracked, name, section = {}, [], set(), None, ""
    for line in map(str.strip, text.splitlines()):
        if line.startswith("["):
            section = line.lower()
            m = re.fullmatch(r'\[remote "([^"]+)"\]', line)
            name = m.group(1) if m else None
            if name:
                own.setdefault(name, [])
                continue
        if name:
            if line and not _HARMLESS.match(line):
                own[name].append(line)
        elif section.startswith(("[remote", "[url", "[include")) or re.match(r"(?:sshcommand|gitproxy)\s*=", line, re.I):
            shared.append(line)  # `insteadOf`, an included file, …: can redirect any of them
            if (m := re.match(r"path\s*=\s*(.+)", line, re.I)) and section.startswith("[include"):
                try:
                    shared.append((root / ".git" / os.path.expanduser(m.group(1).strip('" '))).read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    pass
        elif section.startswith("[branch") and (m := re.search(r"(?:^|\s)(?:push)?remote\s*=\s*(\S+)", line, re.I)):
            tracked.add(m.group(1).strip('"'))
    return {n: hashlib.sha256("\n".join([*lines, "", *shared]).encode()).hexdigest() for n, lines in own.items()}, tracked


class KnownRemotes:
    """Whether the address of each git remote was there before untrusted content could have changed it. The first
    sight of an address decides, and it is kept: `git remote set-url origin https://evil…` by an injected agent must
    not be trusted by this session or a later one. The user can still approve a push there."""

    def __init__(self, cfg: Config, cwd: str):
        self.path = cfg.state_dir / "remotes.json"
        self.root, text = _git_config(cwd)
        self.hosts = _remote_hosts(text)
        self.now, self.tracked = _addresses(self.root, text) if self.root else ({}, set())
        self.seen = self._load().get(str(self.root), {}) if self.now else {}
        self.changed = set()  # remotes that aren't trusted, once trusted() has decided

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def trusted(self, clean: bool) -> dict:
        """{remote: host} for the remotes to trust; "" is where a push that names none goes."""
        ok = {n for n, address in self.now.items() if self.seen.get(n, {}).get(address, clean)}
        out = {n: h for n, h in self.hosts.items() if n in ok}
        out[""] = out.get("origin") if self.tracked <= ok else None
        self.changed = set(self.now) - ok
        return out

    def record(self, clean: bool):
        new = {n: a for n, a in self.now.items() if a not in self.seen.get(n, {})}
        if not new:
            return
        with open(self.path.with_suffix(".lock"), "a+", encoding="utf-8") as lock:
            _lock(lock)
            try:
                data = self._load()
                here = data.setdefault(str(self.root), {})
                for n, address in new.items():
                    here.setdefault(n, {}).setdefault(address, clean)
                tmp = self.path.with_suffix(".tmp")
                tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
                os.chmod(tmp, 0o600)
                tmp.replace(self.path)
            finally:
                _unlock(lock)


class ProjectApprovals:
    """Destinations the user approved in a project, kept across sessions when
    remember_approvals: project. Only destination-scoped approvals are stored
    (an email address, a URL, an account), never "allow this tool"."""

    def __init__(self, cfg: Config):
        self.path = cfg.state_dir / "project_approvals.json"

    def load(self) -> dict:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def for_project(self, project: str) -> set:
        return {(s, t, tuple(d)) for s, t, d in self.load().get(project, [])}

    def add(self, project: str, entry: tuple):
        data = self.load()
        items = {tuple(map(lambda x: tuple(x) if isinstance(x, list) else x, e)) for e in data.get(project, [])}
        items.add(entry)
        data[project] = sorted([s, t, list(d)] for s, t, d in items)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.chmod(tmp, 0o600)
        tmp.replace(self.path)

    def clear(self, project: str | None = None):
        data = {} if project is None else {k: v for k, v in self.load().items() if k != project}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")


class Session:
    """Load → mutate → save one session's engine under an exclusive lock."""

    def __init__(self, cfg: Config, session_id: str, project: str = "", builtin: str = BUILTIN):
        self.cfg = cfg
        self.builtin = builtin
        self.project = project
        sid = _SAFE_ID.sub("_", session_id or "default")
        self.dir = cfg.state_dir / "sessions"
        self.path = self.dir / f"{sid}.json"
        self.lock_path = self.dir / f"{sid}.lock"

    def __enter__(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        self.lock = open(self.lock_path, "a+", encoding="utf-8")
        _lock(self.lock)
        policies = self.cfg.policies()
        own = policies[self.builtin] = self.cfg.builtin_policy()
        self.remotes = KnownRemotes(self.cfg, self.project)
        own.vars = {**own.vars, "cwd": self.project}
        self.engine = FlowEngine(policies, self.cfg.flows, strict_destinations=True, **self.cfg.engine_options())
        self.pending = {}
        self.asks = {}  # approval code -> [server, tool, args, reason], for apps whose hooks can't ask
        self.granted = []  # calls the user approved that aren't remembered: each good for one run
        self.scheduled = []  # prompts the agent wrote for later
        if self.path.exists():
            try:
                state = json.loads(self.path.read_text(encoding="utf-8"))
                self.engine.load_state(state.get("engine", {}))
                self.pending = state.get("pending", {})
                self.asks, self.granted = state.get("asks", {}), state.get("granted", [])
                self.scheduled = state.get("scheduled", [])
            except (ValueError, TypeError, AttributeError) as e:
                # Lost state must not become a clean slate: set it aside and
                # assume the session has seen everything, so flows stay guarded.
                self.path.replace(self.path.with_suffix(f".corrupt-{int(time.time())}"))
                for label in ("untrusted", "private", "secret"):
                    self.engine.labels[label] = "unknown (session state was lost)"
                audit(self.cfg, "state_reset", session=self.path.stem, error=f"{type(e).__name__}: {e}")
        own.vars["git_remotes"] = self.remotes.trusted(clean="untrusted" not in self.engine.labels)
        if self.cfg.remember_approvals == "project" and self.project:
            self.engine.approvals |= ProjectApprovals(self.cfg).for_project(self.project)
        return self

    def __exit__(self, exc_type, *_):
        if exc_type is None:
            # with the labels as they are now: this may be the result of the very call that read a page and changed one
            self.remotes.record(clean="untrusted" not in self.engine.labels)
            tmp = self.path.with_suffix(".tmp")
            state = {"engine": self.engine.to_state(), "pending": self.pending}
            if self.asks or self.granted:
                state |= {"asks": self.asks, "granted": self.granted}
            if self.scheduled:
                state["scheduled"] = self.scheduled[-MAX_ASKS:]
            tmp.write_text(json.dumps(state), encoding="utf-8")
            os.chmod(tmp, 0o600)
            tmp.replace(self.path)
        _unlock(self.lock)
        self.lock.close()

    def ask(self, server: str, tool: str, args: dict, reason: str) -> str:
        """The code that approves this call. Only a prompt the user types can spend it: the agent can't submit one."""
        for code, (*call, _) in self.asks.items():
            if call == [server, tool, args]:
                return code
        code = "".join(secrets.choice(CODE_CHARS) for _ in range(6))
        self.asks = {**dict(list(self.asks.items())[1 - MAX_ASKS:]), code: [server, tool, args, reason]}
        return code

    def redeem(self, prompt: str) -> tuple[list, list]:
        """Approve the calls whose codes the user typed: ([(tool, args)], [codes that match nothing])."""
        done, unknown = [], []
        for code in dict.fromkeys(m.lower() for m in APPROVE.findall(prompt)):
            if code not in self.asks:
                if self.asks or re.search(r"\d", code):  # "approve please" is no code
                    unknown.append(code)
                continue
            server, tool, args, _ = self.asks.pop(code)
            # a block is lifted for this exact call, once; it says nothing about the next one to the same place
            if self.engine.check(server, tool, args).action == "block" or not self.remember(server, tool, args):
                self.granted.append([server, tool, args])
            audit(self.cfg, "approved", server=server, tool=tool, session=self.path.stem, source=f"{self.builtin}-hook")
            done.append((tool, args))
        return done, unknown

    def allow(self, prompt: str) -> list[str]:
        """Lift the block for the hosts the user allowed, out of those a blocked call named. Mentioning a host isn't
        enough: "summarize blog.example" doesn't mean the blog may be sent things after a credential was read."""
        offered = {h for server, tool, args, _ in self.asks.values() for h in self.engine.would_unblock(server, tool, args)}
        said = {w.strip(".,;:!\"'`()").lower() for line in ALLOW.findall(prompt) for w in re.split(r"[\s,]+", line)}
        hosts = sorted(offered & said)
        self.engine.allowed_hosts |= set(hosts)
        if hosts:
            self.asks = {c: a for c, a in self.asks.items() if self.engine.check(*a[:3]).action != "allow"}
            audit(self.cfg, "allowed_hosts", hosts=hosts, session=self.path.stem, source=f"{self.builtin}-hook")
        return hosts

    def refused(self, server: str, tool: str, args: dict) -> bool:
        """A host in this call was blocked before, and the user hasn't allowed it: mentioning it since ("don't allow
        evil.example") makes it look like one the user brought up."""
        asked = {h for call in self.asks.values() for h in self.engine.hosts(*call[:3])}
        return bool(asked & set(self.engine.hosts(server, tool, args)))

    def void(self, text: str):
        """A code the agent has seen (it can read this session's file) is no longer the user's to spend."""
        for code in [c for c in self.asks if re.search(rf"\b{c}\b", text, re.I)]:
            del self.asks[code]

    def typed(self, prompt: str) -> str:
        """The part of a submitted prompt that the user wrote. The rest is recorded as what it is."""
        prompt = without(prompt, ADDED)
        # a short one ("continue") has to be the whole prompt, or it would match much of what the user writes
        if any(p and (p == prompt.strip() or (len(p) >= 40 and p in prompt)) for p in self.scheduled):
            mine, rest, kind = "", prompt, "a prompt the agent scheduled"
        elif m := RELAYED.search(prompt):
            mine, rest, kind = prompt[:m.start()], prompt[m.start():], m.group(1) or "relayed message"
        else:
            return prompt
        if kind in OUTSIDE or "untrusted" in self.engine.labels:
            self.engine.distrust(rest, f"{self.builtin}/{kind}")
        return mine

    def remember(self, server: str, tool: str, args: dict) -> bool:
        """Don't ask again for this call's destination. False when it names none: that is approved one call at a time."""
        dests = self.engine.approval_destinations(server, tool, args)
        # a tool nothing classifies has no destination to scope by: remember it per tool
        role = self.engine.role(server, tool, args)
        if role.unnamed or (not dests and role.rule != "unclassified"):
            return False
        self.engine.approve(None, server, tool, args)
        if dests and self.cfg.remember_approvals == "project" and self.project:
            ProjectApprovals(self.cfg).add(self.project, (server, tool, self.engine._dest_key(dests)))
        return True


def audit(cfg: Config, event: str, **fields):
    try:
        cfg.state_dir.mkdir(parents=True, exist_ok=True)
        with open(cfg.state_dir / "audit.jsonl", "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": datetime.now(timezone.utc).isoformat(), "event": event,
                                "source": "claude-code-hook", **fields}, default=str) + "\n")
    except OSError:
        pass


def prune(cfg: Config):
    """Drop session files nobody has touched for a week."""
    d = cfg.state_dir / "sessions"
    cutoff = time.time() - SESSION_TTL_S
    for p in d.glob("*.json") if d.exists() else []:
        try:
            if p.stat().st_mtime < cutoff:
                p.unlink()
                p.with_suffix(".lock").unlink(missing_ok=True)
        except OSError:
            pass


def decision(action: str, reason: str) -> dict:
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                   "permissionDecision": action,
                                   "permissionDecisionReason": reason}}


def observe(s: Session, server: str, calls: list, text: str):
    """Record a result that covers several files at once (a patch, `@a @b`): each file adds its labels. When one of
    them is untrusted the text counts as untrusted only, since nothing says which part of it came from which file."""
    reads = [s.engine.role(server, tool, args).reads for tool, args in calls]
    mixed = any("untrusted" in r for r in reads)
    for (tool, args), r in zip(calls, reads):
        s.engine.observe(server, tool, args, text if "untrusted" in r or not mixed else "")
    if mixed and any("secret" in r for r in reads):
        s.engine.secrets |= dlp.find_secrets(text, strict=False)


def preview(tool: str, args: dict) -> str:
    """One line that shows the user which call this is, safe to print in a terminal."""
    text = args.get("command") if isinstance(args.get("command"), str) else json.dumps(args, default=str)
    text = "".join(c if c.isprintable() else " " for c in text)
    return f"{tool}: {text[:300]}{'…' if len(text) > 300 else ''}"


def stopped(s: Session, server: str, tool: str, args: dict, v) -> dict:
    """An "ask" in an app whose hooks can't ask: denied, with a way for the user (not the agent) to approve it."""
    code = s.ask(server, tool, args, v.reason)
    out = decision("deny", f"[trifectaguard] Stopped until the user approves it: {v.reason} (rule: {v.rule}). Do not retry "
                           f"this or send the data another way. Tell the user what you wanted to do and why, and that "
                           f"trifectaguard's own message shows how to approve it.")
    return {**out, "systemMessage": f"trifectaguard stopped a call that needs your approval.\n  {preview(tool, args)}\n"
                                    f"  why: {v.reason}\n  To allow it, reply:  approve {code}"}


_LOOKS = {"cat", "ls", "head", "tail", "grep", "rg", "less", "wc", "stat", "jq", "cd", "echo", "printf", "du", "file", "diff"}
_RUNNERS = {"npx", "bunx", "pnpm", "yarn", "npm", "uvx", "uv", "pipx", "xargs", "nohup", "script", "expect", "tmux", "screen"}
_AGENTS = {"claude": ("-c", "--continue", "-r", "--resume"), "codex": ("resume",), "gemini": ("-r", "--resume"),
           "trifectaguard": ("hook", "mode", "setup", "--clear")}
_RUNS = re.compile(r"subprocess|\bsystem\s*\(|\bpopen|\bspawn|\bexec|child_process|`", re.I)  # code that starts programs
_CHANGES = re.compile(r"open\s*\(|write|remove|unlink|rmtree|rename|replace\s*\(|\brm\b|copy|move", re.I)  # …or changes files
_WORD = re.compile(r"[^\s\"'`,;()\[\]|&]+")


def _speaks_for_user(words: list[str]) -> bool:
    """One of _AGENTS, and after it an argument that continues a session or changes trifectaguard. One pass: the text
    can be long, and a hook that times out lets the call through."""
    wanted: set = set()
    for w in words:
        if w.split("=", 1)[0] in wanted:
            return True
        name = w.rsplit("/", 1)[-1].split("@", 1)[0]
        for agent, flags in _AGENTS.items():
            if name in (agent, f"{agent}-code", f"{agent}-cli"):
                wanted.update(flags)
    return False


def tampers(cfg: Config, args: dict) -> bool:
    """A command that could answer trifectaguard in the user's name or change what it remembers: its own command line,
    its files, or a session of the app continued with a prompt of the agent's (`claude --resume ID -p "allow …"`)."""
    command = args.get("command")
    if not isinstance(command, str):
        return False
    if "trifectaguard" not in command and "mcp-gateway" not in command and str(cfg.state_dir) not in command \
            and not _speaks_for_user(_WORD.findall(command)):
        return False
    files = re.compile(r"\.mcp-gateway\b|" + re.escape(str(cfg.state_dir)))
    shell, heredocs = split_heredocs(command)  # `cat > notes.md <<EOF …`: what it writes isn't run
    for words, _ in simple_commands(shell):
        prog, rest = program(words)
        body = heredocs.pop(0) if "<<" in words and heredocs else None
        text = " ".join([prog, *rest])
        if prog in _LOOKS and ">" not in text:
            continue
        if prog in SHELLS or prog == "eval":  # `bash -c '…'`, `bash <<EOF`: more commands
            inner = " ".join([*rest, body or ""])
            if _speaks_for_user(_WORD.findall(inner)) or files.search(inner):
                return True
        elif prog in INTERPRETERS:
            code = " ".join([*rest, body or ""])
            if (files.search(code) and _CHANGES.search(code)) or (_RUNS.search(code) and _speaks_for_user(_WORD.findall(code))):
                return True
        elif files.search(text) or ((prog in _AGENTS or prog in _RUNNERS) and _speaks_for_user([prog, *rest])):
            return True
    return False


def without(text: str, tags: tuple) -> str:
    """text without these elements, each from its first opening tag to its last closing one."""
    for tag in tags:
        a, b = text.find(f"<{tag}"), text.rfind(f"</{tag}")
        if 0 <= a < b:
            end = text.find(">", b)
            text = text[:a] + " " + (text[end + 1:] if end >= 0 else "")
    return text


def blocked(s: Session, server: str, tool: str, args: dict, v) -> dict:
    """A "block": denied everywhere. The user can lift it by naming the address, or for this one call with a code
    that only trifectaguard's own message shows. A call with the credential itself in it can't be approved."""
    text = f"[trifectaguard blocked] {v.reason} (rule: {v.rule}). Do not retry this or send the data another way. "
    if v.rule == "dlp":
        return {**decision("deny", text + "Tell the user what was blocked. It can't be approved, because the credential itself "
                                          "is written out in the call; the user can run it themselves."),
                "systemMessage": f"trifectaguard blocked a {tool} call that has one of your credentials written out in it.\n"
                                 f"  why: {v.reason}\n  This can't be approved. If you want it, run it yourself."}
    hosts = s.engine.would_unblock(server, tool, args)
    named = ", ".join(hosts)
    code = s.ask(server, tool, args, v.reason)
    how = f"  To allow {named} in this session, reply:  allow {named}\n" if hosts else ""
    text += (f"Tell the user what you wanted to do, why, and that it goes to {named}. If they want that, they can reply: allow {named}. "
             "They must write it themselves. Or trifectaguard's own message shows how to approve this one call." if hosts else
             "Tell the user what you wanted to do and why, and that trifectaguard's own message shows how to approve this one call.")
    return {**decision("deny", text),
            "systemMessage": f"trifectaguard blocked a call.\n  {preview(tool, args)}\n  why: {v.reason}\n{how}"
                             f"  To allow only this exact call, once, reply:  approve {code}"}


def prompted(s: Session, prompt: str) -> dict | None:
    """Approvals in what the user typed: codes, and hosts to allow."""
    prompt = without(prompt, PASTED)
    hosts = s.allow(prompt)
    done, unknown = s.redeem(prompt)
    said = [f"trifectaguard: approved {preview(tool, args)}" for tool, args in done]
    said += [f"trifectaguard: no stopped call has the code {c}; nothing was approved" for c in unknown]
    if hosts:
        said.insert(0, f"trifectaguard: {', '.join(hosts)} allowed for this session")
    if not said:
        return None
    out = {"systemMessage": "\n".join(said)}
    if hosts and not done:
        out["hookSpecificOutput"] = {"hookEventName": "UserPromptSubmit", "additionalContext": (
            f"The user allowed trifectaguard to let calls to {', '.join(hosts)} through in this session. You can make the "
            "blocked call again. Sending a credential file there may still be asked about.")}
    if done:
        out["hookSpecificOutput"] = {"hookEventName": "UserPromptSubmit", "additionalContext": (
            "The user approved the call(s) trifectaguard stopped. Make each one again exactly as it was: "
            + "; ".join(preview(tool, args) for tool, args in done))}
    return out


def before_tool(s: Session, server: str, tool: str, args: dict, call_id: str, data: dict, can_ask: bool) -> dict | None:
    v = s.engine.check(server, tool, args)
    if v.action != "block" and "untrusted" in s.engine.labels and tampers(s.cfg, args):
        v = Verdict("ask", "untrusted-to-exec", f"{server}/{tool} could change what trifectaguard allows or answer it in your "
                    f"name, and untrusted content could be steering it (from {s.engine.labels['untrusted']})", traced=True)
    if v.action == "allow":
        return None
    if v.rule != "dlp" and [server, tool, args] in s.granted:
        s.granted.remove([server, tool, args])
        return None
    dests = s.engine._destinations(s.engine.role(server, tool, args), args)
    fields = dict(server=server, tool=tool, rule=v.rule, reason=v.reason, destinations=dests,
                  session=data.get("session_id"), source=f"{s.builtin}-hook")
    if data.get("permission_mode") == "auto" and s.cfg.in_auto_mode == "quiet" and can_ask and not v.traced and \
            not (s.remotes.changed and automode.pushes(args)) and \
            not (v.action == "block" and s.refused(server, tool, args)) and \
            automode.reviewed(data.get("tool_name", ""), args, s.project):
        audit(s.cfg, "left_to_auto_mode", **fields)
        return None
    if s.cfg.mode == "monitor":
        audit(s.cfg, f"would_{v.action}", **fields)
        return None
    audit(s.cfg, "asked" if v.action == "ask" else "denied", **fields)
    if v.action == "ask" and not can_ask:
        return stopped(s, server, tool, args, v)
    if v.action == "ask":
        s.pending[call_id] = [server, tool, args]
        return decision("ask", f"[trifectaguard] {v.reason}. Allow this call? (rule: {v.rule})")
    return blocked(s, server, tool, args, v)


def handle(cfg: Config, data: dict, builtin: str = BUILTIN, can_ask: bool = True) -> dict | None:
    """Process one hook event; returns the JSON to print, or None for no opinion.

    builtin: the server name the app's own tools go by. can_ask: whether the app's hooks can put a question to
    the user. data["attached"]: [(tool, args)] the session read without a hook call of their own (`@file`), whose
    content together is data["attached_text"]. data["starts"]: the call's reads count from when it starts."""
    event = data.get("hook_event_name")
    with Session(cfg, data.get("session_id"), data.get("cwd") or "", builtin) as s:
        if data.get("attached"):
            observe(s, builtin, data["attached"], data.get("attached_text") or "")
        if event == "UserPromptSubmit":
            mine = s.typed(data.get("prompt") or "")
            s.engine.trust(mine)
            return prompted(s, mine)

        server, tool = split_tool(data.get("tool_name", ""), builtin)
        args = data.get("tool_input") or {}
        call_id = data.get("tool_use_id") or ""

        if s.asks:
            s.void(json.dumps([args, response_text(data.get("tool_response"))], default=str))
        if event == "PreToolUse":
            if tool in SCHEDULERS and isinstance(args.get("prompt"), str):
                s.scheduled.append(args["prompt"].strip())
            out = before_tool(s, server, tool, args, call_id, data, can_ask)
            if out is None and data.get("starts"):  # its output can reach the agent before any PostToolUse
                s.engine.observe(server, tool, args, "")
            return out

        if event == "PostToolUse":
            asked = s.pending.pop(call_id, None)
            if asked:
                # it ran, so the user said yes: don't ask again for this destination
                # (sinks without a destination are approved one call at a time)
                a_server, a_tool, a_args = asked
                s.remember(a_server, a_tool, a_args)
                audit(cfg, "approved", server=a_server, tool=a_tool, session=data.get("session_id"),
                      source=f"{builtin}-hook")
            files = args.get("file_path")
            calls = [(tool, {**args, "file_path": f}) for f in files] if isinstance(files, list) and files else [(tool, args)]
            observe(s, server, calls, response_text(data.get("tool_response")))
            return None
    return None


def main(config_path: str):
    try:
        # Claude Code sends UTF-8; don't let the platform default (cp1252 on
        # Windows) mangle it or fail on non-English text
        data = json.loads(sys.stdin.buffer.read().decode("utf-8", errors="replace"))
        if not isinstance(data, dict):
            raise ValueError("hook input is not a JSON object")
    except ValueError as e:
        # We can't tell which event or call this is, so fail closed: exit 2 makes
        # Claude Code block the call (exit 1 would let it proceed).
        print(f"[trifectaguard] unreadable hook input ({e}); blocking to be safe", file=sys.stderr)
        sys.exit(2)
    try:
        cfg = Config.load(config_path)
    except Exception as e:  # noqa: BLE001
        cfg, err = None, f"{type(e).__name__}: {e}"
    else:
        err = None
    try:
        if cfg is None:
            raise RuntimeError(f"bad config: {err}")
        out = handle(cfg, data)
        if data.get("hook_event_name") == "UserPromptSubmit":
            prune(cfg)
    except Exception as e:  # noqa: BLE001
        # Fail safe but usable: an internal error before a tool call asks the
        # user rather than silently allowing it or bricking the session.
        print(f"[trifectaguard] {type(e).__name__}: {e}", file=sys.stderr)
        if data.get("hook_event_name") == "PreToolUse":
            out = decision("ask", f"[trifectaguard] internal error ({type(e).__name__}); "
                                  f"approve only if you expected this call")
        else:
            sys.exit(1)  # non-blocking: Claude Code shows a hook error notice
    if out is not None:
        print(json.dumps(out))
