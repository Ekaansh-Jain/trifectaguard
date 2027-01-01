"""
One session's state, shared by the processes that handle its events.

Each hook call is a fresh process, so the state lives in <state_dir>/sessions/<session_id>.json behind a file lock
(parallel tool calls run their hooks concurrently).
"""
import json
import re
import time

from .. import dlp
from ..approvals import MAX_WAITING, ProjectApprovals, StoppedCalls
from ..config import Config
from ..engine import FlowEngine, approval_key
from ..gitconfig import KnownRemotes
from ..storage import AuditLog, locked, private_dir, write_private
from .prompts import OUTSIDE, Approvals, allowed_hosts, approved_codes, split_relayed

SESSION_TTL_S = 7 * 24 * 3600
_SAFE_ID = re.compile(r"[^A-Za-z0-9_.-]")


class Session:
    """Load → change → save one session's engine under an exclusive lock: `with Session(cfg, id) as s: …`. Nothing is
    saved when the block raises."""

    def __init__(self, cfg: Config, session_id, project: str = "", builtin: str = "claude-code"):
        self.cfg, self.builtin, self.project = cfg, builtin, project
        self.id = _SAFE_ID.sub("_", str(session_id or "default"))
        self.path = cfg.state_dir / "sessions" / f"{self.id}.json"
        self.audit = AuditLog(cfg.state_dir, f"{builtin}-hook")
        self.calls = StoppedCalls()
        self.pending: dict = {}  # tool_use_id -> [server, tool, args], for calls the app is asking the user about
        self.scheduled: list = []  # prompts the agent wrote for later

    def __enter__(self) -> "Session":
        private_dir(self.cfg.state_dir)
        self._lock = locked(self.path.with_suffix(".lock"))
        self._lock.__enter__()
        try:
            self._load()
        except BaseException:
            self._lock.__exit__(None, None, None)
            raise
        return self

    def __exit__(self, exc_type, *_):
        try:
            if exc_type is None:
                self._save()
        finally:
            self._lock.__exit__(None, None, None)

    def _load(self):
        policies = self.cfg.policies()
        own = policies[self.builtin] = self.cfg.builtin_policy()
        self.remotes = KnownRemotes(self.cfg.state_dir, self.project)
        self.engine = FlowEngine(policies, self.cfg.flows, strict_destinations=True, **self.cfg.engine_options())
        if self.path.exists():
            try:
                state = json.loads(self.path.read_text(encoding="utf-8"))
                self.engine.load_state(state.get("engine", {}))
                self.calls.load_state(state)
                self.pending, self.scheduled = dict(state.get("pending", {})), list(state.get("scheduled", []))
            except (ValueError, TypeError, AttributeError) as e:
                self._assume_the_worst(f"{type(e).__name__}: {e}")
        own.vars.update(cwd=self.project, git_remotes=self.remotes.trusted(clean="untrusted" not in self.engine.labels))
        if self.cfg.remember_approvals == "project" and self.project:
            self.engine.approvals |= ProjectApprovals(self.cfg.state_dir).for_project(self.project)

    def _assume_the_worst(self, error: str):
        """Lost state must not become a clean slate: set it aside and assume the session has seen everything."""
        self.path.replace(self.path.with_suffix(f".corrupt-{int(time.time())}"))
        self.engine.load_state({"labels": dict.fromkeys(("untrusted", "private", "secret"), "unknown (session state was lost)")})
        self.calls, self.pending, self.scheduled = StoppedCalls(), {}, []
        self.audit("state_reset", session=self.id, error=error)

    def _save(self):
        # with the labels as they are now: this may be the result of the very call that read a page and changed one
        self.remotes.record(clean="untrusted" not in self.engine.labels)
        state = {"engine": self.engine.to_state(), "pending": dict(list(self.pending.items())[-MAX_WAITING:]),
                 **self.calls.to_state()}
        if self.scheduled:
            state["scheduled"] = self.scheduled[-MAX_WAITING:]
        write_private(self.path, json.dumps(state))

    # ---- what the user types -------------------------------------------------------
    def typed(self, prompt: str) -> str:
        """The part of a submitted prompt that the user wrote. The rest is recorded as what it is."""
        mine, rest, kind = split_relayed(prompt, self.scheduled)
        if kind and (kind in OUTSIDE or "untrusted" in self.engine.labels):
            self.engine.distrust(rest, f"{self.builtin}/{kind}")
        return mine

    def redeem(self, prompt: str) -> tuple[list, list, list]:
        """Approve the calls whose codes the user typed: ([(tool, args)], [codes that match nothing], [codes of waiting
        calls in a sentence that isn't plainly a yes])."""
        said: Approvals = approved_codes(prompt)
        done, unknown = [], []
        for code in said.yes:
            call = self.calls.take(code)
            if call is None:
                if self.calls.waiting or re.search(r"\d", code):  # "approve please" is no code
                    unknown.append(code)
                continue
            server, tool, args, _ = call
            # a block is lifted for this exact call, once; it says nothing about the next one to the same place
            if self.engine.check(server, tool, args).action == "block" or not self.remember(server, tool, args):
                self.calls.grant(server, tool, args)
            self.audit("approved", server=server, tool=tool, session=self.id)
            done.append((tool, args))
        return done, unknown, [c for c in said.unclear if c in self.calls.waiting]

    def allow(self, prompt: str) -> tuple[list[str], list[str]]:
        """(hosts whose block the user lifted, hosts they may have meant to). Only hosts that a blocked call named count,
        and mentioning one isn't enough: "summarize blog.example" doesn't mean the blog may be sent things after a
        credential was read."""
        offered = {h for server, tool, args, _ in self.calls.waiting.values() for h in self.engine.would_unblock(server, tool, args)}
        yes, unclear = allowed_hosts(prompt)
        hosts = sorted(offered & yes)
        self.engine.allowed_hosts |= set(hosts)
        if hosts:
            self.calls.waiting = {code: call for code, call in self.calls.waiting.items()
                                  if self.engine.check(*call[:3]).action != "allow"}
            self.audit("allowed_hosts", hosts=hosts, session=self.id)
        return hosts, sorted(offered & unclear)

    # ---- remembering -----------------------------------------------------------------
    def remember(self, server: str, tool: str, args: dict) -> bool:
        """Don't ask again for this call's destination. False when it names none: that is approved one call at a time.
        A tool nothing classifies has no destination to scope by: it is remembered per tool."""
        if not self.engine.approve(server, tool, args, whole_tool=self.engine.role(server, tool, args).unclassified):
            return False
        if self.cfg.remember_approvals == "project" and self.project:
            dests = self.engine.approval_destinations(server, tool, args)
            if dests:
                ProjectApprovals(self.cfg.state_dir).add(self.project, (server, tool, approval_key(dests)))
        return True

    def refused(self, server: str, tool: str, args: dict) -> bool:
        """A host in this call was blocked before, and the user hasn't allowed it: mentioning it since ("don't allow
        evil.example") makes it look like one the user brought up."""
        asked = {h for call in self.calls.waiting.values() for h in self.engine.hosts(*call[:3])}
        return bool(asked & set(self.engine.hosts(server, tool, args)))

    def observe(self, server: str, calls: list, text: str):
        """Record a result that covers several files at once (a patch, `@a @b`): each file adds its labels. When one of
        them is untrusted the text counts as untrusted only, since nothing says which part of it came from which file."""
        reads = [self.engine.role(server, tool, args).reads for tool, args in calls]
        mixed = any("untrusted" in r for r in reads)
        for (tool, args), r in zip(calls, reads):
            self.engine.observe(server, tool, args, text if "untrusted" in r or not mixed else "")
        if mixed and any("secret" in r for r in reads):
            self.engine.secrets |= dlp.find_secrets(text, strict=False)


def prune(cfg: Config):
    """Drop the files of sessions nobody has touched for a week."""
    folder, cutoff = cfg.state_dir / "sessions", time.time() - SESSION_TTL_S
    for p in list(folder.iterdir()) if folder.is_dir() else []:
        try:
            if p.suffix == ".lock" and p.with_suffix(".json").exists():
                continue  # goes with its session
            if p.stat().st_mtime < cutoff:
                p.unlink()
                if p.suffix == ".json":
                    p.with_suffix(".lock").unlink(missing_ok=True)
        except OSError:
            pass
