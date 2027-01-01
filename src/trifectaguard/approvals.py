"""
What a person approved: stopped calls waiting for an answer, and destinations remembered for a project.
"""
import json
import re
import secrets
from pathlib import Path

from .storage import locked, read_json, write_private

CODE_CHARS = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o or 1/l/i
CODE_LENGTH = 6
MAX_WAITING = 50  # stopped calls per session that can still be approved


class StoppedCalls:
    """Calls that were stopped, each under a code, and the ones a person approved for one run.

    A code is for the person: whoever shows it must not show it to the agent, and one the agent has seen is void()."""

    def __init__(self):
        self.waiting: dict[str, list] = {}  # code -> [server, tool, args, reason]
        self.granted: list[list] = []  # [server, tool, args], each good for one run

    def add(self, server: str, tool: str, args: dict, reason: str) -> str:
        """The code for this call; the same one while it waits."""
        for code, (*call, _) in self.waiting.items():
            if call == [server, tool, args]:
                return code
        code = "".join(secrets.choice(CODE_CHARS) for _ in range(CODE_LENGTH))
        self.waiting[code] = [server, tool, args, reason]
        for old in list(self.waiting)[:-MAX_WAITING]:
            del self.waiting[old]
        return code

    def take(self, code: str) -> list | None:
        """[server, tool, args, reason] of a waiting call, which then no longer waits."""
        return self.waiting.pop(code, None)

    def grant(self, server: str, tool: str, args: dict):
        self.granted = [*self.granted, [server, tool, args]][-MAX_WAITING:]

    def spend(self, server: str, tool: str, args: dict) -> bool:
        """Whether this exact call was approved. True only once."""
        call = [server, tool, args]
        if call not in self.granted:
            return False
        self.granted.remove(call)
        return True

    def void(self, text: str):
        """Drop the codes that appear in text the agent wrote or read: it can read this session's file."""
        for code in [c for c in self.waiting if re.search(rf"\b{c}\b", text, re.I)]:
            del self.waiting[code]

    def to_state(self) -> dict:
        return {"asks": self.waiting, "granted": self.granted} if self.waiting or self.granted else {}

    def load_state(self, state: dict):
        self.waiting, self.granted = dict(state.get("asks") or {}), list(state.get("granted") or [])


class ProjectApprovals:
    """Destinations the user approved in a project, kept across sessions when remember_approvals: project. Only
    destination-scoped approvals are stored (an email address, a URL, an account), never "allow this tool"."""

    def __init__(self, state_dir: Path):
        self.path = Path(state_dir) / "project_approvals.json"

    def load(self) -> dict:
        return read_json(self.path)

    def for_project(self, project: str) -> set:
        return {(server, tool, tuple(dests)) for server, tool, dests in self.load().get(project, [])}

    def add(self, project: str, entry: tuple):
        with locked(self.path.with_suffix(".lock")):  # another session may be adding one
            items = self.for_project(project) | {entry}
            self._save({**self.load(), project: sorted([s, t, list(d)] for s, t, d in items)})

    def clear(self, project: str | None = None):
        with locked(self.path.with_suffix(".lock")):
            self._save({} if project is None else {k: v for k, v in self.load().items() if k != project})

    def _save(self, data: dict):
        write_private(self.path, json.dumps(data, indent=2))
