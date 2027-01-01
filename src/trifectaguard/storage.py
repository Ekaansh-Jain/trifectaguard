"""
Files trifectaguard keeps: session state, approvals, tool pins, the audit log.

Session state holds the credentials the session has read (the leak check needs them), so these files are readable by the
user alone from the moment they exist. Several processes write them at once (parallel tool calls each run a hook), so a
write replaces the whole file and a read-change-write happens under a lock.
"""
import contextlib
import json
import os
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

try:  # fcntl on macOS/Linux, msvcrt on Windows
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


def private_dir(path: Path) -> Path:
    """Make a folder only the user can open. One that exists keeps its permissions: it may be theirs to share."""
    path = Path(path)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.mkdir(mode=0o700, exist_ok=True)
    return path


def _open_private(path: Path, flags: int) -> int:
    fd = os.open(path, flags | os.O_CREAT, 0o600)
    if os.name != "nt" and os.fstat(fd).st_mode & 0o077:
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)  # written by an earlier version
    return fd


def write_private(path: Path, text: str):
    """Replace a file in one step, readable by the user alone."""
    path = Path(path)
    private_dir(path.parent)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")  # 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def read_json(path: Path) -> dict:
    """The JSON object in a file, or {} when there is none to read."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


@contextlib.contextmanager
def locked(path: Path):
    """Hold an exclusive lock, across threads and processes, named by a file."""
    private_dir(Path(path).parent)
    with os.fdopen(_open_private(path, os.O_RDWR), "r+", encoding="utf-8") as f:
        _lock(f)
        try:
            yield
        finally:
            _unlock(f)


class AuditLog:
    """One JSON line per event in <folder>/audit.jsonl. Losing the log never stops the agent."""

    def __init__(self, folder: Path, source: str, echo: bool = False):
        self.path, self.source, self.echo = Path(folder) / "audit.jsonl", source, echo

    def __call__(self, event: str, **fields):
        if self.echo:
            print(f"[trifectaguard] {event}: {json.dumps(fields, default=str)}", file=sys.stderr, flush=True)
        record = {"ts": datetime.now(timezone.utc).isoformat(), "event": event, "source": self.source, **fields}
        with contextlib.suppress(OSError):
            private_dir(self.path.parent)
            with os.fdopen(_open_private(self.path, os.O_WRONLY | os.O_APPEND), "a", encoding="utf-8") as f:
                f.write(json.dumps(record, default=str) + "\n")
