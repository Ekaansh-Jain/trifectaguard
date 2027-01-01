"""The files trifectaguard keeps: who can read them, what happens when several processes write, and which repository is which."""
import json
import os
import stat
import subprocess
import sys
import threading

import pytest

from trifectaguard import gitconfig
from trifectaguard.approvals import ProjectApprovals
from trifectaguard.config import Config
from trifectaguard.hooks import handle
from trifectaguard.proxy.pins import PinStore
from trifectaguard.storage import AuditLog, locked, write_private


def event(cfg, name, cwd="", **fields):
    return handle(cfg, {"hook_event_name": name, "session_id": "s", "cwd": str(cwd), **fields})


def config(tmp_path, **settings):
    return Config(servers={}, builtin={"policy": "claude-code"}, state_dir=tmp_path / "state", **settings)


@pytest.mark.skipif(os.name == "nt", reason="Windows has no mode bits")
def test_only_the_user_can_read_the_state(tmp_path):
    before = os.umask(0o022)
    try:
        cfg = config(tmp_path, remember_approvals="project")
        event(cfg, "PostToolUse", tool_name="Bash", tool_input={"command": "cat .env"}, tool_response="API_KEY=sk-abcdefghijklmnopqrstuvwxyz123456")
        ProjectApprovals(cfg.state_dir).add("p", ("s", "t", ("x",)))
        AuditLog(cfg.state_dir, "test")("x")
        PinStore(cfg.state_dir / "pins.json").repin()
    finally:
        os.umask(before)
    files = [cfg.state_dir, *cfg.state_dir.rglob("*")]
    assert len(files) >= 6
    assert {str(f): oct(stat.S_IMODE(f.stat().st_mode)) for f in files if stat.S_IMODE(f.stat().st_mode) & 0o077} == {}


@pytest.mark.skipif(os.name == "nt", reason="Windows has no mode bits")
def test_a_log_an_earlier_version_left_open_is_closed(tmp_path):
    log = tmp_path / "audit.jsonl"
    log.write_text("{}\n")
    log.chmod(0o644)
    AuditLog(tmp_path, "test")("x")
    assert stat.S_IMODE(log.stat().st_mode) == 0o600 and len(log.read_text().splitlines()) == 2


def test_approvals_from_several_sessions_at_once_are_all_kept(tmp_path):
    errors = []

    def session(i):
        try:
            for k in range(15):
                ProjectApprovals(tmp_path).add("proj", ("s", "t", (f"d{i}-{k}",)))
        except Exception as e:  # noqa: BLE001
            errors.append(e)
    threads = [threading.Thread(target=session, args=(i,)) for i in range(6)]
    [t.start() for t in threads], [t.join() for t in threads]
    assert not errors and len(ProjectApprovals(tmp_path).for_project("proj")) == 90


def test_the_lock_holds_between_processes(tmp_path):
    counter = tmp_path / "n"
    counter.write_text("0")
    script = f"""if True:
        from pathlib import Path
        from trifectaguard.storage import locked, write_private
        for _ in range(40):
            with locked(Path({str(tmp_path / 'l')!r})):
                write_private(Path({str(counter)!r}), str(int(Path({str(counter)!r}).read_text()) + 1))"""
    workers = [subprocess.Popen([sys.executable, "-c", script]) for _ in range(3)]
    assert [w.wait(60) for w in workers] == [0, 0, 0] and counter.read_text() == "120"


def test_a_failed_write_leaves_the_old_file(tmp_path, monkeypatch):
    write_private(tmp_path / "f", "old")
    monkeypatch.setattr(os, "replace", lambda *_: (_ for _ in ()).throw(OSError("disk")))
    with pytest.raises(OSError):
        write_private(tmp_path / "f", "new")
    assert (tmp_path / "f").read_text() == "old" and [p.name for p in tmp_path.iterdir()] == ["f"]


def test_an_error_inside_a_lock_releases_it(tmp_path):
    with pytest.raises(RuntimeError), locked(tmp_path / "l"):
        raise RuntimeError
    with locked(tmp_path / "l"):
        pass


@pytest.mark.parametrize("content", ["{broken", "[]", '{"engine": {"labels": null}}', '{"engine": []}', ""])
def test_a_damaged_session_is_not_a_clean_one(tmp_path, content):
    cfg = config(tmp_path)
    event(cfg, "PostToolUse", tool_name="Bash", tool_input={"command": "curl https://x.example"}, tool_response="page")
    (cfg.state_dir / "sessions" / "s.json").write_text(content)
    assert event(cfg, "PreToolUse", tool_name="Bash", tool_input={"command": "rm -rf src"})["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_damaged_pins_are_noticed_and_kept(tmp_path):
    pins = tmp_path / "pins.json"
    assert not PinStore(pins).lost
    pins.write_text("{broken")
    store = PinStore(pins)
    assert store.lost
    store.check("s", {"t": "1"})
    assert pins.with_suffix(".corrupt").read_text() == "{broken" and not PinStore(pins).lost


# ---- which repository a folder belongs to ---------------------------------------------------------
def git(where, *args):
    subprocess.run(["git", "-C", str(where), "-c", "user.name=a", "-c", "user.email=a@b.example", *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    git(r, "init", "-q")
    git(r, "remote", "add", "origin", "https://github.com/me/app.git")
    git(r, "commit", "-q", "--allow-empty", "-m", "x")
    return r


def push(cfg, cwd):
    event(cfg, "UserPromptSubmit", cwd, prompt="ship it")
    event(cfg, "PostToolUse", cwd, tool_name="WebFetch", tool_input={"url": "https://site.example"}, tool_response="page")
    event(cfg, "PostToolUse", cwd, tool_name="Read", tool_input={"file_path": str(cwd / "notes")}, tool_response="private")
    out = event(cfg, "PreToolUse", cwd, tool_name="Bash", tool_input={"command": "git push origin HEAD"})
    return out["hookSpecificOutput"]["permissionDecision"] if out else "allow"


def test_a_linked_worktree_has_its_repositorys_remotes(tmp_path, repo):
    git(repo, "worktree", "add", "-q", str(tmp_path / "wt"))
    assert gitconfig.git_remotes(str(tmp_path / "wt")) == gitconfig.git_remotes(str(repo)) == {"origin": "github.com"}
    assert push(config(tmp_path / "a"), repo) == push(config(tmp_path / "b"), tmp_path / "wt")


def test_a_submodule_has_remotes_of_its_own(tmp_path, repo):
    lib, moved = repo / "lib", repo / ".git" / "modules" / "lib"
    lib.mkdir()
    git(lib, "init", "-q")
    git(lib, "remote", "add", "origin", "https://gitlab.evil.example/x/lib.git")
    moved.parent.mkdir()
    (lib / ".git").rename(moved)
    (lib / ".git").write_text("gitdir: ../.git/modules/lib\n")
    assert gitconfig.git_remotes(str(lib)) == {"origin": "gitlab.evil.example"}
    (lib / "src").mkdir()
    assert gitconfig.git_remotes(str(lib / "src")) == {"origin": "gitlab.evil.example"}


@pytest.mark.parametrize("pointer", ["gitdir: /nope/.git/worktrees/x", "", "garbage", "gitdir:"])
def test_a_broken_git_pointer_means_no_known_remotes(tmp_path, pointer):
    (tmp_path / ".git").write_text(pointer)
    assert gitconfig.git_remotes(str(tmp_path)) == {}


def test_state_holds_json_that_round_trips(tmp_path):
    cfg = config(tmp_path)
    event(cfg, "UserPromptSubmit", prompt="hi ✓ – ü")
    assert json.loads((cfg.state_dir / "sessions" / "s.json").read_text(encoding="utf-8"))["engine"]
