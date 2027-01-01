"""`demo`, `setup` and `uninstall`: what a new user runs first."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from trifectaguard.commands import demo, scan, setup
from trifectaguard.hooks import install

ROOT = Path(__file__).resolve().parent.parent
MINE = {"matcher": "Bash", "hooks": [{"type": "command", "command": "mine.sh"}]}


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "my home"  # a space on purpose
    (h / ".claude").mkdir(parents=True)
    (h / ".claude" / "settings.json").write_text(json.dumps({"model": "opus", "hooks": {"PreToolUse": [MINE]}}))
    (h / ".claude.json").write_text(json.dumps({"mcpServers": {
        "gh": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]}, "odd one": {"command": "x"}}}))
    return h


def cli(home, *args):
    env = {**os.environ, "HOME": str(home), "USERPROFILE": str(home), "PYTHONPATH": str(ROOT / "src"), "PYTHONIOENCODING": "utf-8"}
    return subprocess.run([sys.executable, "-m", "trifectaguard", *args], capture_output=True, text=True,
                          encoding="utf-8", env=env, cwd=home)


def settings(home):
    return json.loads((home / ".claude" / "settings.json").read_text())


def test_demo_comes_out_as_documented():
    text, good = demo.run()
    assert good and text.count("STOPS and asks you") == 2 and text.count("BLOCKED") == 1
    assert text.count("runs, no prompt") == 3 and "\033" not in text


def test_setup_enforce_and_uninstall(home):
    r = cli(home, "setup")
    assert r.returncode == 0 and "WATCHING, NOT BLOCKING" in r.stdout, r.stdout + r.stderr
    cfg = home / ".mcp-gateway" / "hooks.yaml"
    doc = yaml.safe_load(cfg.read_text())
    assert doc["mode"] == "monitor" and doc["servers"] == {"gh": {"policy": "github"}} and "odd_one" in cfg.read_text()
    assert settings(home)["hooks"]["PreToolUse"][0] == MINE and len(settings(home)["hooks"]["PreToolUse"]) == 2
    assert not list((home / ".mcp-gateway" / "sessions").glob("setup-check*"))

    cfg.write_text(cfg.read_text() + "# my own note\n")
    r = cli(home, "setup", "--enforce")
    assert r.returncode == 0 and "It is BLOCKING" in r.stdout, r.stdout + r.stderr
    assert yaml.safe_load(cfg.read_text())["mode"] == "enforce" and "# my own note" in cfg.read_text()
    assert len(settings(home)["hooks"]["PreToolUse"]) == 2  # replaced, not added twice
    assert cli(home, "setup").returncode == 0 and yaml.safe_load(cfg.read_text())["mode"] == "enforce"

    assert cli(home, "uninstall").returncode == 0
    assert settings(home) == {"model": "opus", "hooks": {"PreToolUse": [MINE]}}
    assert "no trifectaguard hooks" in cli(home, "uninstall").stdout and cfg.exists()


def test_scan_does_not_call_monitor_mode_protected(home, tmp_path):
    def claude():
        return next(a for a in scan.discover(home, tmp_path)[0] if a.name == "Claude Code")
    assert cli(home, "setup").returncode == 0
    assert not claude().protected and any("monitor mode" in n for n in claude().notes)
    assert cli(home, "setup", "--enforce").returncode == 0
    assert claude().protected


def test_a_hook_that_cannot_run_changes_nothing(home, tmp_path):
    from trifectaguard.config import Config
    cfg = Config(servers={}, builtin={"policy": "claude-code"}, state_dir=tmp_path / "s")
    assert install.try_hook("exit 3", cfg)


def test_setup_refuses_a_broken_settings_file(home):
    (home / ".claude" / "settings.json").write_text("{not json")
    r = cli(home, "setup")
    assert r.returncode != 0 and "isn't valid JSON" in r.stderr
    assert (home / ".claude" / "settings.json").read_text() == "{not json"


@pytest.mark.parametrize("prefix,temporary", [
    ("/Users/a/.cache/uv/archive-v0/x1", True), ("C:\\Users\\a\\AppData\\Local\\uv\\cache\\archive-v0\\x", True),
    ("/home/a/.local/pipx/.cache/abc", True), ("/home/a/.local/share/uv/tools/trifectaguard", False),
    ("/home/a/.local/pipx/venvs/trifectaguard", False), ("/usr", False)])
def test_temporary_environments_are_recognised(prefix, temporary):
    assert setup.ephemeral(prefix) is temporary
