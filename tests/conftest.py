"""For every test: subprocesses run this checkout's code, and nothing touches the real home directory."""
import os
import shutil
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True, scope="session")
def this_checkout_and_a_throwaway_home():
    # not in the temp folder: deleting things there is harmless, deleting them at home isn't, and tests check both
    home = tempfile.mkdtemp(prefix=".test-home-", dir=ROOT)
    changed = {"HOME": home, "USERPROFILE": home, "PYTHONPATH": str(ROOT / "src")}
    before = {k: os.environ.get(k) for k in (*changed, "CLAUDE_CONFIG_DIR", "CODEX_HOME", "GEMINI_CLI_HOME", "MCP_GATEWAY_CONFIG")}
    for k in before:
        os.environ.pop(k, None)
    os.environ.update(changed)
    yield
    for k, v in before.items():
        os.environ.pop(k, None)
        if v is not None:
            os.environ[k] = v
    shutil.rmtree(home, ignore_errors=True)
