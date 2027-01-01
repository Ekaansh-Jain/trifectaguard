"""Information-flow control for AI agents.

Three ways to run the same engine:
  - library:      `from trifectaguard import Guard` (see guard.py)
  - hooks:        in Claude Code, Codex and Gemini CLI (`trifectaguard setup`)
  - any MCP app:  a proxy in front of your MCP servers (`trifectaguard run -c config.yaml`)
"""
from .config import Config, ConfigError
from .engine import FlowEngine, Verdict
from .guard import Approval, ApprovalRequest, Blocked, Guard, Refusal, ask_in_terminal
from .rules import ServerPolicy

__version__ = "0.1.7"

__all__ = ["Approval", "ApprovalRequest", "Blocked", "Config", "ConfigError", "FlowEngine", "Guard", "Refusal", "ServerPolicy",
           "Verdict", "ask_in_terminal"]
