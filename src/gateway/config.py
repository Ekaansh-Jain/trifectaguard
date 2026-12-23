"""
Gateway configuration, shared by the MCP proxy (gateway.py) and the Claude Code
hooks (hook.py). Kept free of MCP imports so a hook, which is a fresh process
per tool call, starts fast.
"""
import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .engine import DEFAULT_FLOWS
from .rules import ServerPolicy


class ConfigError(Exception):
    """A config problem, explained in one line."""


@dataclass
class Config:
    servers: dict  # name -> {command, args, env, cwd, policy, vars}; hooks only need policy/vars
    state_dir: Path = Path("~/.mcp-gateway").expanduser()
    mode: str = "enforce"  # enforce | monitor
    ask_fallback: str = "block"  # proxy only: when the client can't show approval prompts
    on_tool_change: str = "block"  # proxy only: block | warn
    strict_links: bool = True  # with private data in session, opening attacker-supplied links asks
    remember_approvals: str = "session"  # hooks: "project" keeps approved destinations across sessions
    # Credentials count as read only when they look like credentials (not `keyboard = …` in source code):
    # "strict" | "permissive" (any NAME containing KEY/TOKEN/AUTH…: the earlier behaviour)
    secret_scan: str = "strict"
    # What a call does when the session read credentials after untrusted content and the call itself neither
    # reads a credential nor sends to a destination an attacker chose: "ask" | "block" (the earlier behaviour)
    credentials_after_untrusted: str = "ask"
    # Policies bundled for well-known first-party MCP servers you did not configure (the Claude desktop app's
    # own interface tools, its browser). True | False. A server you list yourself always wins.
    bundled_policies: bool = True
    # Hooks, while Claude Code runs in auto mode. A hook's "ask" there replaces the review by Claude Code's own
    # classifier with a prompt. "ask": stop what every mode stops | "quiet": leave a call to the classifier unless
    # it won't review it or can't know what this session does (see automode.py)
    in_auto_mode: str = "ask"
    flows: list = field(default_factory=lambda: list(DEFAULT_FLOWS))
    detector: dict | None = None
    builtin: dict | None = None  # hooks only: policy for Claude Code's own tools (Read, Bash, …)
    base_dir: Path = Path(".")

    @classmethod
    def load(cls, path: str) -> "Config":
        path = Path(path).expanduser().resolve()
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not doc.get("servers") and not doc.get("builtin"):
            raise ValueError("nothing to protect: add servers (MCP) or builtin: {policy: claude-code} (Claude Code)")
        cfg = cls(servers=doc.get("servers") or {}, base_dir=path.parent)
        cfg.state_dir = Path(os.path.expandvars(doc.get("state_dir", str(cfg.state_dir)))).expanduser()
        for key in ("mode", "ask_fallback", "on_tool_change", "detector", "strict_links", "builtin",
                    "remember_approvals", "secret_scan", "credentials_after_untrusted", "bundled_policies", "in_auto_mode"):
            if key in doc:
                setattr(cfg, key, doc[key])
        if "flows" in doc:
            cfg.flows = doc["flows"]
        cfg.validate()
        return cfg

    @classmethod
    def load_checked(cls, path: str) -> "Config":
        """load(), with every policy loaded too and any problem reported as one
        ConfigError line: for commands, where a traceback helps nobody."""
        try:
            cfg = cls.load(path)
            cfg.policies()
            if cfg.builtin:
                cfg.builtin_policy()
            return cfg
        except FileNotFoundError as e:
            raise ConfigError(f"{e.filename or e}: file not found" if e.filename else str(e)) from None
        except yaml.YAMLError as e:
            raise ConfigError(f"{path}: not valid YAML ({str(e).splitlines()[0]})") from None
        except (ValueError, TypeError, KeyError, AttributeError) as e:
            raise ConfigError(f"{path}: {e}") from None

    def validate(self):
        choices = {"mode": ("enforce", "monitor"), "ask_fallback": ("block", "allow"),
                   "on_tool_change": ("block", "warn"), "remember_approvals": ("session", "project"),
                   "secret_scan": ("strict", "permissive"), "credentials_after_untrusted": ("ask", "block"),
                   "in_auto_mode": ("ask", "quiet")}
        for key, allowed in choices.items():
            if getattr(self, key) not in allowed:
                raise ValueError(f"{key} must be {' or '.join(allowed)}, not {getattr(self, key)!r}")
        if not isinstance(self.bundled_policies, bool):
            raise ValueError(f"bundled_policies must be true or false, not {self.bundled_policies!r}")
        if not isinstance(self.servers, dict):
            raise ValueError("servers must be a mapping of server name to settings")
        for name, spec in self.servers.items():
            if not isinstance(spec, dict):
                raise ValueError(f"server {name!r}: expected settings like {{policy: github}}, got {spec!r}")
        if self.builtin is not None and not isinstance(self.builtin, dict):
            raise ValueError("builtin must look like {policy: claude-code}")
        for f in self.flows:
            if not isinstance(f, dict) or f.get("action") not in ("ask", "block", "allow"):
                raise ValueError(f"flow {f.get('name') if isinstance(f, dict) else f!r}: action must be ask, block or allow")

    def engine_options(self) -> dict:
        """FlowEngine settings that come from the config (shared by hooks and the proxy)."""
        return {"strict_links": self.strict_links,
                "strict_secret_scan": self.secret_scan == "strict",
                "soften_session_secret": self.credentials_after_untrusted == "ask"}

    def policy_spec(self, spec: str) -> str:
        """A preset name as is; a policy file path relative to the config file's
        folder (apps start trifectaguard from their own working directory)."""
        s = str(spec)
        if not Path(s).suffix:
            return s
        path = Path(os.path.expandvars(s)).expanduser()
        return str(path if path.is_absolute() else self.base_dir / path)

    def builtin_policy(self) -> ServerPolicy:
        b = self.builtin or {}
        return ServerPolicy.load(self.policy_spec(b.get("policy", "claude-code")), b.get("vars"))

    def policies(self) -> dict:
        """policy: a preset name, a path, or an inline policy (a dict with tools).
        Servers you did not list get a bundled policy when this app knows them (see BUNDLED)."""
        return PolicyMap(self._configured_policies(), self.bundled_policies)

    def _configured_policies(self) -> dict:
        return {
            name: (ServerPolicy.from_dict(s["policy"], s.get("vars"), default_name=name)
                   if isinstance(s["policy"], dict) else ServerPolicy.load(self.policy_spec(s["policy"]), s.get("vars")))
            for name, s in self.servers.items() if s.get("policy")
        }


# MCP servers that ship with the apps people run Claude in, by name (an fnmatch pattern), and the bundled
# policy that describes their tools. Only tools the policy lists are relaxed; the rest stay cautious.
BUNDLED = {"ccd_*": "claude-desktop", "visualize": "claude-desktop", "terminal": "claude-desktop",
           "Claude_Browser": "browser", "claude-in-chrome": "browser"}


class PolicyMap(dict):
    """The policies you configured, plus a bundled one for a well-known server you did not."""

    def __init__(self, configured: dict, bundled: bool = True):
        super().__init__(configured)
        self.bundled = bundled

    def get(self, server, default=None):
        if server in self:
            return self[server]
        if self.bundled:
            for pattern, preset in BUNDLED.items():
                if fnmatch.fnmatchcase(server, pattern):
                    self[server] = ServerPolicy.load(preset)  # kept: a server's policy is looked up on every call
                    return self[server]
        return default
