"""
Configuration, shared by the MCP proxy, the hooks and Guard.from_config(). Kept free of MCP imports so a hook, which is a
fresh process per tool call, starts fast.
"""
import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .flows import DEFAULT_FLOWS, check_flows, did_you_mean
from .rules import ServerPolicy


class ConfigError(Exception):
    """A config problem, explained in one line."""


CHOICES = {"mode": ("enforce", "monitor"), "ask_fallback": ("block", "allow"), "on_tool_change": ("block", "warn"),
           "remember_approvals": ("session", "project"), "secret_scan": ("strict", "permissive"),
           "credentials_after_untrusted": ("ask", "block"), "in_auto_mode": ("ask", "quiet")}
SWITCHES = ("strict_links", "bundled_policies")
SETTINGS = {*CHOICES, *SWITCHES, "servers", "builtin", "state_dir", "flows", "detector"}
SERVER_SETTINGS = {"command", "args", "env", "cwd", "url", "headers", "transport", "policy", "vars"}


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
    warnings: list = field(default_factory=list)  # settings that do nothing, such as a misspelled one

    @classmethod
    def load(cls, path: str) -> "Config":
        path = Path(path).expanduser().resolve()
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(doc, dict):
            raise ValueError("expected settings such as `mode: monitor`")
        if not doc.get("servers") and not doc.get("builtin"):
            raise ValueError("nothing to protect: add servers (MCP) or builtin: {policy: claude-code} (Claude Code)")
        cfg = cls(servers=doc.get("servers") or {}, base_dir=path.parent)
        cfg.state_dir = Path(os.path.expandvars(doc.get("state_dir", str(cfg.state_dir)))).expanduser()
        for key in SETTINGS & set(doc) - {"servers", "state_dir"}:
            setattr(cfg, key, doc[key])
        cfg.validate()
        cfg.warnings = [f"{path}: unknown setting {key!r} does nothing{did_you_mean(key, SETTINGS)}" for key in doc if key not in SETTINGS]
        cfg.warnings += [f"{path}: server {name}: unknown setting {key!r} does nothing{did_you_mean(key, SERVER_SETTINGS)}"
                         for name, spec in cfg.servers.items() for key in spec if key not in SERVER_SETTINGS]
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
        for key, allowed in CHOICES.items():
            if getattr(self, key) not in allowed:
                raise ValueError(f"{key} must be {' or '.join(allowed)}, not {getattr(self, key)!r}")
        for key in SWITCHES:
            if not isinstance(getattr(self, key), bool):  # the text "no" would count as yes
                raise ValueError(f"{key} must be true or false, not {getattr(self, key)!r}")
        if not isinstance(self.servers, dict):
            raise ValueError("servers must be a mapping of server name to settings")
        for name, spec in self.servers.items():
            if not isinstance(spec, dict):
                raise ValueError(f"server {name!r}: expected settings like {{policy: github}}, got {spec!r}")
        if self.builtin is not None and not isinstance(self.builtin, dict):
            raise ValueError("builtin must look like {policy: claude-code}")
        if self.detector is not None and not isinstance(self.detector, dict):
            raise ValueError("detector must look like {path: detector-final}")
        self.flows = check_flows(self.flows)

    def engine_options(self) -> dict:
        """FlowEngine settings that come from the config (shared by the hooks, the proxy and the library)."""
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
