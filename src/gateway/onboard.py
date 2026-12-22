"""
`trifectaguard setup` and `uninstall`: protect Claude Code, Codex or Gemini CLI with one command, and undo it with one.

setup writes a small config (~/.mcp-gateway/hooks.yaml; codex.yaml, gemini.yaml), merges the hooks into the app's settings (keeping a
.bak) and runs the installed hook once to prove it starts. It never overwrites a config you already have.
"""
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path

import yaml

from .agents import app_dir
from .config import Config, ConfigError
from .scan import _identify, _load_json

FULL_EXAMPLE = "https://github.com/Ekaansh-Jain/trifectaguard/blob/main/hooks.example.yaml"


def ephemeral(prefix: str | None = None) -> bool:
    """Running from uvx's or `pipx run`'s throwaway environment, which hooks must not point at: once the cache
    is cleaned the hook command no longer exists, and Claude Code carries on without it."""
    p = str(prefix or sys.prefix).replace("\\", "/")
    return "/archive-v" in p or "/uv/cache/" in p or "/pipx/.cache/" in p


def claude_servers(home: Path, cwd: Path) -> dict:
    """{server name as tools carry it: preset or None} for the MCP servers Claude Code has here."""
    cj = _load_json(home / ".claude.json") or {}
    project = (cj.get("projects") or {}).get(str(cwd))
    groups = [cj.get("mcpServers"), project.get("mcpServers") if isinstance(project, dict) else None,
              (_load_json(cwd / ".mcp.json") or {}).get("mcpServers")]
    return {re.sub(r"[^A-Za-z0-9_-]", "_", name): _identify(spec)
            for g in groups if isinstance(g, dict) for name, spec in g.items() if isinstance(spec, dict)}


def app_servers(app, home: Path, cwd: Path) -> dict:
    """The same for Codex or Gemini CLI."""
    from .scan import app_config
    out = {}
    for path in (app_dir(app, home), cwd / app.home):
        doc, _ = app_config(app, path)
        servers = (doc or {}).get("mcp_servers" if app.key == "codex" else "mcpServers")
        for name, spec in servers.items() if isinstance(servers, dict) else []:
            if isinstance(spec, dict):
                out[re.sub(r"[^A-Za-z0-9_-]", "_", name)] = _identify(spec)
    return out


def config_text(servers: dict, mode: str, policy: str = "claude-code") -> str:
    known = {n: p for n, p in servers.items() if p}
    unknown = sorted(n for n, p in servers.items() if not p)
    lines = ["# Written by `trifectaguard setup`. Every option, explained: " + FULL_EXAMPLE,
             f"mode: {mode}          # monitor (only log what it would stop) | enforce",
             "remember_approvals: project   # a destination you approve in a project isn't asked again there",
             f"builtin: {{policy: {policy}}}", "servers:" + ("" if known else " {}")]
    if policy == "claude-code":
        lines.insert(-1, "# in_auto_mode: quiet        # in Claude Code's auto mode, stop only what its own classifier can't judge")
    lines += [f"  {json.dumps(n)}: {{policy: {p}}}" for n, p in sorted(known.items())]
    if unknown:
        lines += ["# No preset for these: treated as untrusted, with an unknown destination. To describe one:",
                  "#   trifectaguard draft-policy -c CONFIG --server NAME", "#   " + ", ".join(unknown)]
    return "\n".join(lines) + "\n"


def set_mode(path: Path, mode: str) -> bool:
    """Change `mode:` in an existing config, leaving everything else (comments too) as it is."""
    text = path.read_text(encoding="utf-8")
    new, n = re.subn(r"(?m)^mode:[ \t]*\w+", f"mode: {mode}", text, count=1)
    if not n:
        new = f"mode: {mode}\n" + text
    if new != text:
        path.write_text(new, encoding="utf-8")
    return new != text


def try_hook(command: str, cfg: Config, event: str = "PreToolUse", tool: str = "Bash") -> str | None:
    """Run the installed command the way the app does; returns the problem, or None when it works."""
    sid = f"setup-check-{uuid.uuid4().hex[:8]}"
    event = {"session_id": sid, "cwd": str(Path.cwd()), "hook_event_name": event, "tool_name": tool,
             "tool_use_id": "t", "tool_input": {"command": "echo hello"}}
    try:
        # "& " is PowerShell's (Gemini CLI on Windows); this runs in cmd.exe there
        r = subprocess.run(command.removeprefix("& "), shell=True, input=json.dumps(event), capture_output=True, text=True,
                           encoding="utf-8", timeout=30)
    except subprocess.TimeoutExpired:
        return "it took longer than 30 seconds"
    finally:
        for ext in (".json", ".lock"):
            (cfg.state_dir / "sessions" / (sid + ext)).unlink(missing_ok=True)
    return None if r.returncode == 0 and not r.stdout.strip() else (r.stderr or r.stdout).strip()[-400:] or f"exit {r.returncode}"


def ours(handler: dict) -> bool:
    cmd = str(handler.get("command", ""))
    return " hook -c " in cmd and ("trifectaguard" in cmd or "src.gateway" in cmd)


def without_ours(groups) -> list:
    """Hook groups with trifectaguard's handlers taken out; everyone else's stay as they are."""
    kept = []
    for g in groups or []:
        if isinstance(g, dict) and isinstance(g.get("hooks"), list):
            hooks = [h for h in g["hooks"] if not (isinstance(h, dict) and ours(h))]
            if not hooks and g["hooks"]:
                continue
            g = {**g, "hooks": hooks}
        kept.append(g)
    return kept


def remove_hooks(settings: Path) -> bool:
    """Take trifectaguard's hooks out of a settings file (keeping a .bak); False when there were none."""
    if not settings.exists():
        return False
    text = settings.read_text(encoding="utf-8-sig")
    try:
        doc = json.loads(text) if text.strip() else {}
    except ValueError as e:
        raise ConfigError(f"{settings} isn't valid JSON ({e}); remove the trifectaguard hooks by hand") from None
    hooks = doc.get("hooks") if isinstance(doc, dict) else None
    if not isinstance(hooks, dict):
        return False
    new = {}
    for event, groups in hooks.items():
        kept = without_ours(groups) if isinstance(groups, list) else groups
        if kept or not groups:
            new[event] = kept
    if new == hooks:
        return False
    if new:
        doc["hooks"] = new
    else:
        doc.pop("hooks")
    settings.with_name(settings.name + ".bak").write_text(text, encoding="utf-8")
    tmp = settings.with_name(settings.name + ".tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    tmp.replace(settings)
    return True


def hook_mode(settings_doc: dict) -> str | None:
    """The mode of the trifectaguard hooks in a settings document: enforce, monitor, or None when there are none."""
    hooks = settings_doc.get("hooks")
    for groups in hooks.values() if isinstance(hooks, dict) else []:
        for g in groups if isinstance(groups, list) else []:
            for h in (g.get("hooks") or []) if isinstance(g, dict) else []:
                if isinstance(h, dict) and ours(h):
                    m = re.search(r' hook -c (?:"((?:[^"\\]|\\.)*)"|(\S+))', h["command"])
                    path = re.sub(r"\\(.)", r"\1", m.group(1)) if m and m.group(1) else m.group(2) if m else ""
                    try:
                        doc = yaml.safe_load(Path(path).expanduser().read_text(encoding="utf-8")) or {}
                    except (OSError, ValueError, yaml.YAMLError):
                        return "enforce"  # an unreadable config makes the hook ask on every call
                    return "monitor" if isinstance(doc, dict) and doc.get("mode") == "monitor" else "enforce"
    return None
