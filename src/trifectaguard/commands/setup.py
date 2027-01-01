"""
`trifectaguard setup` and `uninstall`: protect Claude Code, Codex or Gemini CLI with one command, and undo it with one.

setup writes a small config (~/.mcp-gateway/hooks.yaml; codex.yaml, gemini.yaml), merges the hooks into the app's settings (keeping a
.bak) and runs the installed hook once to prove it starts. It never overwrites a config you already have.
"""
import json
import re
import sys
from pathlib import Path

from ..config import Config, ConfigError
from ..hooks.agents import app_dir
from ..hooks.install import hooks_snippet, settings_file, try_hook, write_hooks
from .scan import app_config, identify, load_json

FULL_EXAMPLE = "https://github.com/Ekaansh-Jain/trifectaguard/blob/main/hooks.example.yaml"


def ephemeral(prefix: str | None = None) -> bool:
    """Running from uvx's or `pipx run`'s throwaway environment, which hooks must not point at: once the cache
    is cleaned the hook command no longer exists, and Claude Code carries on without it."""
    p = str(prefix or sys.prefix).replace("\\", "/")
    return "/archive-v" in p or "/uv/cache/" in p or "/pipx/.cache/" in p


def claude_servers(home: Path, cwd: Path) -> dict:
    """{server name as tools carry it: preset or None} for the MCP servers Claude Code has here."""
    cj = load_json(home / ".claude.json") or {}
    project = (cj.get("projects") or {}).get(str(cwd))
    groups = [cj.get("mcpServers"), project.get("mcpServers") if isinstance(project, dict) else None,
              (load_json(cwd / ".mcp.json") or {}).get("mcpServers")]
    return {re.sub(r"[^A-Za-z0-9_-]", "_", name): identify(spec)
            for g in groups if isinstance(g, dict) for name, spec in g.items() if isinstance(spec, dict)}


def app_servers(app, home: Path, cwd: Path) -> dict:
    """The same for Codex or Gemini CLI."""
    out = {}
    for path in (app_dir(app, home), cwd / app.home):
        doc, _ = app_config(app, path)
        servers = (doc or {}).get("mcp_servers" if app.key == "codex" else "mcpServers")
        for name, spec in servers.items() if isinstance(servers, dict) else []:
            if isinstance(spec, dict):
                out[re.sub(r"[^A-Za-z0-9_-]", "_", name)] = identify(spec)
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


def setup(mode: str | None, project: bool, config: str | None = None, app=None):
    """One command from installed to running in Claude Code, or in `app` (an agents.App)."""
    label = app.label if app else "Claude Code"
    if ephemeral():
        raise ConfigError("this is a temporary copy (uvx / pipx run), and the hooks need one that stays. Install it, "
                          "then run setup again:\n  uv tool install trifectaguard     (or: pipx install trifectaguard)")
    # a config per app: switching one to blocking doesn't switch the others
    path = Path(config or f"~/.mcp-gateway/{app.key if app else 'hooks'}.yaml").expanduser().resolve()
    if path.exists():
        changed = set_mode(path, mode) if mode else False
        print(f"config:  {path}  (already there; " + (f"mode is now {mode})" if changed else "left as it is)"))
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        servers = app_servers(app, Path.home(), Path.cwd()) if app else claude_servers(Path.home(), Path.cwd())
        path.write_text(config_text(servers, mode or "monitor", app.builtin if app else "claude-code"), encoding="utf-8")
        print(f"config:  {path}")
    cfg = Config.load_checked(path)
    for warning in cfg.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    if app and (cfg.builtin or {}).get("policy", "claude-code") == "claude-code":
        raise ConfigError(f"{path} is a Claude Code config; {app.label} needs its own, with builtin: {{policy: {app.builtin}}}")
    snippet = hooks_snippet(path, app)
    for event in app.events if app else ["PreToolUse"]:
        command = snippet["hooks"][event][0]["hooks"][0]["command"]
        problem = try_hook(command, cfg, event, "run_shell_command" if app and app.key == "gemini" else "Bash")
        if problem:
            raise ConfigError(f"the hook doesn't run on this machine, so nothing was added to {label}: {problem}")
    print("hooks:   " + write_hooks(settings_file(project, app), snippet, *([app.reload] if app else [])))
    flag = (f" --app {app.key}" if app else "") + (" --project" if project else "")
    if cfg.mode == "monitor":
        print(f"\nIt is WATCHING, NOT BLOCKING: what it would have stopped goes to {cfg.state_dir / 'audit.jsonl'}.\n"
              + ("" if app else "  see what that would have been on your past sessions:  trifectaguard replay --all\n") +
              f"  start blocking:                                       trifectaguard setup --enforce{flag}")
    else:
        print("\nIt is BLOCKING. To only watch instead: trifectaguard setup --monitor" + flag)
    print(f"  remove it:                                            trifectaguard uninstall{flag}")
