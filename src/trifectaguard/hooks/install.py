"""
Putting the hooks into an app's settings file, and taking them out again. Other settings and other hooks stay as they are,
and the previous file is kept as .bak.
"""
import json
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

import yaml

from ..config import Config, ConfigError
from .agents import GEMINI, App, app_dir

CLAUDE_EVENTS = ("UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure")
TIMEOUT_S = 30


# ---- the commands to install --------------------------------------------------------
def shell_path(path) -> str:
    """A path as one shell word. Claude Code runs hook commands through a shell,
    so a space ("My Project", "C:\\Users\\John Smith") would split it and the hook
    would fail as a non-blocking error: unprotected without anyone noticing.
    Double quotes work in bash, zsh and cmd.exe; Windows paths use forward
    slashes, which Python accepts and no shell treats as an escape."""
    p = str(path)
    if os.name == "nt":
        p = p.replace("\\", "/")
    if re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]+", p):
        return p
    return '"' + re.sub(r'(["$`\\])', r"\\\1", p) + '"'


def _start() -> str:
    """The command that runs this copy of trifectaguard. One that isn't installed (a checkout on PYTHONPATH) has to be
    told where it is, since the app starts the hook in a folder and an environment of its own."""
    package = Path(__file__).resolve().parents[1]
    command = f"{shell_path(sys.executable)} -m {package.name}"
    if package.parent.name == "src":
        command = f"cd {shell_path(package.parent)} && {command}"
    return command


def fail_closed(app: App, command: str, config: str) -> str:
    """Block the call when the hook can't start (Python or the package is gone): both apps take exit 2 as "block", any
    other failure as "go ahead". Not in monitor mode, which never blocks. The mode is read when it happens, so the
    command stays the same and Codex doesn't ask for the hook to be trusted again after `setup --enforce`."""
    if os.name == "nt":  # cmd.exe and PowerShell 5 share no syntax for this
        return command
    message = (f"[trifectaguard] the hook could not run, so this call was blocked. To remove it: trifectaguard uninstall "
               f"--app {app.key}, or delete its entries from {app.settings}")
    return f"{command} || grep -Eqs '^mode:[[:space:]]*monitor' {config} || {{ echo '{message}' >&2; exit 2; }}"


def hooks_block(app: App, command: str, config: str) -> dict:
    """The app's "hooks" block that runs `command` for every prompt and tool call."""
    if os.name == "nt" and app is GEMINI and command.startswith('"'):
        command = "& " + command  # Gemini uses PowerShell there, where a quoted path alone is just a string
    out = {}
    for event, claude in app.events.items():
        run = fail_closed(app, command, config) if claude == "PreToolUse" else command
        if app is GEMINI and claude != "PreToolUse" and os.name != "nt":
            # Gemini takes any exit code but 0 and 1 for "block": a missing Python (127) would refuse every prompt
            run += " || exit 1"
        handler = {"type": "command", "command": run, "timeout": app.timeout}
        if app is GEMINI:
            handler["name"] = "trifectaguard"
        out[event] = [{"hooks": [handler]} if claude == "UserPromptSubmit" else {"matcher": "*", "hooks": [handler]}]
    return {"hooks": out}


def hooks_snippet(config_path, app: App | None = None) -> dict:
    """The "hooks" block of the app's settings file that runs hook mode for every tool. app: None for Claude Code."""
    config = shell_path(Path(config_path).expanduser().resolve())
    command = f"{_start()} hook -c {config}"
    if app:
        return hooks_block(app, f"{command} --app {app.key}", config)
    handler = [{"type": "command", "command": command, "timeout": TIMEOUT_S}]
    return {"hooks": {event: [{"hooks": handler} if event == "UserPromptSubmit" else {"matcher": "*", "hooks": handler}]
                      for event in CLAUDE_EVENTS}}


# ---- the settings file ----------------------------------------------------------------
def settings_file(project: bool, app: App | None = None) -> Path:
    if app:
        return (Path.cwd() / app.home if project else app_dir(app, Path.home())) / app.settings
    return (Path.cwd() if project else Path.home()) / ".claude" / "settings.json"


def _read_settings(settings: Path, otherwise: str) -> tuple[str, dict]:
    """(the text of a settings file, the document in it). otherwise: what to do when it can't be edited."""
    text = settings.read_text(encoding="utf-8-sig")
    try:
        doc = json.loads(text) if text.strip() else {}
    except ValueError as e:
        raise ConfigError(f"{settings} isn't valid JSON ({e}); {otherwise}") from None
    return text, doc


def _replace_settings(settings: Path, doc: dict, before: str | None):
    """Write the document, keeping the previous text as .bak. The file is the app's own, so it keeps its permissions."""
    settings.parent.mkdir(parents=True, exist_ok=True)
    if before is not None:
        settings.with_name(settings.name + ".bak").write_text(before, encoding="utf-8")
    tmp = settings.with_name(settings.name + ".tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    if settings.exists():
        tmp.chmod(settings.stat().st_mode & 0o777)
    tmp.replace(settings)


def is_ours(handler: dict) -> bool:
    command = str(handler.get("command", ""))
    return " hook -c " in command and ("trifectaguard" in command or "src.gateway" in command)


def without_ours(groups) -> list:
    """Hook groups with trifectaguard's handlers taken out; everyone else's stay as they are."""
    kept = []
    for g in groups or []:
        if isinstance(g, dict) and isinstance(g.get("hooks"), list):
            hooks = [h for h in g["hooks"] if not (isinstance(h, dict) and is_ours(h))]
            if not hooks and g["hooks"]:
                continue
            g = {**g, "hooks": hooks}
        kept.append(g)
    return kept


def write_hooks(settings: Path, snippet: dict, reload: str = "Restart Claude Code (or open /hooks) to load them.") -> str:
    """Merge trifectaguard's hooks into a settings file: other settings and other hooks stay, and an earlier
    trifectaguard entry is replaced, so running this twice changes nothing."""
    text, doc = None, {}
    if settings.exists():
        text, doc = _read_settings(settings, "fix it first, or paste the output of `hooks-snippet` without --write by hand")
        if not isinstance(doc, dict) or not isinstance(doc.get("hooks", {}), dict):
            raise ConfigError(f"{settings}: unexpected layout; paste the output of `hooks-snippet` by hand")
    hooks = doc.setdefault("hooks", {})
    for event, groups in snippet["hooks"].items():
        hooks[event] = without_ours(hooks.get(event)) + groups
    _replace_settings(settings, doc, text)
    backup = f" (previous version: {settings.name}.bak)" if settings.with_name(settings.name + ".bak").exists() else ""
    return f"trifectaguard hooks written to {settings}{backup}.\n{reload}"


def remove_hooks(settings: Path) -> bool:
    """Take trifectaguard's hooks out of a settings file; False when there were none."""
    if not settings.exists():
        return False
    text, doc = _read_settings(settings, "remove the trifectaguard hooks by hand")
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
    _replace_settings(settings, doc, text)
    return True


# ---- what is installed --------------------------------------------------------------------
def _our_commands(settings_doc: dict) -> dict[str, str]:
    """{event: the command of trifectaguard's hook} in a settings document."""
    hooks = settings_doc.get("hooks")
    return {event: h["command"] for event, groups in (hooks.items() if isinstance(hooks, dict) else [])
            for g in (groups if isinstance(groups, list) else []) if isinstance(g, dict)
            for h in (g.get("hooks") or []) if isinstance(h, dict) and is_ours(h)}


def hook_mode(settings_doc: dict) -> str | None:
    """The mode of the trifectaguard hooks in a settings document: enforce, monitor, or None when there are none."""
    for command in _our_commands(settings_doc).values():
        m = re.search(r' hook -c (?:"((?:[^"\\]|\\.)*)"|(\S+))', command)
        path = re.sub(r"\\(.)", r"\1", m.group(1)) if m and m.group(1) else m.group(2) if m else ""
        try:
            doc = yaml.safe_load(Path(path).expanduser().read_text(encoding="utf-8")) or {}
        except (OSError, ValueError, yaml.YAMLError):
            return "enforce"  # an unreadable config makes the hook ask on every call
        return "monitor" if isinstance(doc, dict) and doc.get("mode") == "monitor" else "enforce"
    return None


def missing_events(settings_doc: dict) -> list[str]:
    """Claude Code events that this version hooks and an earlier one, still installed, did not."""
    installed = _our_commands(settings_doc)
    return [e for e in CLAUDE_EVENTS if e not in installed] if installed else []


def try_hook(command: str, cfg: Config, event: str = "PreToolUse", tool: str = "Bash") -> str | None:
    """Run the installed command the way the app does; returns the problem, or None when it works."""
    sid = f"setup-check-{uuid.uuid4().hex[:8]}"
    data = {"session_id": sid, "cwd": str(Path.cwd()), "hook_event_name": event, "tool_name": tool,
            "tool_use_id": "t", "tool_input": {"command": "echo hello"}}
    try:
        # "& " is PowerShell's (Gemini CLI on Windows); this runs in cmd.exe there
        r = subprocess.run(command.removeprefix("& "), shell=True, input=json.dumps(data), capture_output=True, text=True,
                           encoding="utf-8", timeout=TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return f"it took longer than {TIMEOUT_S} seconds"
    finally:
        for ext in (".json", ".lock"):
            (cfg.state_dir / "sessions" / (sid + ext)).unlink(missing_ok=True)
    return None if r.returncode == 0 and not r.stdout.strip() else (r.stderr or r.stdout).strip()[-400:] or f"exit {r.returncode}"
