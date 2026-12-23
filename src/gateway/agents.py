"""
Codex and Gemini CLI hook modes: translate their hook events to the shape hook.handle() takes (Claude Code's), and
its decision back to theirs.

  their event                                    → handle()           → what they are told
  Codex  UserPromptSubmit, PreToolUse, PostToolUse  same names            Codex's deny shape
  Gemini BeforeAgent, BeforeTool, AfterTool         UserPromptSubmit, …   {"decision": "deny", "reason": …}

What differs from Claude Code, and what is done about it:
  - No usable "ask". Codex runs the call when a hook answers "ask". Gemini CLI 0.46 has an undocumented one, but it
    replaces the user's own `deny` rules with a prompt, and a version without it would run the call. So an ask is a
    deny plus a code the user types to approve (hook.stopped).
  - A hook that crashes or times out lets the call through. The installed command turns "didn't start" into a block
    (fail_closed), and the hook gives itself less time than the app does (DEADLINE_S).
  - `prompt` isn't only what the user typed: Gemini puts the contents of `@file` in it, `codex exec` puts piped stdin,
    the Codex IDE extension puts the editor selection. Only the user's part is trusted; the rest counts as read.
  - Codex runs no hook for its hosted web search, so the session transcript is checked for one.
"""
import json
import mmap
import os
import re
import shlex
import signal
import sys
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .hook import decision, handle, prune

DEADLINE_S = 25  # the apps are told 30


@dataclass(frozen=True)
class App:
    key: str  # --app
    label: str
    builtin: str  # the policy for its own tools, and the server name they go by
    home: str  # its folder under the user's home and in a project
    home_env: str  # overrides where that folder is
    settings: str  # the file in it that holds hooks
    events: dict  # its event name -> Claude Code's
    timeout: int  # 30 seconds, in the unit it expects
    reload: str


CODEX = App("codex", "Codex", "codex", ".codex", "CODEX_HOME", "hooks.json",
            {e: e for e in ("UserPromptSubmit", "PreToolUse", "PostToolUse")}, 30,
            "Now open Codex, run /hooks and trust the trifectaguard hooks. Until you do, Codex SKIPS them.")
GEMINI = App("gemini", "Gemini CLI", "gemini-cli", ".gemini", "GEMINI_CLI_HOME", "settings.json",
             {"BeforeAgent": "UserPromptSubmit", "BeforeTool": "PreToolUse", "AfterTool": "PostToolUse"}, 30_000,
             "Restart Gemini CLI to load them. It runs hooks only in folders you have trusted.")
APPS = {a.key: a for a in (CODEX, GEMINI)}


def app_dir(app: App, home: Path) -> Path:
    """The app's folder for this user. The override variable only counts for the real home, not one being inspected."""
    override = os.environ.get(app.home_env) if home == Path.home() else None
    if override:
        base = Path(override).expanduser()
        return base / app.home if app is GEMINI else base  # GEMINI_CLI_HOME replaces ~, CODEX_HOME replaces ~/.codex
    return home / app.home


# ---- the hooks to install ---------------------------------------------------------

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


# ---- their events → handle() ------------------------------------------------------

def _absolute(path, cwd: str) -> str:
    path = os.path.expanduser(str(path))
    path = os.path.normpath(os.path.join(cwd, path)) if path and cwd else path
    return path.replace("\\", "/") if os.name == "nt" else path  # policies are written with "/"


def _codex_prompt(ev: dict, prompt: str):
    typed, piped, stdin = prompt.partition("\n\n<stdin>\n")  # `codex exec "…" < file`
    if prompt.startswith("<stdin>\n"):
        typed, piped, stdin = "", True, prompt
    attached, text = ([("piped_stdin", {})], stdin) if piped else ([], "")
    if typed.startswith("# Context from my IDE setup:"):
        # the last marker, so a fake one in the selected text can't make the rest of it look typed
        *context, typed = re.split(r"## My request(?: for Codex)?:", typed)
        if not context:
            context, typed = [typed], ""
        context = "".join(context)
        file = re.search(r"^## Active file: (.+)$", context, re.M)
        attached.append(("editor_context", {"file_path": _absolute(file.group(1), ev["cwd"]) if file else ""}))
        text += context
    ev.update(prompt=typed, attached=attached, attached_text=text)


def _gemini_prompt(ev: dict, prompt: str):
    typed, _, files = prompt.partition("\n--- Content from referenced files ---")
    names = re.findall(r"^Content from @(.+):$", files, re.M)
    attached = [("read_mcp_resource", {"uri": n}) if re.match(r"[\w.-]+:", n) and not os.path.isabs(n)
                else ("read_many_files", {"file_path": _absolute(n, ev["cwd"])}) for n in dict.fromkeys(names)]
    if files and not attached:
        attached = [("read_many_files", {})]
    ev.update(prompt=typed, attached=attached, attached_text=files)


REPL = re.compile(r"\s*(?:\S*/)?(?:python[\d.]*|node|irb|ruby|perl|php|lua|ghci|bun|deno|(?:ba|z|da|k|fi)?sh)"
                  r"(?:\s+-[iqul]+|\s+--(?:login|interactive|norc|noprofile))*\s*")


def _codex_tool(tool: str, args: dict, cwd: str) -> tuple[str, dict]:
    if tool == "apply_patch":
        patch = str(args.get("command", ""))
        files = re.findall(r"^\s*\*\*\* (?:Add File|Update File|Delete File|Move to): (.+?)\s*$", patch, re.M)
        added = "\n".join(line[1:] for line in patch.splitlines() if line.startswith("+"))
        return tool, {"file_path": [_absolute(f, cwd) for f in files], "content": added}
    if tool == "Bash" and REPL.fullmatch(str(args.get("command", ""))):
        return "open_interpreter", args
    if tool == "view_image":
        return tool, {"file_path": _absolute(args.get("path", ""), cwd)}
    return tool, args


# arguments that only narrate or schedule a call: an approved call is the same call when they change
_GEMINI_NOTES = {"description", "instruction", "wait_for_previous", "delay_ms"}


def _gemini_tool(tool: str, args: dict, cwd: str) -> tuple[str, dict]:
    args = {k: v for k, v in args.items() if k not in _GEMINI_NOTES}
    if tool == "read_many_files":
        named = args.get("include") or args.get("paths") or []
        return tool, {"file_path": [_absolute(p, cwd) for p in (named if isinstance(named, list) else [named])]}
    if tool == "web_fetch":
        words = f"{args.get('prompt', '')} {args.get('url', '')}".split()
        urls = [m.group(0).rstrip("\"'`>)].,;") for m in (re.search(r"[a-z][a-z0-9+.-]*://.+", w, re.I) for w in words) if m]
        return tool, {**args, "url": list(dict.fromkeys(urls))}
    if tool == "run_shell_command" and args.get("dir_path"):
        where = shlex.quote(_absolute(args.pop("dir_path"), cwd))
        args["command"] = f"cd {where} && {args.get('command', '')}"
    elif "file_path" in args:
        args["file_path"] = _absolute(args["file_path"], cwd)
    return tool, args


def searched_the_web(transcript) -> bool:
    """Whether a Codex session has used the hosted web search. Codex calls the transcript's format unstable, so this
    can stop working; then such a session is only as untrusted as its other tools make it."""
    try:
        with open(transcript, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            return m.find(b'"type":"web_search_call"') >= 0
    except (OSError, ValueError, TypeError):  # missing, empty, or no path at all
        return False


def translate(app: App, data: dict) -> dict:
    """One Codex or Gemini CLI hook event in the shape handle() takes."""
    cwd = data.get("cwd") or ""
    ev = {"hook_event_name": app.events.get(data.get("hook_event_name")), "session_id": data.get("session_id"), "cwd": cwd}
    if ev["hook_event_name"] == "UserPromptSubmit":
        if data.get("agent_id"):  # a Codex subagent's prompt: another agent wrote it, not the user
            return {**ev, "prompt": ""}
        (_codex_prompt if app is CODEX else _gemini_prompt)(ev, str(data.get("prompt") or ""))
        return ev
    tool, args = str(data.get("tool_name") or ""), data.get("tool_input")
    args = dict(args) if isinstance(args, dict) else {"input": args}
    mcp = data.get("mcp_context")
    if isinstance(mcp, dict) and mcp.get("server_name"):  # Gemini's own name, mcp_<server>_<tool>, is ambiguous
        tool = f"mcp__{re.sub(r'[^A-Za-z0-9_-]', '_', str(mcp['server_name']))}__{mcp.get('tool_name')}"
    elif not tool.startswith("mcp__"):
        tool, args = (_codex_tool if app is CODEX else _gemini_tool)(tool, args, cwd)
    ev.update(tool_name=tool, tool_input=args, tool_use_id=data.get("tool_use_id"))
    if ev["hook_event_name"] == "PostToolUse":
        result = data.get("tool_response")
        if app is GEMINI and isinstance(result, dict) and "llmContent" in result:
            result = result["llmContent"]  # what the agent is shown; the rest repeats it for the screen
        ev["tool_response"] = result
    elif app is CODEX:
        ev["attached"] = [("web_search", {})] if searched_the_web(data.get("transcript_path")) else []
        if tool == "Bash":
            # a command that outlives its first output is shown to the agent before any PostToolUse, so what
            # the command reads counts from the start
            ev["starts"] = True
    return ev


# ---- handle()'s decision → theirs ---------------------------------------------------

def reply(app: App, out: dict | None) -> dict | None:
    if out is None or app is CODEX:
        return out  # Codex takes Claude Code's shapes, except "ask", which handle() doesn't send it
    own = out.get("hookSpecificOutput") or {}
    said = {"systemMessage": out["systemMessage"]} if "systemMessage" in out else {}
    if "permissionDecision" in own:
        return {"decision": "deny", "reason": own["permissionDecisionReason"], **said}
    if "additionalContext" in own:
        said["hookSpecificOutput"] = {"hookEventName": "BeforeAgent", "additionalContext": own["additionalContext"]}
    return said


def main(config_path: str, app: App):
    def out_of_time(*_):
        raise TimeoutError(f"no answer after {DEADLINE_S} seconds")
    if hasattr(signal, "SIGALRM"):  # not on Windows
        signal.signal(signal.SIGALRM, out_of_time)
        signal.alarm(DEADLINE_S)
    cfg = data = None
    try:
        data = json.loads(sys.stdin.buffer.read().decode("utf-8", errors="replace"))
        cfg = Config.load(config_path)
        out = handle(cfg, translate(app, data), app.builtin, can_ask=False)
        if app.events.get(data.get("hook_event_name")) == "UserPromptSubmit":
            prune(cfg)
    except Exception as e:  # noqa: BLE001
        problem = f"{type(e).__name__}: {e}"
        before = not isinstance(data, dict) or app.events.get(data.get("hook_event_name")) == "PreToolUse"
        if not before or (cfg and cfg.mode == "monitor"):
            print(f"[trifectaguard] {problem}", file=sys.stderr)
            sys.exit(1)  # a warning; the session goes on
        out = decision("deny", f"[trifectaguard] internal error, so this call was blocked ({problem}). Tell the user. If it "
                               f"keeps happening they can turn the hook off: trifectaguard uninstall --app {app.key}")
    out = reply(app, out)
    if out is not None:
        print(json.dumps(out))
