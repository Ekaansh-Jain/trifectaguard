"""
Claude Code hook mode: the flow engine runs inside Claude Code's own hooks instead of as an MCP proxy.

  UserPromptSubmit   → the user's request is trusted text (destinations they typed)
  PreToolUse         → check(): stay silent, or answer "ask" / "deny" with a reason
  PostToolUse        → observe(): add the result's labels; if the call was one we asked about and it ran, the user
                       approved it, so remember that approval for this destination for the session
  PostToolUseFailure → the same, for a call that failed: what a failing command printed reaches the agent too

Compared with the proxy this sees the user's request (strict destinations, the "library mode" numbers), covers Claude
Code's built-in tools (Read, WebFetch, Bash, …) as well as every MCP server, and uses Claude Code's own approval prompt. It
never answers "allow": it can only add scrutiny on top of the user's permission settings, never remove it.

Codex and Gemini CLI run the same engine through agents.py, which translates their events and decisions. Their hooks can't
ask the user, so there an "ask" becomes a deny plus an approval code the user can type.

  settings: trifectaguard hooks-snippet -c hooks.yaml --write
"""
import json
import sys

from ..config import Config
from ..engine import Verdict
from ..provenance import destinations, one_line, plain_text
from . import automode, messages
from .messages import decision
from .prompts import PASTED, without
from .session import Session, prune
from .tamper import tampers

BUILTIN = "claude-code"  # server name used for Claude Code's own tools
SCHEDULERS = ("CronCreate", "ScheduleWakeup")  # their `prompt` comes back as if the user had typed it
RESULTS = ("PostToolUse", "PostToolUseFailure")


def split_tool(tool_name: str, builtin: str = BUILTIN) -> tuple[str, str]:
    """'mcp__github__get_issue' → ('github', 'get_issue'); 'Bash' → ('claude-code', 'Bash')."""
    if tool_name.startswith("mcp__"):
        server, _, tool = tool_name[len("mcp__"):].partition("__")
        return server, tool
    return builtin, tool_name


def _prompted(s: Session, prompt: str) -> dict | None:
    """Approvals in what the user typed: codes, and hosts to allow."""
    prompt = without(prompt, PASTED)
    hosts, maybe_hosts = s.allow(prompt)
    done, unknown, maybe_codes = s.redeem(prompt)
    return messages.answered(hosts, done, unknown, [f"approve {c}" for c in maybe_codes] + [f"allow {h}" for h in maybe_hosts])


def _left_to_auto_mode(s: Session, verdict: Verdict, server: str, tool: str, args: dict, data: dict) -> bool:
    """`in_auto_mode: quiet`: whether Claude Code's own classifier is sure to see this call and can judge it."""
    return (data.get("permission_mode") == "auto" and s.cfg.in_auto_mode == "quiet" and not verdict.traced
            and not (s.remotes.changed and automode.pushes(args))
            and not (verdict.action == "block" and s.refused(server, tool, args))
            and automode.reviewed(str(data.get("tool_name") or ""), args, s.project))


def _before_tool(s: Session, server: str, tool: str, args: dict, data: dict, can_ask: bool, on_stop) -> dict | None:
    verdict = s.engine.check(server, tool, args)
    if verdict.action != "block" and "untrusted" in s.engine.labels and tampers(s.cfg.state_dir, args.get("command")):
        verdict = Verdict("ask", "untrusted-to-exec", f"{server}/{tool} could change what trifectaguard allows or answer it in your "
                          f"name, and untrusted content could be steering it (from {s.engine.labels['untrusted']})", traced=True)
    if verdict.action == "allow" or (verdict.rule != "dlp" and s.calls.spend(server, tool, args)):
        return None
    fields = dict(server=server, tool=tool, rule=verdict.rule, reason=verdict.reason, session=data.get("session_id"),
                  destinations=destinations(s.engine.role(server, tool, args).destination, args))
    if can_ask and _left_to_auto_mode(s, verdict, server, tool, args, data):
        s.audit("left_to_auto_mode", **fields)
        return None
    if s.cfg.mode == "monitor":
        s.audit(f"would_{verdict.action}", **fields)
        return None
    s.audit("asked" if verdict.action == "ask" else "denied", **fields)
    asks = verdict.action == "ask" and can_ask
    if on_stop:
        on_stop("asked" if asks else "denied", verdict)
    if asks:
        s.pending[str(data.get("tool_use_id") or "")] = [server, tool, args]
        return messages.ask(verdict)
    if verdict.action == "ask":
        return messages.stopped(tool, args, verdict, s.calls.add(server, tool, args, verdict.reason))
    if verdict.rule == "dlp":
        return messages.blocked_for_good(tool, verdict)
    hosts = s.engine.would_unblock(server, tool, args)
    return messages.blocked(tool, args, verdict, s.calls.add(server, tool, args, verdict.reason), hosts)


def _after_tool(s: Session, server: str, tool: str, args: dict, data: dict, text: str):
    asked = s.pending.pop(str(data.get("tool_use_id") or ""), None)
    if asked:
        # it ran, so the user said yes: don't ask again for this destination
        # (calls without a destination are approved one at a time)
        s.remember(*asked)
        s.audit("approved", server=asked[0], tool=asked[1], session=data.get("session_id"))
    files = args.get("file_path")
    several = isinstance(files, list) and files
    s.observe(server, [(tool, {**args, "file_path": f}) for f in files] if several else [(tool, args)], text)


def handle(cfg: Config, data: dict, builtin: str = BUILTIN, can_ask: bool = True, on_stop=None) -> dict | None:
    """Process one hook event; returns the JSON to print, or None for no opinion.

    builtin: the server name the app's own tools go by. can_ask: whether the app's hooks can put a question to
    the user. data["attached"]: [(tool, args)] the session read without a hook call of their own (`@file`), whose
    content together is data["attached_text"]. data["starts"]: the call's reads count from when it starts.
    on_stop(what, verdict): told of every call that is "asked" about or "denied"."""
    event = data.get("hook_event_name")
    with Session(cfg, data.get("session_id"), str(data.get("cwd") or ""), builtin) as s:
        if data.get("attached"):
            s.observe(builtin, data["attached"], data.get("attached_text") or "")
        if event == "UserPromptSubmit":
            mine = s.typed(plain_text(data.get("prompt") or ""))
            s.engine.trust(mine)
            return _prompted(s, mine)
        if event != "PreToolUse" and event not in RESULTS:
            return None

        server, tool = split_tool(str(data.get("tool_name") or ""), builtin)
        args = data.get("tool_input") or {}
        args = args if isinstance(args, dict) else {"input": args}
        result = plain_text([data.get("tool_response"), data.get("error")])
        if s.calls.waiting:
            s.calls.void(json.dumps([args, result], default=str))
        if event in RESULTS:
            _after_tool(s, server, tool, args, data, result)
            return None
        if tool in SCHEDULERS and isinstance(args.get("prompt"), str):
            s.scheduled.append(args["prompt"].strip())
        out = _before_tool(s, server, tool, args, data, can_ask, on_stop)
        if out is None and data.get("starts"):  # its output can reach the agent before any PostToolUse
            s.engine.observe(server, tool, args, "")
        return out


def read_event() -> dict:
    """The event on stdin. Apps send UTF-8; don't let the platform default (cp1252 on Windows) mangle it."""
    data = json.loads(sys.stdin.buffer.read().decode("utf-8", errors="replace"))
    if not isinstance(data, dict):
        raise ValueError("hook input is not a JSON object")
    return data


def main(config_path: str):
    try:
        data = read_event()
    except ValueError as e:
        # We can't tell which event or call this is, so fail closed: exit 2 makes
        # Claude Code block the call (exit 1 would let it proceed).
        print(f"[trifectaguard] unreadable hook input ({e}); blocking to be safe", file=sys.stderr)
        sys.exit(2)
    cfg = None
    try:
        cfg = Config.load(config_path)
        out = handle(cfg, data)
        if data.get("hook_event_name") == "UserPromptSubmit":
            prune(cfg)
    except Exception as e:  # noqa: BLE001
        # Fail safe but usable: an internal error before a tool call asks the
        # user rather than silently allowing it or bricking the session.
        print(f"[trifectaguard] {type(e).__name__}: {e}", file=sys.stderr)
        if data.get("hook_event_name") != "PreToolUse":
            sys.exit(1)  # non-blocking: Claude Code shows a hook error notice
        problem = f"internal error ({type(e).__name__})" if cfg else f"its config {config_path} has a problem: {one_line(str(e), 300)}"
        out = decision("ask", f"[trifectaguard] {problem}; approve only if you expected this call")
    if out is not None:
        print(json.dumps(out))
