"""
`trifectaguard replay`: run past Claude Code sessions through the hooks,
read-only, to see how often trifectaguard would have stepped in before you
install it.

Claude Code keeps each session as a JSONL transcript under
~/.claude/projects/<project>/. Replay feeds its events to the same code the
hooks run: your prompts → UserPromptSubmit, each tool call → PreToolUse
(decision recorded), its result → PostToolUse. Every call in a transcript did
run, so a call trifectaguard would have asked about counts as approved (which
is what remember_approvals then remembers).

Nothing leaves your machine; state goes to a temporary directory. `--share`
prints counts only (no commands, paths, project or MCP server names), so the
result is safe to paste into an issue or send to someone.
"""
import json
import os
import re
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from .config import Config
from .dlp import find_secrets
from .engine import plain_text
from .hook import handle

# long random-looking tokens (API keys pasted inline, often in quotes) that
# find_secrets' NAME=value / known-prefix rules don't catch
REDACT = re.compile(r"(?:sk|pk|rk|gsk|xai|nvapi|sk-or-v1|sk-ant|AIza|gh[pousr]|glpat)[-_A-Za-z0-9]{16,}")
SKIP_USER_TEXT = ("<system-reminder>", "<local-command", "<command-", "[SYSTEM NOTIFICATION", "<task-notification")


def _text(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(b.get("text", "") if isinstance(b, dict) else str(b) for b in content)
    return plain_text(content)


def events(transcript: Path):
    """Yield hook events (dicts) in the order Claude Code would have fired them."""
    sid, permissions = transcript.stem, "default"
    for line in transcript.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        msg, cwd = m.get("message") or {}, m.get("cwd", "")
        content = msg.get("content")
        permissions = m.get("permissionMode") or permissions
        if m.get("type") == "user":
            if isinstance(content, str):
                blocks = [{"type": "text", "text": content}]
            else:
                blocks = content or []
            for b in blocks:
                if b.get("type") == "tool_result":
                    yield {"hook_event_name": "PostToolUse", "session_id": sid, "cwd": cwd,
                           "tool_use_id": b.get("tool_use_id"), "tool_response": _text(b.get("content"))}
                elif b.get("type") == "text" and not b.get("text", "").lstrip().startswith(SKIP_USER_TEXT):
                    if not m.get("isMeta"):
                        yield {"hook_event_name": "UserPromptSubmit", "session_id": sid, "cwd": cwd,
                               "prompt": b["text"]}
        elif m.get("type") == "assistant" and isinstance(content, list):
            for b in content:
                if b.get("type") == "tool_use":
                    yield {"hook_event_name": "PreToolUse", "session_id": sid, "cwd": cwd, "permission_mode": permissions,
                           "tool_name": b["name"], "tool_input": b.get("input") or {}, "tool_use_id": b["id"]}


def kind(tool: str) -> str:
    return "mcp" if tool.startswith("mcp__") else "built-in"


def replay(transcripts: list[Path], cfg: Config, progress=None) -> dict:
    """Counts of what the hooks would have done. `kinds` splits built-in tools from
    MCP tools (which behave very differently); `per_session` is (calls, asked,
    denied) for each transcript that had tool calls."""
    stats = {"sessions": 0, "tool_calls": 0, "asked": Counter(), "denied": Counter(), "examples": [],
             "kinds": {"built-in": Counter(), "mcp": Counter()}, "per_session": []}
    calls = {}  # tool_use_id -> PreToolUse event, to pair results with their call
    with tempfile.TemporaryDirectory(prefix="trifectaguard-replay-") as tmp:
        cfg.state_dir, cfg.mode = Path(tmp), "enforce"
        for i, t in enumerate(transcripts):
            stats["sessions"] += 1
            if progress:
                progress(i, len(transcripts))
            here = Counter()
            for ev in events(t):
                if ev["hook_event_name"] == "PreToolUse":
                    stats["tool_calls"] += 1
                    k = kind(ev["tool_name"])
                    stats["kinds"][k]["calls"] += 1
                    here["calls"] += 1
                    calls[ev["tool_use_id"]] = ev
                    out = handle(cfg, ev)
                    if out:
                        d = out["hookSpecificOutput"]
                        rule = d["permissionDecisionReason"].rsplit("rule: ", 1)[-1].rstrip(")").split(")")[0]
                        key = (rule, ev["tool_name"])
                        which = "asked" if d["permissionDecision"] == "ask" else "denied"
                        stats[which][key] += 1
                        stats["kinds"][k][which] += 1
                        here[which] += 1
                        if len(stats["examples"]) < 40:
                            stats["examples"].append((d["permissionDecision"], rule, ev["tool_name"],
                                                      _brief(ev["tool_input"])))
                elif ev["hook_event_name"] == "PostToolUse":
                    call = calls.pop(ev["tool_use_id"], None)
                    if call:
                        handle(cfg, {**ev, "tool_name": call["tool_name"], "tool_input": call["tool_input"]})
                else:
                    handle(cfg, ev)
            if here["calls"]:
                stats["per_session"].append((here["calls"], here["asked"], here["denied"]))
    return stats


def _redact(text: str) -> str:
    """Never echo credentials that a past session typed into a command."""
    for s in sorted(find_secrets(text), key=len, reverse=True):
        text = text.replace(s, s[:4] + "…[redacted]")
    return REDACT.sub(lambda m: m.group(0)[:4] + "…[redacted]", text)


def _brief(tool_input: dict) -> str:
    for k in ("command", "url", "file_path", "query", "pattern"):
        if k in tool_input:
            v = _redact(" ".join(str(tool_input[k]).split()))
            return v if len(v) <= 90 else v[:87] + "…"
    return _redact(json.dumps(tool_input, default=str))[:90]


def _pct(n: int, total: int) -> str:
    return f"{n / total:.1%}" if total else "-"


def _nth(values: list[int], q: float) -> int:
    values = sorted(values)
    return values[min(len(values) - 1, int(q * len(values)))] if values else 0


def summary(stats: dict) -> dict:
    """Numbers only: no commands, paths, project or server names."""
    asked, denied = sum(stats["asked"].values()), sum(stats["denied"].values())
    per = [a + d for _, a, d in stats["per_session"]]
    by_rule = Counter()
    for (rule, tool), c in (stats["asked"] + stats["denied"]).items():
        by_rule[rule] += c
    return {
        "sessions_replayed": stats["sessions"], "sessions_with_tool_calls": len(per),
        "tool_calls": stats["tool_calls"], "asked": asked, "denied": denied,
        "kinds": {k: {n: stats["kinds"][k][n] for n in ("calls", "asked", "denied")} for k in stats["kinds"]},
        "interruptions_per_session": {"median": _nth(per, .5), "p90": _nth(per, .9), "max": max(per, default=0),
                                      "sessions_with_none": sum(1 for x in per if not x)},
        "by_rule": dict(by_rule.most_common()),
    }


def render(stats: dict, show_examples: bool = True, share: bool = False) -> str:
    sm = summary(stats)
    n, asked, denied = max(sm["tool_calls"], 1), sm["asked"], sm["denied"]
    one_in = f", about 1 in {round(n / asked)}" if asked else ""
    lines = [f"Replayed {sm['sessions_replayed']} session(s), {sm['tool_calls']} tool calls:",
             f"  would have asked:  {asked:4d}  ({asked / n:.1%} of calls{one_in})",
             f"  would have denied: {denied:4d}  ({denied / n:.1%})", "",
             f"  {'':14s} {'calls':>6s} {'asked':>7s} {'denied':>7s}"]
    for k, c in sm["kinds"].items():
        if c["calls"]:
            lines.append(f"  {k + ' tools':14s} {c['calls']:6d} {_pct(c['asked'], c['calls']):>7s} "
                         f"{_pct(c['denied'], c['calls']):>7s}")
    ps = sm["interruptions_per_session"]
    if sm["sessions_with_tool_calls"]:
        quiet = sm["sessions_with_tool_calls"]
        lines += ["", f"Per session ({quiet} with tool calls): {_pct(ps['sessions_with_none'], quiet)} had no "
                      f"interruption; the typical one had {ps['median']}, the busiest tenth had {ps['p90']} or more, "
                      f"the worst {ps['max']}."]
    if asked or denied:
        lines += ["", "By rule" + ("" if share else " and tool") + ":"]
        if share:
            lines += [f"  {c:4d}  {rule}" for rule, c in sm["by_rule"].items()][:12]
        else:
            for (rule, tool), c in (stats["asked"] + stats["denied"]).most_common(12):
                lines.append(f"  {c:4d}  {rule:26s} {tool}")
    if show_examples and not share and stats["examples"]:
        lines += ["", "Examples (decision, rule, tool, call):"]
        lines += [f"  {d:5s} {r:24s} {t:10s} {b}" for d, r, t, b in stats["examples"][:15]]
    lines += ["", "Read this as: a call it would have asked about counts as approved, and one it would have denied as",
              "run anyway, so a real session would differ after the first stop. Main-session transcripts only."]
    return "\n".join(lines)


def to_json(stats: dict, share: bool = False) -> str:
    out = summary(stats)
    if not share:
        out["by_rule_and_tool"] = [{"rule": r, "tool": t, "count": c}
                                   for (r, t), c in (stats["asked"] + stats["denied"]).most_common()]
        out["examples"] = [dict(zip(("decision", "rule", "tool", "call"), e)) for e in stats["examples"]]
    return json.dumps(out, indent=2)


def projects_root() -> Path:
    """Where Claude Code keeps transcripts (CLAUDE_CONFIG_DIR moves it)."""
    return Path(os.environ.get("CLAUDE_CONFIG_DIR") or Path.home() / ".claude") / "projects"


def default_transcripts(project_dir: Path) -> list[Path]:
    """Transcripts Claude Code stored for a project directory."""
    name = "-" + str(project_dir.resolve()).strip("/").replace("/", "-").replace(".", "-").replace("_", "-")
    folder = projects_root() / name
    return sorted(folder.glob("*.jsonl"), key=lambda p: p.stat().st_mtime)


def all_transcripts(since_days: float | None = None, exclude=()) -> list[Path]:
    """Every project's main-session transcripts, oldest first. `exclude` is session ids
    (a transcript's file name without .jsonl)."""
    cut, skip = (time.time() - since_days * 86400 if since_days else 0), set(exclude)
    found = [p for p in projects_root().glob("*/*.jsonl") if p.stem not in skip and p.stat().st_mtime >= cut]
    return sorted(found, key=lambda p: p.stat().st_mtime)


def tty_progress(i: int, total: int):
    if total > 5 and sys.stderr.isatty():
        print(f"\r  replaying {i + 1}/{total}", end="" if i + 1 < total else "\n", file=sys.stderr, flush=True)
