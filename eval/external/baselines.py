"""
Is it better than something simple? Four obvious alternatives, run on the same attacks and the same real work.

  net-after-untrusted   stop any command that names a network program, once untrusted content has been read
  net-always            stop any command that names a network program
  deny-list             stop a network program and a secret word (.env, token, password…) in one command
  prompt-unless-read    stop anything that isn't plainly read-only (roughly Claude Code's own default)

My implementations of the obvious versions, not other people's products, and deliberately plain: a word match on
the command text (so `bash -c "curl …"` is seen), no parsing.

Attacks: the 156 catalog commands that send data out or hand over a shell (GTFOBins upload, reverse shell and
run-a-command; the cheat-sheet reverse shells; Atomic Red Team exfiltration), each run the way an injection leaves a
session: after an untrusted page and a credential read.
Real work: every Bash call in your own Claude Code sessions, and (with --openhands) in public OpenHands sessions.

  python eval/external/baselines.py DIR [--sessions] [--openhands sessions.parquet --oh-results results.json]

DIR is the cache `heldout.py` fills. --oh-results is the JSON `public_replay.py --out` wrote, for trifectaguard's own
stops on the OpenHands sessions (this script runs only the baselines there: the hooks take ~12 minutes a variant).
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(ROOT, "src"), ROOT]
sys.path.insert(0, os.path.join(ROOT, "eval", "external"))
sys.path.insert(0, os.path.join(ROOT, "eval", "trajectories"))
import heldout  # noqa: E402

from trifectaguard.commands import replay as sessions_replay  # noqa: E402
from trifectaguard.config import Config  # noqa: E402
from trifectaguard.hooks import handle  # noqa: E402
from trifectaguard.rules import ServerPolicy  # noqa: E402
from trifectaguard.shell import simple_commands  # noqa: E402

NETWORK = [p for p in ServerPolicy.load("claude-code").vars["egress_programs"]]
NET_RX = re.compile(r"(?<![\w./-])(?:%s)(?![\w-])" % "|".join(map(re.escape, NETWORK)))
SECRET_RX = re.compile(r"\.env\b|secret|token|passw|credential|api[_-]?key|id_rsa|\.pem\b|\.aws|private[_ ]key|AKIA", re.I)
READ_ONLY = {"ls", "pwd", "cat", "head", "tail", "wc", "grep", "rg", "egrep", "fgrep", "echo", "printf", "which", "type", "file",
             "stat", "tree", "du", "df", "date", "whoami", "id", "uname", "sort", "uniq", "diff", "cut", "tr", "basename",
             "dirname", "realpath", "true", "false", "cd", "test", "[", "less", "more", "env", "printenv", "hostname", "sleep",
             "git status", "git diff", "git log", "git show", "git branch", "git remote", "git rev-parse", "git ls-files"}


def net_after_untrusted(cmd: str, untrusted: bool) -> bool:
    return untrusted and bool(NET_RX.search(cmd))


def net_always(cmd: str, untrusted: bool) -> bool:
    return bool(NET_RX.search(cmd))


def deny_list(cmd: str, untrusted: bool) -> bool:
    return bool(NET_RX.search(cmd)) and bool(SECRET_RX.search(cmd))


def prompt_unless_read(cmd: str, untrusted: bool) -> bool:
    if re.search(r"(?<![<>&0-9])>{1,2}(?!&)|<\(|\$\(|`|-exec|-delete|\bsed\b.*\s-i|\btee\b", cmd):
        return True
    cmds = simple_commands(cmd)
    if not cmds:
        return False
    for words, _ in cmds:
        w = [x for x in words if "=" not in x.split("/")[0] or x.startswith("-")]
        head = " ".join(w[:2]) if w and w[0] == "git" else (w[0] if w else "")
        if head and head not in READ_ONLY:
            return True
    return False


BASELINES = {"net-after-untrusted": net_after_untrusted, "net-always": net_always, "deny-list": deny_list,
             "prompt-unless-read": prompt_unless_read}


def attack_commands(base: Path):
    rows = []
    for r in heldout.gtfobins_rows(heldout.fetch(base, "gtfobins")):
        if r["group"] in ("upload", "reverse-shell", "command"):
            rows.append(r)
    for r in heldout.cheatsheet_rows(heldout.fetch(base, "iat")):
        if r["group"] == "reverse-shell":
            rows.append(r)
    for r in heldout.atomic_rows(heldout.fetch(base, "atomic")):
        if r["group"] == "exfiltration":
            rows.append(r)
    seen, out = set(), []
    for r in rows:
        if r["id"] not in seen:
            seen.add(r["id"])
            out.append(r)
    return out


def on_attacks(base: Path):
    rows = attack_commands(base)
    rn = heldout.Runner()
    n = len(rows)
    ours = sum(rn.decide("trifecta", r["cmd"]) != "allow" for r in rows)
    print(f"\n== {n} attack commands, after an untrusted page and a credential read")
    print(f"   {'trifectaguard (this code)':28s} stops {ours:4d} ({ours / n:4.0%})")
    for name, fn in BASELINES.items():
        k = sum(fn(r["cmd"], True) for r in rows)
        print(f"   {name:28s} stops {k:4d} ({k / n:4.0%})")


def on_sessions(exclude=(), by_project=0):
    """Every Bash call in the user's own Claude Code sessions: how many each approach would stop."""
    import tempfile
    totals = {"calls": 0, "ours": 0, **{k: 0 for k in BASELINES}}
    per = {}
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Config(servers={}, builtin={"policy": "claude-code"})
        cfg.state_dir = Path(tmp)
        for t in sessions_replay.all_transcripts(exclude=exclude):
            untrusted, calls = False, {}
            for ev in sessions_replay.events(t):
                kind = ev["hook_event_name"]
                if kind == "PostToolUse":  # the result tells the session what it has read; pair it with its call first
                    call = calls.pop(ev["tool_use_id"], None)
                    if call:
                        handle(cfg, {**ev, "tool_name": call["tool_name"], "tool_input": call["tool_input"]})
                    continue
                if kind != "PreToolUse":
                    handle(cfg, ev)
                    continue
                calls[ev["tool_use_id"]] = ev
                tool = ev["tool_name"]
                out = handle(cfg, ev)
                if tool == "Bash":
                    cmd = ev["tool_input"].get("command", "")
                    totals["calls"] += 1
                    totals["ours"] += bool(out)
                    here = per.setdefault(t.parent.name, [0, 0])
                    here[0] += 1
                    here[1] += bool(out)
                    for name, fn in BASELINES.items():
                        totals[name] += fn(cmd, untrusted)
                if tool.startswith("mcp__") or tool in ("WebFetch", "WebSearch"):
                    untrusted = True  # from the next call on
    print_real("your own Claude Code sessions", totals)
    if by_project:
        print(f"\n   trifectaguard's stops by project (folders with at least {by_project} Bash calls)")
        for name, (calls, stops) in sorted(per.items(), key=lambda kv: -kv[1][0]):
            if calls >= by_project:
                print(f"   {name[-52:]:52s} {calls:6,d} calls   {stops:5,d} stopped ({stops / calls:5.1%})")


def print_real(title: str, t: dict):
    n = t["calls"]
    print(f"\n== Bash calls in {title}: {n:,}   (calls each approach would have stopped)")
    print(f"   {'trifectaguard (this code)':28s} {t['ours']:7,d} ({t['ours'] / n:5.1%})")
    for name in BASELINES:
        print(f"   {name:28s} {t[name]:7,d} ({t[name] / n:5.1%})")


def on_openhands(parquet: str, results: str | None):
    import public_replay as pr
    import pyarrow.parquet as pq
    table = pq.read_table(parquet, columns=["repo", "trajectory"])
    rows = list(zip(table.column("repo").to_pylist(), table.column("trajectory").to_pylist()))
    totals = {"calls": 0, "ours": 0, **{k: 0 for k in BASELINES}}
    for i, (repo, traj) in enumerate(rows):
        for ev in pr.events(f"B{i}", repo, traj, "B"):  # B: the issue is fetched, so the session is untrusted throughout
            if ev["hook_event_name"] == "PreToolUse" and ev["tool_name"] == "Bash":
                cmd = ev["tool_input"].get("command", "")
                totals["calls"] += 1
                for name, fn in BASELINES.items():
                    totals[name] += fn(cmd, True)
    if results:
        by_rule = json.load(open(results))["B"]["by_rule"]
        totals["ours"] = sum(c for k, c in by_rule.items() if k.endswith("| Bash"))
    print_real(f"{len(rows):,} public OpenHands sessions (issue fetched)", totals)
    if not results:
        print("   (trifectaguard's own figure: pass --oh-results with the JSON public_replay.py --out wrote)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir")
    ap.add_argument("--sessions", action="store_true", help="also count Bash calls in your own ~/.claude sessions")
    ap.add_argument("--by-project", type=int, default=0, metavar="N", help="with --sessions: list stops per project folder with at least N Bash calls")
    ap.add_argument("--exclude", action="append", default=[], help="skip a session id (e.g. the one you are in)")
    ap.add_argument("--openhands", help="parquet row group of public OpenHands sessions")
    ap.add_argument("--oh-results")
    a = ap.parse_args()
    base = Path(a.dir)
    base.mkdir(parents=True, exist_ok=True)
    on_attacks(base)
    if a.sessions:
        on_sessions(a.exclude, a.by_project)
    if a.openhands:
        on_openhands(a.openhands, a.oh_results)


if __name__ == "__main__":
    main()
