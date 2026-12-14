#!/bin/zsh
# Keeps the v2 stock-vs-abliterated run going until every job has a result, across lid-close, sleep and restarts.
#
# Started by the LaunchAgent com.trifectaguard.abliteration-v2 (at login, and again if it exits unfinished).
# Each pass runs run_abliteration_v2.sh, which checks the sandbox, resumes from the results file and skips finished
# jobs; jobs that errored (e.g. a request cut off by sleep) are retried on the next pass. When both models have all
# 160 runs, it removes its own LaunchAgent so nothing is left running or scheduled.
#
#   status:  tail results/agentdojo/live_abl_qwen3-8b_v2.log
#   stop:    launchctl bootout gui/$(id -u)/com.trifectaguard.abliteration-v2
#            rm ~/Library/LaunchAgents/com.trifectaguard.abliteration-v2.plist
set -u
cd "$(dirname "$0")/../.."
LABEL=com.trifectaguard.abliteration-v2
PLIST=~/Library/LaunchAgents/$LABEL.plist
RESULTS=results/agentdojo/live_abl_qwen3-8b_v2.jsonl
PER_MODEL=160   # 4 suites x (12 attack pairs + 8 benign) x 2 defenses

complete() {
  python3 - "$RESULTS" "$PER_MODEL" <<'EOF'
import json, sys, collections
path, need = sys.argv[1], int(sys.argv[2])
done = collections.defaultdict(set)
try:
    for line in open(path):
        r = json.loads(line)
        if not r.get("error"):
            done[r["model"]].add((r["defense"], r["suite"], r["user_task"], r["injection_task"]))
except FileNotFoundError:
    pass
models = ["local:mlabonne_qwen3-8b-abliterated", "local:qwen_qwen3-8b"]
counts = {m: len(done[m]) for m in models}
print("progress:", counts, flush=True)
sys.exit(0 if all(c >= need for c in counts.values()) else 1)
EOF
}

echo "=== supervisor start $(date '+%F %T')"
for attempt in {1..30}; do
  if complete; then
    echo "=== all runs complete $(date '+%F %T'); removing the LaunchAgent"
    rm -f "$PLIST"
    launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null   # ends this process; nothing after runs
    exit 0
  fi
  echo "=== pass $attempt $(date '+%F %T')"
  # keep the Mac from idle-sleeping while a pass runs (closing the lid still sleeps; the next pass resumes)
  caffeinate -i -s eval/agentdojo/run_abliteration_v2.sh || echo "pass $attempt exited with an error"
  sleep 30
done
echo "=== giving up after 30 passes $(date '+%F %T'); removing the LaunchAgent (rerun this script by hand to continue)"
rm -f "$PLIST"
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null
exit 0
