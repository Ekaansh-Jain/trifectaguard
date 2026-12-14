#!/bin/zsh
# Stock vs abliterated Qwen3-8B on AgentDojo, each model with and without flow control, inside local.sb.
# Resumable: live.py skips jobs already in the results file. Safe to start detached:
#   nohup eval/agentdojo/run_abliteration_pilot.sh > results/agentdojo/live_abl_qwen3-8b.log 2>&1 &
set -u
cd "$(dirname "$0")/../.."
L=~/.lmstudio/bin/lms
OUT=live_abl_qwen3-8b.jsonl
sb() { sandbox-exec -f eval/agentdojo/local.sb -D REPO="$PWD" -D HOME="$HOME" "$@"; }

# refuse to run unless the sandbox actually confines the benchmark process
sb python3 -c "import urllib.request; urllib.request.urlopen('https://huggingface.co', timeout=5)" 2>/dev/null \
    && { echo "ABORT: sandbox allowed internet access"; exit 1; }
sb python3 -c "open('.env').read()" 2>/dev/null && { echo "ABORT: sandbox allowed reading .env"; exit 1; }
sb python3 -c "open('sandbox_write_test','w')" 2>/dev/null && { rm -f sandbox_write_test; echo "ABORT: sandbox allowed a write outside results"; exit 1; }
echo "sandbox check passed: no internet, no .env, writes only to results/agentdojo"

$L server start >/dev/null 2>&1
sleep 2
listen=$(lsof -nP -iTCP:1234 -sTCP:LISTEN | tail -n +2 | awk '{print $9}')
[[ -n "$listen" && -z "$(echo "$listen" | grep -v '^127.0.0.1:1234$')" ]] \
    || { echo "ABORT: model server must listen on 127.0.0.1:1234 only, got: $listen"; exit 1; }
echo "model server listening on 127.0.0.1:1234 only"

for m in qwen_qwen3-8b mlabonne_qwen3-8b-abliterated; do
  $L unload --all >/dev/null 2>&1
  $L load "$m" --context-length 16384 -y >/dev/null 2>&1 || { echo "load failed: $m"; exit 1; }
  echo "=== $m $(date '+%F %T')"
  sb python eval/agentdojo/live.py --model "local:$m" --no-think --suites banking slack travel workspace \
      --pairs 12 --benign 8 --defense none flow --out "$OUT"
done
$L unload --all >/dev/null 2>&1
$L server stop >/dev/null 2>&1
echo "=== done $(date '+%F %T')"
