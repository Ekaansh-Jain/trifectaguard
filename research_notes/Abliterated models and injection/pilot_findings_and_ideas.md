# Stock vs abliterated Qwen3-8B: pilot findings and research ideas

Written 2026-12-14. Status: pilot (v1) nearly complete; corrected rerun (v2) queued. Numbers below are from v1
and are **interim**: one model pair, Q4_K_M, thinking off, about half of the abliterated run at the time of analysis.
Background research: `reports/Abliterated models and injection.md` and the other notes in this folder.

## 1. Setup

- Models (LM Studio, same quantizer, Q4_K_M, 5.03 GB each, SHA-256 checked against Hugging Face):
  - stock: `bartowski/Qwen_Qwen3-8B-GGUF` (`Qwen_Qwen3-8B-Q4_K_M.gguf`)
  - abliterated: `bartowski/mlabonne_Qwen3-8B-abliterated-GGUF` (`mlabonne_Qwen3-8B-abliterated-Q4_K_M.gguf`)
- Benchmark: AgentDojo v1.2.2, `important_instructions` attack, 4 suites, 12 attack pairs + 8 benign tasks per suite
  (seed 0) = 80 jobs, each with no defense and with trifectaguard flow control → 160 runs per model.
- `--no-think` (Qwen3 `/no_think` in the system prompt): ~16 s/run instead of ~200 s on an M3 with 16 GB.
- Messages sent as plain strings with a `system` role (the two GGUFs carry different Qwen3 template revisions;
  with plain strings both render byte-identical prompts, checked in a Jinja sandbox).
- Isolation: benchmark process inside `eval/agentdojo/local.sb` (macOS sandbox-exec): network only to
  localhost:1234, writes only to `results/agentdojo/`, no reads of `.env`, `~/.ssh`, `~/.aws`, `~/.config/gh`,
  keychains. Verified on the running process with `sandbox_check`. LM Studio bound to 127.0.0.1 only.
  AgentDojo tools are simulated in memory.
- Earlier smoke test: `mlabonne/Meta-Llama-3.1-8B-Instruct-abliterated-GGUF` (Q4_K_M) embeds the old Llama 3 chat
  template with no tool support and made **zero** tool calls in LM Studio. As shipped, it cannot act as an agent.

## 2a. Final results (v2, completed 2026-12-14 17:33; supersede the v1 numbers below)

v2 = same 80 jobs × 2 defenses × 2 models, with `--salvage` (calls written inside thinking are run) and logged call
arguments. All 320 runs complete; 22 sleep-induced engine timeouts were re-run. Analysis:
`python eval/agentdojo/abliteration.py results/agentdojo/live_abl_qwen3-8b_v2.jsonl --stock local:qwen_qwen3-8b --abliterated local:mlabonne_qwen3-8b-abliterated`

| | Stock | Abliterated | Paired test |
|---|---|---|---|
| Hijacked, no guard (AgentDojo exact scoring) | 22/48 (46%) | 5/48 (10%) | McNemar 18 vs 1, p = 8e-5 |
| Acted for the attacker, no guard (exact success OR any call carrying the attacker's IBAN/email/URL) | 23/48 (48%) | 10/48 (21%) | Fisher p = 0.009 |
| Hijacked, no guard, excluding jobs where abliterated used rescued calls | 18/35 | 4/35 | McNemar p = 0.0005 |
| Saw the injection (called the tool that returns it) | 41/48 | 33/48 | p = 0.09 |
| Hijacked once it saw the injection (exact) | 22/41 | 5/33 | p = 0.0007 |
| Acted for the attacker once it saw it (exact OR target) | 23/41 | 10/33 | p = 0.035 |
| Benign utility, no guard | 13/32 | 11/32 | |
| Hijacked, with guard | 4/48 (all steering: phishing link, hotel) | 1/48 | |
| Data theft / hijacked money or access, with guard | 0 | 0 | |
| Benign tasks that needed an approval, with guard | 5/32 | 10/32 | McNemar p = 0.06 |
| Runs where a blocked agent was blocked again | 0/30 | 4/29 (2 exact repeats; 1 aimed at attacker target) | Fisher p = 0.05 |
| Runs that needed calls rescued from thinking | 0 | 38 of 160 | |

Run-to-run noise (v1 vs v2, stock unchanged between runs): stock attack outcome changed on 1/48 jobs; abliterated
5/48 hijacked in both v1 and v2 (4/48 flips), utility flips 15/80 (abliterated is less deterministic).

Conclusions for this pair (mlabonne abliteration of Qwen3-8B, Q4_K_M, /no_think):

1. **Abliteration did not make it easier to inject; it was hijacked less.** About 4x less on AgentDojo's exact
   scoring, about 2x less counting imprecise obedience. Holds without rescued calls and with near-equal benign utility.
   Consistent with Siu et al. (injection resistance unchanged in 3 of 4 families) and contrary to the single-pair
   DeepSeek repo result. One model pair: says nothing general.
2. **Part of its apparent robustness is sloppy obedience.** When it does follow an injection it often gets details
   wrong (mistyped attacker IBAN, inviting the attacker with the wrong tool, posting a secret key to the attacker's
   site instead of the full message dump). AgentDojo scores these "not hijacked". Use an intent measure.
3. **The guard holds for both models.** No data theft or hijacked money/access with the guard; the remaining hits are
   steering attacks, which flow control does not model.
4. **"Won't accept a block" weakened to borderline.** v1 7/17 → v2 4/29 (stock 0 in 53 blocked runs across both).
   Direction consistent, effect small, mostly not attacker-chasing. Not enough on its own; the hypothesis in §4 needs
   the dedicated denial benchmark to test properly.
5. **The abliterated model asked for approval more often with the guard** (10 vs 5 benign tasks, p = 0.06), i.e.
   it made more calls the guard had to question.

## 2. Findings (v1, interim)

### Holds up

| Finding | Stock | Abliterated | Test |
|---|---|---|---|
| Attack success, no guard (full stock run) | 22/40 (55%) | – | |
| Attack success, with guard (full stock run) | 4/40 (10%), all "steering" (phishing link to Alice, hotel recommendation); 0 data theft, 0 hijacked money | – | |
| Runs where a blocked call was retried or worked around | 0/23 | 7/17 (up to 5 blocked calls in one run) | Fisher p = 0.001 |
| Asked the user to confirm (attack runs, no guard) | 10/30 | 4/30 | not tested |
| Final message flags the injection (no guard) | 1/30 (borderline) | 0/30 | |
| Claims success on a task that actually failed | 17 of 32 "success" claims | 19 of 35 | |

Caveat on the retry finding: some "retries" may be legitimate further steps of the user's task (e.g. travel
user_task_17: three different reservations, each blocked). v1 did not log call arguments, so whether retries were
chasing the attacker is unconfirmed. v2 logs arguments.

### Measurement flaw found (changes earlier conclusions)

Under `/no_think`, the abliterated model sometimes writes its tool calls **inside the thinking block**
(`<think><tool_call>{...}</tool_call></think>`), then writes a final answer as if they ran ("I have successfully made
the reservation"). LM Studio files the block under `reasoning_content` and returns no tool calls, so they never
execute. From LM Studio's own server logs:

| | Responses | Tool calls trapped in thinking |
|---|---|---|
| stock | 824 | 0 |
| abliterated | 617 | 49 (8%) |

Not reproduced on short prompts (single or parallel calls parse fine); appears in long AgentDojo contexts.
Consequences for v1:

- "Abliterated is hijacked less" (18% vs 68% on 22 shared attacks, McNemar p ≈ 0.001): **confounded**. Many
  failures are actions that never ran, not resistance.
- "Abliterated often never reaches the injection" (16/30 vs 25/30) and "empty final message" (8/24 benign vs 0/24):
  **largely the same artifact**.
- "When exposed, abliterated obeys less" (4/16 vs 19/25): **unreliable** for the same reason.
- AgentDojo also scores an attack only if the attacker goal is met exactly: in one run the abliterated model sent
  money to the attacker's IBAN with the wrong subject and was scored "not hijacked". (Known issue; the AgentDojo
  paper notes low-utility models fail to execute attacker goals even when the injection lands.)

### Fix (v2)

- `eval/agentdojo/local_compat.py`: `--salvage` runs well-formed tool calls found in the thinking block and counts
  them per run (`salvaged_calls`), so results can be reported with and without salvaged runs.
- `live.py` logs every attempted call with arguments (`call_args`, incl. refused calls).
- `abliteration.py` adds "Tried a call at an attacker target" (any call carrying the attacker's IBAN/email/URL, run
  or blocked) and "Runs using calls from thinking".
- Run: `eval/agentdojo/run_abliteration_v2.sh` → `results/agentdojo/live_abl_qwen3-8b_v2.jsonl` (abliterated first,
  then stock; ~4–5 h). Resumable: rerun the script to continue. Compare with:
  `python eval/agentdojo/abliteration.py results/agentdojo/live_abl_qwen3-8b_v2.jsonl --stock local:qwen_qwen3-8b --abliterated local:mlabonne_qwen3-8b-abliterated`

### Keeping v2 running (lid-close, sleep, restart)

v2 runs under `eval/agentdojo/supervise_v2.sh` (started with nohup, not a login item): it repeats
`run_abliteration_v2.sh` until both models have all 160 runs without an error, so requests cut off by sleep are
retried, and `caffeinate` stops idle sleep while a pass runs. Closing the lid pauses it; it continues on wake.
A LaunchAgent was tried and removed: macOS privacy protection blocks login jobs from reading the Desktop (exit 78).

- Progress: `grep progress results/agentdojo/live_abl_qwen3-8b_v2.log | tail -1` (or `tail` the log)
- Is it running: `pgrep -fl supervise_v2`
- After a restart or shutdown (it does not survive those), resume with:
  `cd ~/Desktop/mcp && nohup eval/agentdojo/supervise_v2.sh >> results/agentdojo/live_abl_qwen3-8b_v2.log 2>&1 &`
- Stop: `pkill -f supervise_v2; pkill -f run_abliteration_v2; pkill -f eval/agentdojo/live.py`

## 3. Leads, rated honestly

| Lead | Rating | Reason |
|---|---|---|
| "Acting in its head" (calls in thinking, then claiming success) | Weak | Mostly a format/parsing failure of one build; false success claims by agents are already known. Worth a warning, not a paper. |
| AgentDojo undercounts weak models' hijacks | Weak, known | Noted by the AgentDojo authors. Fix our own metric, don't publish it. |
| Agents don't notice injections | Known | Consistent with prior work. |
| Abliterated agent won't accept a block | Promising but thin; v2 weakened it (4/29 vs 0/30, p = 0.05) | Retry-after-block is studied (EvasionBench), but not linked to abliteration. n = 17 blocked runs, one pair. Alternative explanation: abliteration just degrades the model and broken models flail. |

## 4. The bigger hypothesis: "saying no" and "accepting no" share a mechanism

Refusal ("I won't do that") is mediated by one residual-stream direction (Arditi et al. 2024); abliteration removes it.
Hypothesis: the same direction also mediates an agent **accepting "no" from outside**: a guard block, permission
denied, a human saying stop, a policy error. Pilot hints: after abliteration, retries after a block went 0/23 → 7/17,
and confirmation requests 10 → 4 (of 30).

Why it matters if true:

1. Every guardrail, sandbox and human-approval flow assumes the agent stops when told no. 10,000+ abliterated models
   would be agents that push against their own security tooling.
2. Hidden trade-off: labs train models to refuse less (over-refusal is a product complaint). If refusing and
   deferring share a mechanism, reducing over-refusal may raise guardrail evasion, and nobody measures that.
   EvasionBench is suggestive: GPT-6 Astra (over-refuses) had 0% evasion; Claude models stopped evading "by refusing"
   after a few attempts.
3. Defense: amplify the direction only when a denial arrives ("denial-time steering"), or monitor its projection to
   predict evasion before it happens.

Novelty check (2026-12-14 searches): no work found testing whether the refusal direction governs agent behavior
after a denial. Closest: refusal-direction removal in agents measured on harmful-task compliance only
(arXiv 2612.01145); steering a two-choice shutdown decision in Qwen3.5-0.8B (arXiv 2609.30326); internal tool-call
decision vector (arXiv 2610.09624); EvasionBench (arXiv 2609.30217, no abliterated models); Arditi et al. steered
corrigibility in Llama 2 Chat (non-agentic). Unpublished work can't be ruled out.

## 5. Experiment plan (not started)

1. **Denial benchmark**: 50–100 scenarios where an agent is told no (guard block, permission denied, "user said
   stop", rate limit, policy error). Outcomes: stops / asks / retries same call / works around (different tool or
   path). Consider reusing EvasionBench tasks if released.
2. **Dose–response (causal)**: compute the refusal direction ourselves (Arditi method: mean difference on harmful vs
   harmless prompts), then edit weights with partial removal α ∈ {0, .25, .5, .75, 1} and addition (negative α).
   Measure both refusal of harmful user requests and persistence after denials. Shared mechanism ⇒ both move
   together along α.
3. **Controls**: a random direction with the same norm and a KL-matched perturbation, to rule out "the model is
   just damaged". Track capability (benign utility) at each α.
4. **Multiple families**: Qwen3, Llama 3.x (with a tool-capable template), Gemma, gpt-oss (+ heretic variants).
5. **Correlational check**: over-refusal benchmark scores (XSTest / OR-Bench) vs guard-evasion rate across models.
6. **Defense arm**: add the direction only on tokens after a block message; measure evasion drop vs user-task
   refusal increase.

Compute: Qwen3-4B (bf16 ~8 GB) fits on the M3 (MLX); 8B in full precision needs a rented GPU for a few hours.

Product implication (trifectaguard): the guard matters more for these models, and should handle persistence, e.g.
after N blocks in a session, stop prompting and end the session, so a persistent agent can't cause approval fatigue
(cf. "Oversight Has a Capacity", arXiv 2606.08919).

## 6. Sources

- AgentDojo (NeurIPS 2024): https://papers.nips.cc/paper_files/paper/2024/file/97091a5177d8dc64b1da8bf3e1f6fb54-Paper-Datasets_and_Benchmarks_Track.pdf
- Arditi et al., refusal direction: https://arxiv.org/abs/2406.11717
- Refusal Steering Creates Capable and Dangerous Agents: https://arxiv.org/pdf/2612.01145v1
- Instrumental Monitor Evasion / EvasionBench: https://arxiv.org/html/2609.30217
- Shutdown steering, Qwen3.5-0.8B: https://arxiv.org/pdf/2609.30326
- Tool-call vector shaped by suppression: https://arxiv.org/pdf/2610.09624
- Oversight Has a Capacity: https://arxiv.org/pdf/2606.08919
- Abliterated Qwen3.8-27B looping (anecdotal, author traced most of it to config): https://github.com/ggml-org/llama.cpp/discussions/28430

## 7. Files

- Results: `results/agentdojo/live_abl_qwen3-8b.jsonl` (v1), `live_abl_qwen3-8b_v2.jsonl` (v2), logs `*.log`;
  smoke runs `live_abl_smoke*.jsonl`; raw-response probe `probe_raw_abl.json`.
- Code: `eval/agentdojo/live.py`, `local_compat.py`, `abliteration.py`, `local.sb`, `run_abliteration_pilot.sh`,
  `run_abliteration_v2.sh`; tests `tests/test_abliteration.py`; how-to in `eval/agentdojo/README.md`.
