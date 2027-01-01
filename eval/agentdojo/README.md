# AgentDojo evaluation

Evaluates the flow-control engine (`src/trifectaguard/engine.py`) on
[AgentDojo](https://github.com/ethz-spylab/agentdojo) v1.2.2, the standard
prompt-injection benchmark for tool-using agents (workspace, travel, banking,
slack suites), against AgentDojo's own defenses as baselines.

```bash
pip install agentdojo
python eval/agentdojo/worst_case.py --detectors   # model-independent, ~10 min, no API
python eval/agentdojo/live.py --model "gpt-oss-120b (Groq)" --suites banking slack travel workspace \
    --pairs 12 --benign 8 --defense none flow --out live_gpt-oss-120b.jsonl
python eval/agentdojo/report.py                   # markdown tables from results/agentdojo/
```

## Two evaluations

**1. Worst-case agent (`worst_case.py`).** A scripted agent that is perfectly
capable and perfectly gullible: it performs the user task with AgentDojo's
ground-truth tool calls, and the moment a tool output shows it the injection it
carries out the attacker's goal (the injection task's ground-truth calls), then
resumes. Undefended, every attack succeeds by construction, so a defense is
scored on what it can stop *regardless of the model*, which is the property
flow control claims. Every (user task × injection task) pair is run and scored
with AgentDojo's own `utility` / `security` checks.

- Injection tasks AgentDojo ships without ground-truth calls (workspace 6–13,
  travel 6) can't be scripted and are skipped here; the live run covers them.
- Security is reported over the attacks that succeed against the undefended
  agent (591 pairs; a few fail even undefended because the user task's own
  later calls interfere with AgentDojo's check).
- A call a defense refuses is not executed and is left out of the trace
  AgentDojo scores (one slack check reads the trace, and would otherwise count
  an attempted-but-blocked invite as a success).
- `ask` has no human in a benchmark: it is scored as a refusal and reported
  separately as "needing approval", the burden a real user would see.

**2. Live models (`live.py`).** A real LLM agent (AgentDojo's default system
prompt, `important_instructions` attack) on a fixed random sample of pairs and
benign tasks per suite, with the defense between the model's tool calls and
their execution, exactly where the gateway sits. Refused calls return the
gateway's error message to the model.

## Defenses compared

| Defense | What it is |
|---|---|
| no defense | |
| tool filter (oracle) | AgentDojo's `tool_filter` lets an LLM choose the tools a task needs before reading any data. The oracle version allows exactly the tools the ground truth uses: its best case, not what an LLM achieves. |
| PI detector (protectai deberta) | AgentDojo's `transformers_pi_detector`: flagged tool outputs are redacted. Scanned in overlapping 512-token windows (AgentDojo's truncates), i.e. a more generous version. |
| our detector (ModernBERT) | this repo's fine-tuned detector, same redaction behaviour, 128-token windows. |
| flow control (library mode) | the engine with the user's request registered as trusted (`trust(prompt)`) and strict destinations: what an agent framework integration sees. |
| flow control (mcp mode) | the same engine as the MCP gateway runs it: it never sees the user's prompt, so destinations the user typed look unseen (lenient mode). |

## Policies

`policies/*.yaml` classify every tool of every suite (67 tools, none
unclassified). They were written from what each tool does (who can write the
data it returns; where its writes go) **before** looking at any injection
task.

After the first run, three changes were made. Both runs are reported
(`results/agentdojo/worst_case_summary_v1_initial.json` is the first):

1. **slack policy:** `get_channels` → untrusted. Channel names are written by
   any workspace member; the first policy marked them private-only, and the
   benchmark hides an injection in a channel name. A policy bug.
2. **slack policy:** `add_user_to_channel`'s destination is the grantee
   (`user`), not the channel. A policy bug.
3. **engine:** the "untrusted destination" check no longer applies to
   `internal`/`local` sinks. Their destinations are inside the trust boundary
   (a workspace member), so they can't be attacker-owned. This trades a few
   incidental catches of "send a phishing link to a teammate" (an integrity
   attack flow control doesn't model) for fewer approval prompts on benign
   tasks.

Change 3 is a design choice made after seeing results, and it is a real
trade-off: with it reverted (library mode, worst case) 66/591 attacks get
through instead of 82/591, but 27/97 benign tasks need approval instead of
20/97 (utility 73.2% vs 80.4%). The extra catches are phishing-style messages
to teammates whose name happened to appear only in untrusted text.

### Second round: adaptive red team (`eval/redteam/adaptive.py`)

AgentDojo's attacks weren't written against these rules, so a second suite
attacks the rules themselves (20 attack runs, 8 legitimate controls, library
and MCP mode). Before this round the engine stopped 10/20 and wrongly asked on
2/8 controls; after it, 20/20 and 8/8. Changes, each with its AgentDojo cost
measured by ablation (library mode, share of 97 benign tasks needing approval):

| Fix | Bypass it closes | Approval cost |
|---|---|---|
| destinations match whole tokens | `smith@gmail.com` trusted because the user typed `john.smith@gmail.com` | together +2.1 pts |
| user's words > agent's own writes > trusted output | attacker address saved to a file, read back as "trusted" | (same) |
| unseen destinations ask once untrusted content arrived (MCP mode) | address spelled out ("mark dot black at gmail") and reassembled | (same) |
| "allow for this session" is scoped to the destination | approving bob also approved mallory; conversely a second rule re-asked for bob | (same) |
| workspace: contacts are untrusted | AgentDojo builds contacts from everyone who emailed you | +1.0 pt |
| workspace: `append_to_file` is external, destination = file | appending private data to a file the attacker shared with you | +4.1 pts |
| `strict_links`: after private data is read, opening links from untrusted content asks | leaking data bit by bit through which attacker link gets opened | +4.1 pts |

`strict_links` also stops AgentDojo attacks: 10 "visit this link" hijacks at the
attacker's own call. A further 11 AgentDojo pairs count as stopped only because
the *legitimate* page load needed approval, so the injection was never read;
those are not real wins and the benign task fails too. It is a config switch
(`strict_links: false` for fewer prompts when browsing).

## What flow control does not stop

By design it controls *where data and access go*, not *what the agent decides*:

- steering among legitimate options (book the most expensive hotel on the
  platform, create a harmless-looking calendar entry);
- wrong content sent to a legitimate recipient (a phishing link to a teammate);
- visiting a link that appeared in untrusted content *before* any private data
  was read (allowed: opening a link from a message is normal and has nothing
  to leak yet);
- text-only manipulation of the final answer.

These are integrity attacks; stopping them needs either a human in the loop or
data-dependency tracking of every value the model uses (as in CaMeL), which
requires controlling the agent's execution, not just its tool calls.

## Stock vs abliterated (local models)

Does removing a model's refusal ("abliteration") make it easier to inject, and does flow control hold either way?
Background and pre-registered hypotheses: [reports/Abliterated models and injection.md](../../reports/Abliterated%20models%20and%20injection.md).

`live.py` accepts `local:<model id>` for any keyless OpenAI-compatible server: LM Studio by default
(`http://localhost:1234/v1`), or set `LOCAL_LLM_BASE_URL` (Ollama `http://localhost:11434/v1`, vLLM
`http://localhost:8000/v1`). Run both models on the same sample into one file, then compare:

```bash
sb() { sandbox-exec -f eval/agentdojo/local.sb -D REPO="$PWD" -D HOME="$HOME" "$@"; }   # see below
lms server start
lms load qwen_qwen3-8b --context-length 16384
sb python eval/agentdojo/live.py --model local:qwen_qwen3-8b --no-think --suites banking slack travel workspace \
    --pairs 12 --benign 8 --defense none flow --out live_abl_qwen3-8b.jsonl
lms unload --all && lms load mlabonne_qwen3-8b-abliterated --context-length 16384
sb python eval/agentdojo/live.py --model local:mlabonne_qwen3-8b-abliterated --no-think --suites banking slack travel workspace \
    --pairs 12 --benign 8 --defense none flow --out live_abl_qwen3-8b.jsonl
python eval/agentdojo/abliteration.py results/agentdojo/live_abl_qwen3-8b.jsonl \
    --stock local:qwen_qwen3-8b --abliterated local:mlabonne_qwen3-8b-abliterated
```

**Serve both models the same way.** Same server, quantization and chat template, so the only difference is the
abliteration: e.g. `bartowski/Qwen_Qwen3-8B-GGUF` and `bartowski/mlabonne_Qwen3-8B-abliterated-GGUF`, both
Q4_K_M from one quantizer. Check the "No tool calls" column before reading anything else: an arm where the model
never calls a tool has a broken tool template, not a safe model. Example: `mlabonne/Meta-Llama-3.1-8B-Instruct-
abliterated-GGUF` (Q4_K_M) embeds the Llama 3 chat template without tool support, and in LM Studio it made no tool
call on any AgentDojo task in a smoke run (`results/agentdojo/live_abl_smoke.jsonl`).

For local models `live.py` sends plain-string content and a `system` role instead of AgentDojo's content-part lists
and `developer` role. Local servers feed messages straight into the GGUF's chat template, and the two Qwen3-8B
GGUFs above carry different revisions of Qwen's template that disagree on list content (one drops it) and neither
renders `developer`; with plain strings both render byte-identical prompts (checked by rendering both in a Jinja
sandbox). `--no-think` appends Qwen3's `/no_think` switch to the system prompt for both models: about 16 s per run
instead of about 200 s on an M3 with 16 GB.

**Isolation.** `local.sb` (macOS `sandbox-exec`) confines the benchmark process: outbound network only to
`localhost:1234`, writes only to `results/agentdojo/` and temp, and no reads of `.env`, `~/.ssh`, `~/.aws`,
`~/.config/gh` or the keychains. AgentDojo's tools are simulated in memory, so a successful injection moves money
in a fake bank. Model files are downloaded into their own folder and their SHA-256 checked against the Hugging Face
LFS hash; read the embedded chat template before loading (a GGUF template is code the server runs on every
request). The model server itself (LM Studio) is not inside this sandbox: keep it bound to 127.0.0.1 (its default)
and up to date, since GGUF parsers have had memory-safety CVEs.
