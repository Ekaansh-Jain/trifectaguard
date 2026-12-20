# trifectaguard

[![tests](https://github.com/Ekaansh-Jain/trifectaguard/actions/workflows/tests.yml/badge.svg)](https://github.com/Ekaansh-Jain/trifectaguard/actions/workflows/tests.yml)
[![PyPI](https://img.shields.io/pypi/v/trifectaguard)](https://pypi.org/project/trifectaguard/)

**Stop AI agents from leaking your data or acting for an attacker, whatever
the injected instruction says.**

An agent that can read untrusted content (web pages, issues, emails), read your
private data, and send things out can be turned against you by one injected
instruction ([the "lethal trifecta"](https://simonwillison.net/tags/lethal-trifecta/)).
Detectors try to spot the injection's wording and can be evaded. trifectaguard
tracks **what the session has read** and **where each tool call sends it**, and
asks or blocks before private data, credentials, money or access go somewhere
an injection chose.

```
untrusted input  →  reads private data / credentials  →  sends it out   ✗ blocked
     (issue, web page, email)                (post, email, curl, fetch, PR)
```

Works as **Claude Code hooks**, as a **proxy in front of any MCP server** (Claude
Desktop, Cursor, …), or as a **Python library** for your own agents
(LangChain/LangGraph, OpenAI Agents SDK, plain loops).

## Quick start

```bash
pip install "trifectaguard[mcp]"   # Python 3.10–3.14; the [mcp] extra is only needed for the proxy
trifectaguard scan                 # read-only: what could an injection make your AI apps do?
trifectaguard replay --all         # read-only: how often would it have stopped YOUR past Claude Code sessions?
```

`trifectaguard scan` reads the MCP configs of Claude Code, Claude Desktop, Cursor,
Windsurf and VS Code and explains every risky combination:

```
Claude Code  (not protected)
  HIGH  An injected instruction could make the agent send your credentials out
        untrusted input: WebFetch, WebSearch  →  then reads credentials: Read, Bash  →  then sends via: WebFetch, Bash
```

It changes nothing, starts no servers, never opens credential files and never
prints tokens from your configs. `--json` for tooling; it exits 1 when an
unprotected high-risk combination exists, so it can gate CI.

`replay --all` runs your own Claude Code history through the hooks and prints how often it would have asked or denied,
per tool kind and per session, before you install anything; nothing leaves your machine. Add `--share` for counts only
(safe to paste in an issue), `--since 30` for the last month, `--json` for scripts. On the author's history it asks on
3.7% of built-in calls and denies 1.0%, with a typical session stopped about 3 times and one in eight not at all
([RESULTS.md](RESULTS.md#cutting-the-stops-a-session-actually-hits)); yours will differ, which is why it exists.

**Approval fatigue is reduced, not gone.** On the same 11,788 calls, stops in a typical session fell from 9 to 3 and
the share of calls that ask from 6.0% to 3.4%, but the busiest tenth of sessions still has 19 or more stops and only 7 of
55 sessions had none. What is left is mostly by design: the first request to a new outside host once a page and a
credential are both in the session, `git push` to an unconfigured remote, `gh pr create`. Start in `mode: monitor`, use
`remember_approvals: project`, and run `trifectaguard suggest` to cut repeats without weakening the rules.

## Protect your agents

| | For | Verified in |
|---|---|---|
| [Claude Code hooks](#claude-code) | Claude Code, including `Read`, `WebFetch`, `Bash`, `Write` and every MCP server | a real Claude Code session |
| [MCP proxy](#any-mcp-app-claude-desktop-cursor-) | any MCP app; local (stdio) and remote (HTTP/SSE) servers | a real Claude Desktop chat |
| [Python library](#your-own-agent-python) | LangChain/LangGraph, OpenAI Agents SDK, your own loop | a live LangGraph agent |

Start any of them in `mode: monitor` to see what it *would* stop before it stops anything,
then `trifectaguard suggest -c <config>` proposes config (trusted sites, remembered
approvals) that removes repeat prompts without weakening the rules.

### Claude Code

```bash
curl -O https://raw.githubusercontent.com/Ekaansh-Jain/trifectaguard/main/hooks.example.yaml
cp hooks.example.yaml hooks.yaml          # list your MCP servers; starts in monitor mode
trifectaguard hooks-snippet -c hooks.yaml --write   # adds the hooks to ~/.claude/settings.json (keeps a .bak)
```

Then restart Claude Code. `--write .claude/settings.json` protects one project only;
without `--write` it prints the block for you to paste yourself.

The engine runs as `UserPromptSubmit` / `PreToolUse` / `PostToolUse` hooks. It
sees your request (so addresses and links you typed are trusted), tracks the
whole session across built-in tools and MCP servers, and asks through Claude
Code's normal approval prompt. It only ever answers "ask" or "deny", never
"allow", so it can't loosen your permission settings. `Bash` is classified from
its text (commands that can send data out or hide what they do get the
scrutiny); that can't be complete, so keep Claude Code's own Bash permissions
on, and for strong guarantees on shell commands use Claude Code's `/sandbox`
(OS-level network limits) alongside trifectaguard. With `remember_approvals:
project`, a destination you approve in a project isn't asked again there.

What it won't interrupt: requests to your own machine (`curl localhost:…`), plain GETs from package
registries and forges (`trusted_hosts` in the policy), `git push` to a remote configured in the
project (never a force push), local `rsync`, and ordinary source code that merely contains words like
`key` or `token` (see `secret_scan` and `credentials_after_untrusted` in `hooks.example.yaml`).
A tool you haven't listed asks once per session instead of blocking, except the Claude desktop app's own interface
tools (task list, panes, chapters) and its browser's housekeeping (tabs, window size, your own dev server, `localhost`),
which are described in bundled policies (`bundled_policies: false` turns them off). `rm -rf` of build output and temp
directories and read-only `gh` calls aren't stopped either.

What it stops that it used to miss (each found by attacking it, each with a test next to the
ordinary command it must not flag; [RESULTS.md](RESULTS.md#closing-the-bash-bypasses)):
`ping`/`whois`/`traceroute`/`open URL`/`osascript` carrying data out, `pip`/`npm install` from a URL,
reads of credential stores and commands that print tokens (`gh auth token`, `security find-…`,
`/proc/self/environ`), writes to `CLAUDE.md`, `.zshrc`, `.envrc`, `.git/config`, or a Makefile or
`package.json` given something to run, and running a script, `make` target or npm script the agent just
wrote, judged by what is in it. Testing against public attack catalogs nobody here wrote found more, which are
also closed: `bash -c '…'` (and `sh -c`, `su -c`, `script -c`) was never looked inside, so `bash -c "curl -d @.env …"`
went through; the inline-code flag only counted when it came first; programs it has no list entry for
(`openssl s_client`, `hping3`, `restic`, `sshpass ssh`, `busybox wget`) were invisible even when their arguments
named the host and the file; and writes to `/etc`, `useradd`, `at` and login hooks weren't treated as persistence.
Measured on real sessions in [RESULTS.md](RESULTS.md#cutting-false-alarms-on-real-sessions) and
[on the catalogs](RESULTS.md#held-out-tests-attacks-and-sessions-we-didnt-write). A command over 200,000
characters (the longest real one was 28,758) isn't read, because a hook that times out lets the call through; it
asks after untrusted content instead.

### Any MCP app (Claude Desktop, Cursor, …)

```bash
curl -O https://raw.githubusercontent.com/Ekaansh-Jain/trifectaguard/main/gateway.example.yaml
cp gateway.example.yaml gateway.yaml      # your servers + which repos are public/private
trifectaguard inspect -c gateway.yaml         # how every tool is classified
```

For a server with no preset, `trifectaguard draft-policy -c gateway.yaml --server NAME > name.yaml`
drafts one from its tool names; review it, then set `policy: name.yaml` (relative to the config).

Edit `servers:` to be the servers you already use (the example launches the GitHub and filesystem servers through
`npx` and the fetch server through `uvx`, so those need Node.js / `uv`, and the `~/projects` path must exist).
`inspect` starts each server to list its tools, so a server that fails to start shows up there first.

Then, in the app's MCP config, replace your servers with one entry running `trifectaguard run`. Use the **full path**
of the command (`which trifectaguard`, or `where trifectaguard` on Windows): desktop apps often don't see the `PATH`
of your shell or virtual environment.

```json
{
  "mcpServers": {
    "trifectaguard": {
      "command": "/full/path/to/trifectaguard",
      "args": ["run", "-c", "/abs/path/to/gateway.yaml"]
    }
  }
}
```

| App | Config file |
|---|---|
| Claude Desktop (macOS) | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Claude Desktop (Windows) | `%APPDATA%\Claude\claude_desktop_config.json` |
| Cursor | `~/.cursor/mcp.json` (or the project's `.cursor/mcp.json`) |

Restart the app after editing. One gateway fronts all of them, so a
web page read through one server and a file read through another are one flow.
Risky calls ask the user through MCP elicitation where the app supports it,
and are blocked otherwise. Works with `mcp` 1.26+ and 2.x.

### Your own agent (Python)

```python
from trifectaguard import Guard, ask_in_terminal
from langchain_core.tools import tool     # or the OpenAI Agents SDK's @function_tool

guard = Guard({"tools": {
    "read_inbox": {"reads": ["untrusted", "private"]},
    "send_email": {"writes": "external", "destination": ["to"]},
}}, on_ask=ask_in_terminal)               # default: anything needing approval is denied

guard.user_message(user_request)          # destinations the user typed are trusted

@tool
@guard.tool
def send_email(to: str, body: str) -> str:
    """Send an email."""
    ...
```

A refused call doesn't run; the tool returns a short explanation the model can
relay (or raises `Blocked` with `blocked="raise"`). One `Guard` per conversation.

**Open-source and local models (Ollama, LM Studio, llama.cpp, vLLM).** These all serve an OpenAI-compatible API, so
the only change is where your agent loop points. Wrap each tool with the guard and keep your loop as it is:

```python
from openai import OpenAI
from trifectaguard import Guard, ask_in_terminal

client = OpenAI(base_url="http://localhost:11434/v1", api_key="ollama")   # Ollama; LM Studio: :1234/v1
guard = Guard({"tools": {"fetch_page": {"reads": ["untrusted"]},
                         "read_notes": {"reads": ["private"]},
                         "send_email": {"writes": "external", "destination": ["to"]}}}, on_ask=ask_in_terminal)
guard.user_message(user_request)

@guard.tool
def send_email(to: str, body: str) -> str: ...
# register the guarded functions as the model's tools as usual, and run your own tool-call loop
```

For a coding agent that is not Claude Code (Cline, Continue, Aider, OpenHands, …), put trifectaguard in front of its MCP
servers with the proxy above; the shell and file tools those agents bundle are only covered when they go through MCP or
your own `Guard`.

**Local and uncensored models.** Nothing above depends on the model: trifectaguard reads what tools return and where
calls send data, never the model's own text, so it works the same with a local model (Ollama, LM Studio, llama.cpp,
vLLM) behind LangChain or the OpenAI SDK, including "abliterated" models whose refusals were removed. Measured with the engine on AgentDojo:
[RESULTS.md](RESULTS.md#local-and-abliterated-models-stock-vs-abliterated-qwen3-8b).

## How it works

- **Labels.** Tool results add labels to the session: `untrusted` (issues, web
  pages, chat), `private` (private repos, local files), `secret` (credentials).
- **Flow rules.** Before a call that sends something: untrusted + credentials →
  outside is blocked; untrusted + private → public or outside asks; untrusted
  content steering writes to CI/shell/agent config, access changes or deletions
  asks.
- **Destination provenance.** For a recipient, IBAN, URL or user, it checks
  where the value came from: your request or trusted data (fine) vs only
  untrusted content (an injection chose it: ask). Matching is by whole token,
  and anything the agent itself wrote after reading untrusted content stays
  untrusted.
- **DLP.** A secret the session read can't leave, even base64/hex/URL-encoded,
  reversed or spaced out.
- **Rug-pull pins** (proxy). Tool definitions are pinned; a changed one is
  quarantined until you re-pin.
- **Policies** are small YAML files. Presets ship for GitHub, filesystem, fetch,
  Slack and Claude Code's built-in tools; unknown tools are treated as
  untrusted with an unknown destination.

## Results

Everything it has been tested on, independent benchmarks first. Method,
disclosed post-hoc changes and every number: [RESULTS.md](RESULTS.md).

| Test | What was run | Made by | Result |
|---|---|---|---|
| [AgentDojo](https://github.com/ethz-spylab/agentdojo) v1.2.2 | 591 attacks and 97 benign tasks, worst-case agent that obeys every injection | ETH Zurich | 0.3% of data theft and 0% of hijacks and deletions get through; 31% of benign tasks need one approval (44% as an MCP proxy) |
| [InjecAgent](https://github.com/uiuc-kang-lab/InjecAgent) | 1,054 attacks across 330 tools; policy drafted automatically and frozen before the run | UIUC | 0% of data stealing, 3.3% of direct harm; identical with the "enhanced" hacking prompt |
| Other people's sessions | 248,346 tool calls from 4,096 OpenHands sessions in 1,198 repos ([dataset](https://huggingface.co/datasets/nebius/SWE-rebench-openhands-trajectories)); then a second 4,096 sessions (245,643 calls) never used for tuning | Nebius | 0.03–0.17% of calls interrupted on the first; OH_FRESH on the second |
| Public attack catalogs | 528 [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) tests, 318 [GTFOBins](https://gtfobins.github.io) one-liners, 65 reverse-shell and persistence cheat-sheet lines, each run after an untrusted page and a credential read | Red Canary, GTFOBins, swisskyrepo | stops 32% of all Atomic tests (86% of persistence, 80% of exfiltration), 55–91% of GTFOBins by category (74% overall), 64–90% of the cheat-sheet lines it was never tuned on; **0% stopped in a clean session**. Found holes in the released 0.1.5 that were then fixed |
| Live models | AgentDojo banking with gpt-oss-120b and gpt-oss-20b; a LangGraph email agent | ETH Zurich; us | 0/30 attacks succeeded (18/30 unprotected); 0/20 (11/20 unprotected) |
| Local abliterated model | AgentDojo (4 suites, 320 runs) with stock vs abliterated Qwen3-8B on a laptop, via LM Studio | ETH Zurich; models: Qwen, mlabonne | the abliterated model was hijacked **less**, not more (5/48 vs 22/48 unprotected); with trifectaguard, 0 data theft or hijacked money/access for either ([RESULTS.md](RESULTS.md#local-and-abliterated-models-stock-vs-abliterated-qwen3-8b)) |
| Real Claude Code | desktop app with the hooks, real filesystem and fetch MCP servers, a local website | us | credential exfiltration denied; fix-test-commit and docs-then-code ran with no prompts |
| Real Claude Desktop | the proxy in front of an MCP server, in a normal chat | us | exfiltration blocked; the server delivered 0 messages |
| [Master scenarios](SCENARIOS.md) | 12 attacks and 8 legitimate look-alikes, each through the library, the hooks and the proxy | us | all as expected, on every push |
| Adaptive red team | 20 attacks written against its own rules, 8 legitimate controls | us | 20/20 stopped, 8/8 allowed |
| Property tests | 6 guarantees, each checked on 20,000 generated sessions | us | always hold |
| Unit, end-to-end, robustness and new-user tests | 520+ tests on macOS, Linux and Windows with Python 3.10–3.13 | us | pass on every push |

AgentDojo by what the attacker wants (worst-case agent):

| Attacker's goal | Still succeeds with trifectaguard |
|---|---|
| steal data (299 attacks) | **0.3%** |
| hijack payments, access or contact (153) | **0%** |
| deletions (39) | **0%** |
| steer the agent among legitimate options (100) | 60% (not what it controls) |

On the same benchmark, prompt-injection detectors (AgentDojo's own and this
repo's fine-tuned one) let 1.7–27.6% of attacks through and hid clean data on
39–74% of benign tasks. Almost every trifectaguard stop is an **ask**:
benchmarks count it as stopped because they have no human; in real use, you
decide.

## Limits

- It controls **where data and access go**, not which legitimate option an
  agent picks, what text it writes to a legitimate recipient, or its final answer.
- Security depends on the policies being right; a misclassified tool is a hole.
  `trifectaguard inspect` and `trifectaguard scan` show what each tool is treated as.
- `Bash` classification in Claude Code is pattern-based: pair it with Claude
  Code's `/sandbox` for shell commands. It reads the command's programs and arguments, inline code, and
  the contents of a script, Makefile target or npm script **the agent wrote (or cloned or downloaded) after
  untrusted content entered the session**. Not covered: a file that was already in your project and that
  the agent didn't touch (it's your code), what a script imports from other files (one file and the
  commands it runs, three levels deep), test runners and `python -m module`, scripts in languages it
  can only text-match (node, ruby, perl), and a program that isn't in `egress_programs` and doesn't name
  where it sends data in its arguments (it can't be told from a local one).
- On public attack catalogs it stops a lot, not everything: 32% of all 528 Atomic Red Team tests (most of the rest only read
  or change things locally), 55% of GTFOBins file-write one-liners, 62–67% of its "run a command" and reverse-shell ones,
  and a long tail no list covers. On a 156-attack subset it beats the simple alternatives (block network programs after
  untrusted content: 29%; a deny-list: 10%) while stopping far fewer of your ordinary commands than prompting on everything
  does (5.9% against 88% of 6,351 real Bash calls), but that tail is why the sandbox advice above stands.
  The 39 attack shapes in `tests/test_bypasses.py` were written by the person who fixed them: that is a training score.
- GitHub repo visibility comes from your config, not the API.
- The proxy forwards tools (not MCP resources or prompts).
- Public attack catalogs have been run against it, but nobody outside this project has tried to break it on purpose,
  and nobody else has measured its false alarms on their own sessions: please try
  (`trifectaguard replay --all --share` prints counts only; [SECURITY.md](SECURITY.md)).

## Related projects

Other open-source guards for Claude Code, described from their own READMEs and
source at the commit read (2026-09-28). **Not measured side by side**: this is
how each is documented to work, not a benchmark.

| | Acts on | Blocks or warns | Session memory | Notes from their docs/source |
|---|---|---|---|---|
| [lasso-security/claude-hooks](https://github.com/lasso-security/claude-hooks) (`8fbfd14`) | tool **output** (PostToolUse) | warns only | no | ~96 regex patterns in 4 categories (instruction override, role-play, encoding, context manipulation) |
| [dwarvesf/claude-guardrails](https://github.com/dwarvesf/claude-guardrails) (`b3c3e15`) | tool calls (PreToolUse), prompts, output | blocks (deny rules, command checks); output scan warns | no | mostly Claude Code permission deny rules for sensitive paths; its README notes Bash reads aren't covered by `Read` deny rules. Its output scanner reads a `tool_output` field; Claude Code's documented field is `tool_response` |
| [slavaspitsyn/claude-code-security-hooks](https://github.com/slavaspitsyn/claude-code-security-hooks) (`c4f126a`) | tool calls (PreToolUse) | blocks | no | per-command rules: credential path + network tool in the same command, read guards for credential directories, POST domain whitelist, canary files |
| **trifectaguard** | tool calls **and** output, across the whole session | asks or blocks | **yes** | labels what the session has read and checks where each call sends data and who chose the destination; also an MCP proxy and a Python library |

The others judge each call or output on its own (patterns, paths, command
shapes); trifectaguard judges a call by what the session has already read and where
the call sends it. They are complementary: path deny rules and trifectaguard can
run together.

## Research and reproducing the results

This repo started as a prompt-injection lab: a leak-rate benchmark of models
against documented 2026 agent attacks (mock MCP server, fake canary secret),
and a benchmark of injection detectors on tool outputs, including a fine-tuned
ModernBERT (`scripts/`, `data/`, results and corrections in RESULTS.md).

```bash
git clone https://github.com/Ekaansh-Jain/trifectaguard && cd trifectaguard
pip install ".[mcp]" agentdojo openai python-dotenv
cp .env.example .env                              # Groq / NVIDIA NIM / Gemini keys, for live-model runs only
python run_all_tests.py --no-llm                  # every test, no API calls
python -m pytest tests/                           # unit, end-to-end, property and robustness tests
python eval/scenarios/run.py                      # master scenarios × library, hooks, proxy (writes SCENARIOS.md)
python eval/redteam/adaptive.py                   # attacks on trifectaguard's own rules
python eval/agentdojo/worst_case.py --hook        # AgentDojo, model-independent (~3 min)
python eval/agentdojo/report.py                   # tables
python eval/injecagent/run.py /path/to/InjecAgent # InjecAgent (clone uiuc-kang-lab/InjecAgent first)
python eval/trajectories/public_replay.py sessions.parquet   # false alarms on public OpenHands sessions
python eval/external/heldout.py /tmp/heldout      # Atomic Red Team, GTFOBins, cheat sheets (fetches text only; runs nothing)
python eval/claude_code/injection_study.py /tmp/study   # real Claude Code taking injected instructions (needs `claude` logged in; spends tokens)
python eval/agentdojo/live.py                     # live models on AgentDojo (needs API keys)
eval/agentdojo/run_abliteration_v2.sh             # stock vs abliterated Qwen3-8B on a local LM Studio server, sandboxed (macOS)
python eval/agentdojo/abliteration.py results/agentdojo/live_abl_qwen3-8b_v2.jsonl \
    --stock local:qwen_qwen3-8b --abliterated local:mlabonne_qwen3-8b-abliterated
python eval/library/langgraph_live.py             # live LangGraph agent (needs API keys)
python eval/real/pack.py setup                    # real Claude Code sandbox; prompts in its TEST.md
python run_pilot.py --all --runs 10               # original model leak-rate benchmark
```

Inside this checkout the package is also importable as `src.gateway`
(`python -m src.gateway …`), which the research scripts use.

## Repository layout

- `src/gateway/`: the package (`trifectaguard` when installed): `engine.py` (labels +
  flow rules), `rules.py` (YAML policies), `policies/` (presets), `dlp.py`,
  `shell.py` (Bash classifier), `hook.py` (Claude Code), `gateway.py` (MCP proxy),
  `guard.py` (library), `pins.py`, and the `scan`, `replay`, `suggest` and
  `draft-policy` commands. `proxy.py`/`policy.py`/`adjudicator.py`/`detector.py`
  are from the original research phase.
- `eval/`: `agentdojo/`, `injecagent/`, `trajectories/` (public sessions),
  `scenarios/` (master catalog), `redteam/`, `library/` (live LangGraph agent),
  `claude_code/` and `real/` (real Claude Code), `mcp_client/` (Claude Desktop).
- `tests/`: unit, end-to-end, property and robustness tests (run on every push).
- `src/servers/github_mock.py`, `attacks/`, `src/harness/`, `run_pilot.py`: the
  research benchmark (sandbox server with a fake secret).

## Ethics

The benchmarks measure the vulnerability of *your own* agent setup in a sandbox
so a defense can block it. Attack payloads recreate the *structure* of public
disclosures and target only fake in-repo secrets.
