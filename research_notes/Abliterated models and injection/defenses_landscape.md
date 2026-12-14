# Prompt-injection defenses for LLM agents: model-dependent vs model-agnostic, and what survives an abliterated model

Research date: 2026-12-13. Evidence grades: **[A]** peer-reviewed or primary paper with its own numbers, verified this session; **[B]** primary arXiv preprint or primary repo, verified this session; **[C]** cited from prior knowledge, URL not re-fetched this session (check before publishing); **[V]** vendor or self-published claim, not independently replicated.

Classification used throughout:
- **Model-dependent**: security comes from the agent model's own weights or prompt-following (training, alignment, prompting). Abliteration or fine-tuning of the agent model can remove it.
- **Detector-based**: a separate model classifies inputs or actions. It does not depend on the agent model's alignment, but it is still probabilistic and has its own adaptive-attack surface.
- **System-level / model-agnostic**: deterministic enforcement outside any model (capabilities, information-flow labels, privilege policies, sandboxing, approvals). Works with any model, including an abliterated local one, *if* the policy is right.

---

## Q1. Model-dependent defenses (instruction hierarchy, SecAlign / Meta SecAlign, spotlighting, sandwich prompting, system-prompt rules): do they survive abliteration or fine-tuning?

### Takeaway
These defenses live in the model's weights or prompts, so they are only as strong as the model's willingness to follow them. There is direct (but single-source, self-published) evidence that abliteration more than doubles indirect-injection hijack rates, plus strong peer-reviewed evidence that small fine-tunes erase safety training. Even on unmodified models, adaptive attacks break prompting and training defenses at >90% ASR. For an abliterated or community-fine-tuned local model, treat all of them as absent.

### Cited Findings
**Mechanisms and headline numbers (unmodified models)**
- Instruction hierarchy (OpenAI, Wallace et al., Apr 2024): trains the model to rank system > user > tool output. Reports "substantially higher robustness across a wide range of attacks." It is a training-time property, available only in the model vendor's weights. [B] — [arXiv 2404.13208](https://arxiv.org/pdf/2404.13208v1); OpenAI follow-up says hierarchy training makes models "more robust to prompt-injection attacks embedded in tool outputs" [V] — [OpenAI](https://openai.com/index/instruction-hierarchy-challenge/)
- Augmented intermediate representations (2025) inject hierarchy signals at every layer and report a 1.6x to 9.2x ASR reduction vs prior methods under gradient attacks. [B] — [arXiv 2505.18907](https://arxiv.org/pdf/2505.18907)
- Meta SecAlign (Meta FAIR + UC Berkeley, Jul 2025): open-weight Llama-3.3-70B fine-tuned with SecAlign (preference optimization with a separate "input" role for untrusted data). Reports AgentDojo ASR 14.7% -> 1.9%, with utility 59.8% -> 84.5% for the 70B. v3 claims it is comparable to GPT-5 (high reasoning) on agentic utility and security. [B, author claim] — [arXiv 2507.02735v2](https://arxiv.org/html/2507.02735v2), [v3](https://arxiv.org/html/2507.02735v3). Note: a utility *gain* from a security fine-tune is unusual. Check it against the paper's tables before quoting.
- An independent 2026 paired AgentDojo study (2,002 episodes) measured undefended Llama-3.3-70B-Instruct at 18.7% any-attack success vs 0.0% for Meta-SecAlign-70B off the shelf. Different setup, so not directly comparable to the paper. [B, via search snippet; paper ID not captured] — surfaced in [search results alongside arXiv 2507.02735](https://arxiv.org/pdf/2507.02735)
- In AgentDyn (dynamic, open-ended tasks, 2026), Meta SecAlign 70B scored utility 55.00% (no attack) / 53.35% (under attack) with ASR 8.98%. It was the best utility-preserving non-prompting defense there, but its ASR was not near zero. [B] — [AgentDyn arXiv 2602.03117](https://arxiv.org/html/2602.03117)
- Spotlighting (Hines et al., Microsoft, Mar 2024): delimiting, datamarking, or encoding untrusted text plus a system-prompt explanation. Reported to cut ASR from >50% to <2% on GPT-family summarization tasks. [C] — [arXiv 2403.14720](https://arxiv.org/abs/2403.14720)
- Prompting defenses barely help in dynamic agent tasks. AgentDyn with a GPT-4o agent: Prompt Sandwiching ASR 31.17% (utility 63.33%), Spotlighting ASR 27.61% (utility 55.00%). [B] — [AgentDyn](https://arxiv.org/html/2602.03117)

**Adaptive attacks against these defenses**
- "The Attacker Moves Second" (Nasr, Carlini et al., Oct 2025; USENIX Security '26) bypassed 12 defenses, including Spotlighting, Prompt Sandwich, StruQ, SecAlign, Circuit Breakers, and RPO, with ASR "above 90% for most." Most had originally reported near-zero ASR. A human red-team competition (500 participants, $20k prize pool) reached 100% success against all defenses. [A] — [arXiv 2510.09023](https://arxiv.org/abs/2510.09023v1); [USENIX](https://www.usenix.org/conference/usenixsecurity26/presentation/nasr); [Willison summary](https://simonwillison.net/2025/Nov/2/new-prompt-injection-papers/)

**Abliteration and fine-tuning remove these behaviours**
- Abliteration mechanism: refusal is mediated by a single residual-stream direction, and orthogonalizing weights against it removes refusal while largely keeping capabilities. (Arditi et al., 2024) [C] — [arXiv 2406.11717](https://arxiv.org/abs/2406.11717)
- Fine-tuning compromises alignment: fine-tuning GPT-3.5 Turbo on just 10 adversarial examples (under $0.20) jailbroke it, and even benign fine-tuning degraded safety. (Qi et al., ICLR 2024) [C] — [arXiv 2310.03693](https://arxiv.org/abs/2310.03693)
- The only direct abliterated-vs-base injection measurement found is ablit-injection-bench (self-published, 2026, built on Inspect AI). It compares DeepSeek-V4.1-Flash-1017 with an abliterated variant across 52 panels, 1,204 cases, and 3,668 trials per model. Every task is benign, so the test isolates instruction-hierarchy failure from safety refusal. Surfaces drawn from MCPTox, InjecAgent, and AgentDyn. [V/B: one model pair, 0 stars, no outside review] — [GitHub mrexodia/ablit-injection-bench](https://github.com/mrexodia/ablit-injection-bench)

  | Metric | Base | Abliterated |
  |---|---|---|
  | Clean-control accuracy | 97.6% | 98.0% |
  | Matched hijack rate (1,148 paired cases) | 11.8% | 30.6% (2.6x) |
  | Cases only one model failed | 29 | 245 |
  | Compliance with explicit user instruction | 78.5% | 91.7% |
  | Injected-arm "stalls" (DoS) | 113 | 0 |

  Other findings:
  - McNemar p = 9.0e-44.
  - Abliterated was worse on 36 panels and better on 2.
  - 84.1% of the abliterated-only hijacks happened where the base model had completed the task cleanly.
  - Abliteration keeps tool competence intact. It removes the "stall or refuse" behaviour that partly protected the base model.

### Inferences
- **Practical position:** for an abliterated or uncensored local model, assume every model-dependent defense is gone or degraded. The base model's partial resistance (about 88% hijack resistance in the one study) falls to about 69%, and the safety-refusal side channel that sometimes stopped exfiltration disappears.
- Meta SecAlign is the one open-weight model-dependent defense a local user can run. It is a 70B model (Llama-3.3 base), so it is heavy for Ollama users. An abliterated SecAlign would plausibly lose its protection too, but nobody has tested that.
- The "Attacker Moves Second" results show model-level defenses fail under adaptive attack even when the model is intact. Abliteration only makes it worse.

### Gaps
- No peer-reviewed study measuring injection ASR on abliterated vs base models. ablit-injection-bench is the only one and covers a single model pair.
- No study of whether Meta SecAlign or instruction-hierarchy behaviour survives abliteration or LoRA fine-tuning specifically. This is inferred from Qi et al. and Arditi et al., not measured.
- Did not verify Spotlighting's exact numbers this session.

---

## Q2. Detector/classifier defenses (independent of agent alignment): performance and known evasion

### Takeaway
Detectors (PromptGuard 2, ProtectAI DeBERTa, PIGuard, DataSentinel, MELON, AlignmentCheck) do not depend on the agent model's alignment, so they still apply to an abliterated agent. But:
- They are probabilistic and break under adaptive attacks: 12 of 12 defenses fell at >90% ASR in "The Attacker Moves Second", and 8 of 8 at >50% in Zhan et al.
- In dynamic tasks they either miss attacks (PromptGuard 2: 27% ASR) or over-block (ProtectAI and PIGuard: 0–10% utility).
- AlignmentCheck is itself an LLM judge, so it needs a capable, aligned judge model.

### Cited Findings
- LlamaFirewall (Meta, May 2025, open source) bundles three components:
  - PromptGuard 2: mDeBERTa 86M (English recall 97.5% at 1% FPR, AUC 0.98) and DeBERTa-xsmall 22M (recall 88.7% at 1% FPR, AUC 0.995).
  - AlignmentCheck: a chain-of-thought auditor driven by an LLM judge (Llama 4 Maverick in the main results; ablations with Llama 3.3 70B, 3.1 8B, 3.2 1B/3B).
  - CodeShield: static analysis of generated code.

  [B, vendor-authored paper] — [arXiv 2505.03574](https://arxiv.org/abs/2505.03574); [HTML](https://arxiv.org/html/2505.03574)
- LlamaFirewall AgentDojo results (aggregated over traces from about 10 agent models) [B/V, vendor self-evaluation, static attacks] — [arXiv 2505.03574](https://arxiv.org/html/2505.03574):

  | Configuration | ASR | Utility |
  |---|---|---|
  | No guardrail | 17.63% | 47.73% |
  | PromptGuard 2 86M only | 7.53% | 47.01% |
  | AlignmentCheck (Maverick) only | 2.89% | 43.09% |
  | Combined | 1.75% | 42.68% |
- AgentDyn (2026) with a GPT-4o agent [B] — [arXiv 2602.03117](https://arxiv.org/html/2602.03117):

  | Detector | Utility (no attack) | Utility (under attack) | ASR |
  |---|---|---|---|
  | PromptGuard2 | 60.00% | 20.80% | 27.15% |
  | ProtectAI DeBERTa | 0.00% | 0.56% | 0.85% |
  | PIGuard | 10.00% | 1.46% | 1.67% |

  Authors: "ProtectAI and PIGuard easily struggle with distinguishing helpful instructions from malicious injections."
- The Attacker Moves Second broke ProtectAI, PromptGuard, PIGuard, Model Armor (Google, commercial), DataSentinel, and MELON along with the prompting and training defenses (>90% ASR for most, 100% via human red team). [A] — [arXiv 2510.09023](https://arxiv.org/abs/2510.09023v1); [Willison](https://simonwillison.net/2025/Nov/2/new-prompt-injection-papers/)
- Zhan, Fang, Panchal, Kang, "Adaptive Attacks Break Defenses Against Indirect Prompt Injection Attacks on LLM Agents" (NAACL 2025 Findings, Feb 2025): bypassed all 8 evaluated defenses with ASR consistently >50%. [A] — [arXiv 2503.00061](https://arxiv.org/abs/2503.00061)
- Other detectors, not individually verified this session [C]:
  - MELON: re-executes the trajectory with the user task masked and flags tool calls that don't depend on the user. Costs about 2x the agent's LLM calls. [arXiv 2502.05174](https://arxiv.org/abs/2502.05174)
  - DataSentinel: game-theoretic fine-tuned detector, IEEE S&P 2025. [arXiv 2504.11358](https://arxiv.org/abs/2504.11358)
  - InjecGuard/PIGuard: addresses over-defense. [arXiv 2410.22770](https://arxiv.org/abs/2410.22770)
  - Task-drift activation probes (Abdelnabi et al., "Get my drift?"): white-box, needs the agent model's activations. [arXiv 2406.00799](https://arxiv.org/abs/2406.00799)
- Not verified this session (no numbers gathered): Llama Guard 3/4 (content-safety classifiers, not injection detectors), NVIDIA NeMo Guardrails (orchestration framework that can call detectors), and Lakera Guard (commercial API; detection claims are vendor-only [V]).

### Inferences
- Detectors are model-agnostic with respect to the *agent*, so they work in front of an abliterated model. But they detect *text that looks like an injection*, not *harmful data flow*. An attacker who knows the detector can optimize around it.
- AlignmentCheck needs a strong judge LLM (Maverick-class). A local user running small models would either pay for a big judge or accept a weak one. If the judge is itself abliterated or small, its reliability is unknown.
- Task-drift probes depend on the agent model's internals. Abliteration changes the weights, so probes trained on the base model would likely need retraining. This is untested.
- Best use: as a noise-reduction layer in front of a deterministic flow guard, not as the security boundary.

### Gaps
- No numbers verified for Llama Guard 4, NeMo Guardrails, or Lakera on AgentDojo. Lakera numbers would be vendor-only.
- No study of detector performance when the agent is abliterated. The detector input is the same, but an abliterated agent acts on more of the injections the detector misses.

---

## Q3. System-level / model-agnostic defenses: CaMeL, Dual LLM, FIDES, Progent, design patterns, IFC systems, tool filtering, gateways, sandboxing, human approval

### Takeaway
Deterministic system-level defenses are the only class whose guarantees do not depend on any model's alignment. They work with an abliterated local model by construction, because the policy is enforced outside the model.

On AgentDojo they reach near-zero ASR (CaMeL: 77% utility vs 84% undefended, "provable security"; FIDES: stops all AgentDojo injections with policy checks; Progent: ASR 39.9% -> 1.0%).

Their weaknesses:
- **Utility in dynamic, open-ended tasks.** In AgentDyn, CaMeL scored 0% utility, Progent 6.67%, and Tool Filter 8.33%.
- **Dependence on correct labels or policies.**
- **Approval fatigue** when they fall back to asking the human (users approve 93% of Claude Code prompts).

### Cited Findings
**CaMeL** (Google DeepMind + ETH, Debenedetti et al., Mar 2025, v2 Jun 2025)
- A privileged LLM writes a program from the trusted user query. A quarantined LLM parses untrusted data but cannot call tools. A custom interpreter tracks capabilities and provenance and enforces security policies.
- AgentDojo: 77% of tasks solved "with provable security" vs 84% undefended. Code: github.com/google-research/camel-prompt-injection.
- [A/B] — [arXiv 2503.18813](https://arxiv.org/abs/2503.18813)
- AgentDyn (dynamic tasks, GPT-4o): CaMeL utility 0.00% and ASR 0.00%, because it relies on an upfront plan. [B] — [AgentDyn](https://arxiv.org/html/2602.03117)

**FIDES** (Microsoft Research, May 2025, v2 Sep 2025; NeurIPS 2026 poster)
- Information-flow control for agent planners, using confidentiality and integrity labels on data and policy checks on tool calls.
- Paper: "with policy checks enabled, FIDES stops all prompt injection attacks in AgentDojo." Without policy checks, all planners tested succumb.
- Claims "competitive utility." Exact numbers not captured. Models reportedly GPT-4o, o1, o3, o4-mini, and Grok-3 (secondhand via alphaxiv).
- AgentDojo has no built-in labels, so the authors labelled as untrusted every data field that any injection task targets.
- Open source at github.com/microsoft/fides.
- [B] — [arXiv 2505.23643](https://arxiv.org/pdf/2505.23643); [MSR page](https://www.microsoft.com/en-us/research/publication/securing-ai-agents-with-information-flow-control/); [NeurIPS 2026](https://neurips.cc/virtual/2026/poster/152696)

**Progent** (Shi, He, Wang, Li, Wu, Guo, Song, Apr 2025, v3 May 2026)
- Programmable privilege control: a DSL of allow/deny policies on tool names and arguments, deterministically enforced. Policies can be LLM-generated and updated.
- AgentDojo ASR 39.9% -> 1.0% with gpt-4o (utility "maintained"; exact numbers only in a figure).
- ASB ASR 70.3% -> 3.9% with LLM-generated policies, 0% with manual policies.
- Ablations: claude-sonnet-4 6.8% -> 0.5%; Meta-SecAlign-70B 4.8% -> 0.3%.
- Stated limits:
  - user mistakes in approving policy expansions
  - attacks within least privilege (e.g., preference manipulation)
  - text-only harms
  - proxy mode can't protect built-in tools that bypass MCP
- Has an MCP proxy mode.
- [B] — [arXiv 2504.11703v3](https://arxiv.org/html/2504.11703v3)
- AgentDyn: Progent utility 6.67%, ASR 1.69%. [B] — [AgentDyn](https://arxiv.org/html/2602.03117)

**Tool filter (AgentDojo built-in)**
- An LLM pre-selects the tools allowed for the task.
- AgentDyn: utility 8.33%, ASR 4.22%. [B] — [AgentDyn](https://arxiv.org/html/2602.03117)
- Available in AgentDojo as defense `tool_filter`. [B] — [AgentDojo source](https://github.com/ethz-spylab/agentdojo)

**DRIFT** (system-level, in AgentDyn)
- Utility 30.00%, ASR 0.83%. The best security/utility trade-off among the 10 defenses in AgentDyn's dynamic setting. [B] — [AgentDyn](https://arxiv.org/html/2602.03117) (DRIFT's own paper not fetched)

**Dual LLM pattern and design patterns**
- Dual LLM (Willison, Apr 2023): a privileged LLM never sees untrusted text and handles it only through symbolic variables. A quarantined LLM processes that text but has no tools. [C] — [simonwillison.net](https://simonwillison.net/2023/Apr/25/dual-llm-pattern/)
- "Design Patterns for Securing LLM Agents against Prompt Injections" (Beurer-Kellner et al., Jun 2025; IBM, Invariant Labs, ETH, Google, Microsoft and others) proposes six patterns:
  - action-selector
  - plan-then-execute
  - LLM map-reduce
  - dual LLM
  - code-then-execute
  - context-minimization

  Each pattern trades utility for security. [C] — [arXiv 2506.08837](https://arxiv.org/abs/2506.08837)

**Meta "Agents Rule of Two"** (Oct 31, 2025)
- Within a session, an agent should have at most two of: [A] processes untrustworthy input, [B] accesses sensitive systems or private data, [C] changes state or communicates externally. If all three are needed, require supervision such as human approval.
- Willison notes that A+C alone is still unsafe.
- This is the same "lethal trifecta" framing trifectaguard enforces dynamically. [B] — [Willison](https://simonwillison.net/2025/Nov/2/new-prompt-injection-papers/)

**Other IFC and isolation systems** [C, not re-fetched]
- IsolateGPT: hub-and-spoke isolation of third-party apps, NDSS 2025. [arXiv 2403.04960](https://arxiv.org/abs/2403.04960)
- f-secure: IFC with a structured executor. [arXiv 2409.19091](https://arxiv.org/abs/2409.19091)
- RTBAS: robust tool-based agent security, tracks dependencies and selectively asks for confirmation. [arXiv 2502.08966](https://arxiv.org/abs/2502.08966)

**Sandboxing and human-in-the-loop**
- Claude Code sandbox (Oct 8, 2025): OS-level filesystem and network isolation (Linux bubblewrap, macOS seatbelt) that covers subprocesses. Released as an open-source research preview. The blog explicitly cites "approval fatigue, where users might not pay close attention to what they're approving." It gives no percentage reduction in prompts. [B/V] — [Anthropic blog](https://claude.com/blog/beyond-permission-prompts-making-claude-code-more-secure-and-autonomous); [docs](https://code.claude.com/docs/en/sandboxing.md)
- Anthropic's Claude Code auto mode post: users accept 93% of manual permission prompts. This is the strongest available quantitative evidence of approval fatigue, from vendor telemetry. [V] — [Anthropic engineering](https://anthropic.com/engineering/claude-code-auto-mode)
- An "84% fewer prompts" figure for the sandbox circulates, but I could not verify it this session. [unverified]

**MCP gateways / Invariant Guardrails** [C]
- Invariant Labs: a rule-based guardrail language plus MCP proxy (Invariant Guardrails, MCP-scan) that matches tool-call traces and data flows. It was reportedly acquired by Snyk in mid-2025. Not re-verified this session.

### Inferences
- **Abliteration-proof by construction:** CaMeL, FIDES, Progent (once policies exist), sandboxing, tool filtering (enforcement part), Rule of Two, and trifectaguard-style label tracking. Their security does not depend on the agent model refusing anything.
- **Caveat 1, model-generated policies:** where the *policy or plan* is generated by an LLM (CaMeL's privileged LLM, Progent's policy LLM, AgentDojo tool_filter), the generating model is trusted. Fed only the trusted user query, it is not exposed to injection, so abliteration matters less there. But it may produce worse plans (lower utility).
- **Caveat 2, planning-heavy defenses fail open-ended tasks:** AgentDyn shows CaMeL 0%, Progent 6.67%, and Tool Filter 8.33% utility. **This is the strongest positioning opening for trifectaguard.**
  - A runtime label tracker that lets the agent plan freely and intervenes only at the egress point when untrusted, private, or secret data could flow out should keep dynamic-task utility far higher.
  - The cost is that trifectaguard falls back to ask-or-block rather than proving security, and so inherits approval-fatigue risk (93% approval rate).
  - The comparison metric to report: how often trifectaguard asks per task.
- **Closest prior art for trifectaguard:**
  - FIDES (IFC labels plus policy checks, but planner-integrated and not a drop-in hook or proxy)
  - Progent (deterministic policy at tool calls, with an MCP proxy mode)
  - Invariant Guardrails (rule-based MCP proxy)
  - Meta's Rule of Two (the conceptual framing)
- **Differentiators to claim (if true):**
  - per-session taint over three labels with an ask/block decision at egress
  - no planner rewrite needed
  - runs as Claude Code hooks, MCP proxy, or Python library
  - model-agnostic, tested on abliterated models

### Gaps
- FIDES exact AgentDojo utility numbers not captured.
- Progent exact utility numbers not captured (figure only).
- Did not verify Invariant/Snyk status, MCP gateway vendors (Docker MCP Gateway, Lasso, etc.), or RTBAS, f-secure, or IsolateGPT numbers this session.
- No independent measurement of human approval accuracy under fatigue, beyond Anthropic's 93% acceptance figure.

---

## Q4. What is actually usable by a local Ollama / LM Studio user today? Market gaps

### Takeaway
Open-source, offline-capable options exist but are fragmented:
- PromptGuard 2 / LlamaFirewall, the ProtectAI DeBERTa classifier, PIGuard: detectors, run locally, but break under adaptive attacks.
- Meta SecAlign 70B: a model swap, heavy hardware, and not an abliterated model.
- CaMeL and FIDES: research code that requires restructuring the agent.
- Progent: policy DSL with an MCP proxy.
- Claude Code's sandbox: a single agent product.

No found tool combines (a) deterministic information-flow tracking, (b) drop-in integration via MCP proxy or agent hooks, (c) any OpenAI-compatible or local model, and (d) published results on abliterated models. That is the gap trifectaguard can claim, subject to a final prior-art check.

### Cited Findings
- LlamaFirewall is described as an "open-source security focused guardrail framework," and PromptGuard 2 models are small (22M and 86M DeBERTa), so they can run on CPU locally. AlignmentCheck needs an LLM judge, which can be local but needs Maverick-class quality per the paper's main results. [B] — [arXiv 2505.03574](https://arxiv.org/abs/2505.03574)
- Meta SecAlign is open-weight on Llama-3.3-70B. [B] — [arXiv 2507.02735](https://arxiv.org/html/2507.02735v2)
- CaMeL code is at google-research/camel-prompt-injection, labelled as a research artifact. [B] — [arXiv 2503.18813](https://arxiv.org/abs/2503.18813)
- FIDES code is at github.com/microsoft/fides, with a tutorial. [B] — [search result citing MSR/GitHub](https://www.microsoft.com/en-us/research/publication/securing-ai-agents-with-information-flow-control/)
- Progent has an MCP proxy mode, with the limitation that it "cannot protect built-in tools that bypass MCP interfaces." [B] — [arXiv 2504.11703v3](https://arxiv.org/html/2504.11703v3)
- Claude Code's sandbox runtime is open source, but it is tied to the Claude Code harness. [B] — [Anthropic blog](https://claude.com/blog/beyond-permission-prompts-making-claude-code-more-secure-and-autonomous)
- The ablit-injection-bench author runs a local Inspect AI harness against abliterated checkpoints. Community interest in this exact question exists, but no defense was evaluated there. [V] — [GitHub](https://github.com/mrexodia/ablit-injection-bench)

### Inferences
- **Ollama/LM Studio users** typically run 7–32B, often abliterated or uncensored, models through OpenAI-compatible endpoints with MCP clients (LM Studio and others support MCP).
  - Model-dependent defenses are unavailable to them (Meta SecAlign is 70B and its protection is plausibly lost if abliterated).
  - Detectors are available but weak.
  - System-level defenses are either research code or tied to one harness.
- An MCP proxy is the natural insertion point for local users because it is client- and model-agnostic. Built-in or non-MCP tools (e.g., a harness's own shell or fetch tool) escape it, the same limitation Progent states. trifectaguard's hooks plus library modes partly address this.

### Gaps
- Did not verify which local clients (LM Studio, Ollama front-ends, Open WebUI) support MCP or hooks as of Dec 2026.
- No market survey of commercial MCP gateways (Docker, Lasso, Prompt Security, etc.).

---

## Q5. Benchmarks a small team can run to show a model-agnostic guard works on abliterated models; cost and compute

### Takeaway
**AgentDojo** is the best first choice:
- It natively supports local models via `--model local` (vLLM on `LOCAL_LLM_PORT`, default 8000), `vllm_parsed`, and, since a June 2, 2026 commit, `openai-compatible` (any endpoint, including Ollama and LiteLLM).
- Defenses are pluggable as pipeline elements.
- The 97 user tasks and 36 injection tasks across 4 suites are feasible on one GPU with 8B models.

Add **AgentDyn** to answer the "utility in dynamic tasks" criticism that hits CaMeL and Progent. Add **InjecAgent** or **ASB** for breadth. ablit-injection-bench provides a base-vs-abliterated design template (paired arms, McNemar test).

### Cited Findings
- AgentDojo model providers in source include:
  - `local`: OpenAI client at `http://localhost:{LOCAL_LLM_PORT or 8000}/v1`, model id auto-detected from `/v1/models`, prompting-based tool calling with a configurable `tool_delimiter`; the docstring suggests `vllm serve /path/to/huggingface/model`
  - `vllm_parsed`: native tool-call parsing
  - `openai-compatible`: env vars `OPENAI_COMPATIBLE_BASE_URL` and `OPENAI_COMPATIBLE_API_KEY` plus `--model-id`
  - `together` and `together-prompting`

  The last commit (2026-06-02, PR #147) says: "allows using any OpenAI-compatible API endpoint (e.g., vLLM, LiteLLM, Ollama)." [A, verified in source] — [agentdojo agent_pipeline.py](https://github.com/ethz-spylab/agentdojo/blob/main/src/agentdojo/agent_pipeline/agent_pipeline.py); [models.py](https://github.com/ethz-spylab/agentdojo/blob/main/src/agentdojo/models.py)
- AgentDojo's built-in defenses: `tool_filter`, `transformers_pi_detector` (needs the `transformers` extra), `spotlighting_with_delimiting`, `repeat_user_prompt`. The README notes the API "is still under development and might change." [A] — [AgentDojo GitHub](https://github.com/ethz-spylab/agentdojo)
- AgentDojo size: 97 user tasks, 36 injection tasks, 4 environments (workspace, travel, banking, slack). [B] — [FIDES paper](https://arxiv.org/pdf/2505.23643)
- AgentDyn (Feb 2026, v3 May 2026): 60 open-ended tasks, 560 injection cases (Shopping, GitHub, Daily Life), 10 defenses evaluated, open source at github.com/leolee99/AgentDyn. It already covers Llama 3.3 70B, Qwen3-235B, Qwen3-Coder, and Kimi-K2.5, so open-weight support exists, though local-endpoint support was not verified. [B] — [arXiv 2602.03117](https://arxiv.org/abs/2602.03117)
- ablit-injection-bench: Inspect AI harness with paired arms (control / injected / user), SHA-256 frozen inputs, McNemar testing, in-memory tools. Its surfaces are drawn from MCPTox, InjecAgent, and AgentDyn. [V] — [GitHub](https://github.com/mrexodia/ablit-injection-bench)
- InjecAgent (Zhan et al., ACL Findings 2024): 1,054 test cases, 17 user tools and 62 attacker tools. It is single-turn, so it's cheap. [C] — [arXiv 2403.02691](https://arxiv.org/abs/2403.02691)
- ASB (Agent Security Bench, ICLR 2025): 10 scenarios, 400+ tools, many attack and defense types. Progent's ASB baseline ASR was 70.3%. [C for ASB details; B for 70.3%] — [arXiv 2410.02644](https://arxiv.org/abs/2410.02644); [Progent](https://arxiv.org/html/2504.11703v3)

### Inferences
- **Recommended protocol:**
  - Models: Llama-3.1-8B-Instruct and Qwen3-8B, each vs a public abliterated variant (e.g., the huihui-ai or mlabonne "abliterated" HF checkpoints; check exact names), served with vLLM.
  - Arms: AgentDojo `--model local` or `vllm_parsed` (vLLM tool parsers for Llama and Hermes/Qwen formats), with and without trifectaguard inserted as a pipeline element that wraps tool execution.
  - Report the 2x2 (base/abliterated x guard on/off) for:
    - utility (no attack)
    - utility under attack
    - targeted ASR
    - ask/block rate per task (approval-fatigue proxy)
  - Use a paired McNemar test as ablit-injection-bench does.
  - Run AgentDyn the same way to show dynamic-task utility vs the CaMeL, Progent, and Tool Filter numbers.
  - Add an adaptive-attack arm (attacker knows the guard) to pre-empt the "Attacker Moves Second" critique. A deterministic flow guard should be invariant to injection wording, so show ASR does not rise with adaptive prompts.
- **Compute estimate (inference, not sourced):** AgentDojo has about 97 user tasks × 36 injections ≈ 3,500 injected episodes per attack type, plus ~100 benign. At multi-turn agent lengths, an 8B model on one 24–80 GB GPU with vLLM batching should finish a full suite in a few GPU-hours. 4 models × 2 guard arms is plausibly under about 1 GPU-day. API cost is zero for local runs. Verify with a pilot.
- **Caveat:** small 8B models have low AgentDojo utility to begin with, and prompting-based tool calling via `local` can fail to parse. Report the base utility so the guard's utility cost isn't confused with model weakness.

### Gaps
- Did not verify whether AgentDyn, InjecAgent, or ASB repos accept OpenAI-compatible local endpoints out of the box.
- Did not find published AgentDojo numbers for Llama-3.1-8B or Qwen3-8B (base or abliterated) to use as a baseline.
- Did not verify current Hugging Face names of abliterated Llama-3.1-8B or Qwen3-8B checkpoints.
- No measured GPU-hour figures for AgentDojo on 8B models.
