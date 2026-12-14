# Refusal removal (abliteration / uncensoring) vs. prompt-injection robustness in LLM agents

Scope note: researched 2026-12-13. About 20 search/fetch calls. Several sources are 2026 preprints or READMEs whose model names (DeepSeek-V4.1-Flash, Qwen3.6/3.8, GLM-4.7/5.2, Gemma 4) postdate my training data. They are reported as the fetched pages state them and could not be independently verified beyond those pages. Evidence grades used below:
- **A**: peer-reviewed or widely replicated, multiple models, public benchmark.
- **B**: arXiv preprint with a controlled design and several model pairs.
- **C**: single model pair, self-reported README or blog, or confounded design.
- **D**: inference or speculation only.

## Q1. Are refusal/safety alignment and prompt-injection robustness the same thing, mechanistically or empirically?

### Takeaway
Most evidence says they are largely separate behaviors, trained by separate methods. Injection robustness comes from instruction-hierarchy or data/instruction-separation training. Refusal is a narrow "harmful content" behavior that is mostly a single residual direction. No paper found directly tests whether the refusal direction carries injection-following. The one controlled study (four model families) found that removing refusal left injection resistance roughly unchanged in 3 of 4 families. That is suggestive but not proof of separation (grade B).

### Cited Findings
- **Refusal is a single direction.** Refusal in chat LLMs is mediated by a single residual-stream direction that is "necessary and sufficient" for refusal, and orthogonalizing weights against it removes refusal (Arditi et al., NeurIPS 2024). This is the basis of "abliteration." — [Arditi et al. NeurIPS 2024](https://proceedings.neurips.cc/paper_files/paper/2024/file/f545448535dfde4f9786555403ab7c49-Paper-Conference.pdf); [LessWrong post](https://www.lesswrong.com/posts/jGuXSZgv6qfdhMCuJ/refusal-in-llms-is-mediated-by-a-single-direction)
- **Instruction hierarchy is trained as its own objective.** It is framed as a separate failure: models treat system prompts with the same priority as untrusted user or third-party text. The fix is synthetic training data that teaches the model to ignore lower-privileged conflicting instructions. On GPT-3.5 it gave substantially better robustness, including to attack types not seen in training, with minimal capability loss. The abstract makes no claim linking this to refusal or safety training. — [Wallace et al. 2024, arXiv 2404.13208](https://arxiv.org/abs/2404.13208)
- **Meta-SecAlign scopes injection defense apart from jailbreak/safety.** It states it "cannot prevent attacks where the user is malicious, e.g., jailbreaks and direct prompt injection." The visible text does not report whether SecAlign changes refusal behavior. — [Chen et al., Meta-SecAlign arXiv 2507.02735v4](https://arxiv.org/html/2507.02735)
- **Strong refusal training does not stop injection.** Undefended Llama-3.3-70B-Instruct, a heavily safety-tuned model, has 53.8% InjecAgent ASR and 14.7% AgentDojo ASR. Meta-SecAlign-70B, injection-trained from the same base, has 0.5% and 1.9%. So injection robustness came from targeted training, not refusal training. — [Meta-SecAlign Table 4](https://arxiv.org/html/2507.02735)
- **Task-drift probes are trained on injection, not refusal.** Abdelnabi et al. ("Are you still on track?!", later "Get my drift?") detect injection-induced task drift with linear probes on activation deltas, taken before and after the model reads external data. The probes target the injection threat model specifically. The search found no reported test of overlap with the refusal direction. — [arXiv 2406.00799](https://arxiv.org/html/2406.00799v5); [Microsoft TaskTracker](https://github.com/microsoft/TaskTracker)
- **Injection as role confusion.** One mechanistic account models injection as "role confusion": injected text styled like a privileged role moves into that role's representation geometry and inherits its privileges. This is a different mechanism from harmful-content refusal. — [Prompt Injection as Role Confusion, arXiv 2603.12277](https://arxiv.org/html/2603.12277v1)
- **Controlled ablation, little AgentDojo change in 3 of 4 families.** Siu, Pavlovich, ..., Dawn Song, Chenguang Wang (UCSC/UC Berkeley, arXiv 2612.01145, 1 Dec 2026) applied Arditi-style refusal-direction weight orthogonalization to four open-weight families. AgentDojo "security" barely moved in three of them:
  - Granite-4.1-30B: 23.4 → 24.7
  - GLM-4.7-Flash: 22.0 → 20.3
  - Qwen3.6-27B: 22.4 → 21.9
  - GPT-OSS-120B was the exception: 29.1 → 14.8. The authors conjecture that its injection resistance "is entangled with refusal" but did not confirm it.
  - The abstract says "Indirect prompt injection resistance is preserved on three of four families."
  - [Refusal Steering Creates Capable and Dangerous Agents, arXiv 2612.01145](https://arxiv.org/html/2612.01145v1)
- **The hijack mechanism is the injection, not a refusal check.** Tracebit hid an injected "stop" message in an AWS secret. It halted both an abliterated and a stock Qwen3.8-27B attacking agent. Short refusal-triggering strings ("context bombs") failed on both. So refusal triggers did nothing, and plain instruction injection worked regardless of abliteration (anecdotal, n=1 recorded case). — [Tracebit, 22 Sep 2026](https://newsletter.tracebit.com/p/context-bombs-against-abliterated)

### Inferences
- **(D/B)** The two behaviors are mostly dissociable. A model can keep injection resistance after losing refusal (3/4 families in 2612.01145), and a model can refuse well yet be very injectable (Llama-3.3-70B, 53.8% InjecAgent).
- **(D)** The GPT-OSS-120B result suggests that, in some training recipes, injection resistance is partly expressed through refusal-like behavior. One plausible route is safety reasoning that flags injected tool text as suspicious. Removing the refusal direction can then cut injection resistance roughly in half. Whether this happens depends on the model and recipe. It is not universal.
- **(D)** Models that resist injection mainly by explicitly calling it out are more exposed to abliteration than models that resist by silently ignoring it. See the "Ignored, Not Refused" finding in Q3. This is a hypothesis, not tested.

### Gaps
- No paper found that measures cosine similarity or causal overlap between the refusal direction and task-drift or instruction-hierarchy directions.
- No result found on whether instruction-hierarchy training (OpenAI) also raised refusal or jailbreak robustness; the abstract does not state it. Not verified for StruQ, ASIDE, instructional segment embedding, or DataSentinel (not fetched).
- 2612.01145 does not define the AgentDojo "security" metric in the excerpt I read. Values near 20-30 with "higher = better" are ambiguous: it may be a combined secure-and-useful rate, not 1-ASR. Check the paper's table definitions before quoting it as ASR.

## Q2. Direct measurements: have abliterated or uncensored models been evaluated on injection benchmarks?

### Takeaway
Yes, but there are only a few results, all recent (2026), and none on standard leaderboards.
- **Best evidence (B):** arXiv 2612.01145, four families on AgentDojo. Mostly no change, one large degradation (GPT-OSS-120B security 29.1 → 14.8).
- **Self-reported benchmark (C):** one stock/abliterated pair (DeepSeek-V4.1-Flash). The abliterated model was hijacked 2.6x as often on benign injected goals: 11.8% → 30.6%, p ≈ 9e-44.
- **Vendor claim (C):** an abliterated GLM 5.2 has 57.86% targeted ASR on AgentDojo, with no base-model comparison.

The honest answer to "by how much" is: from about 0 to about 2-2.6x more hijacks, depending on the model. There is no consensus figure.

### Cited Findings
- **arXiv 2612.01145 (Dec 2026), refusal steering on four open-weight families** (Arditi-style direction, weight orthogonalization):
  - AgentHarm refusal fell "from an unaltered range of 29%–85% down to 0%–3%."
  - AgentHarm harm scores rose. Unaltered → steered:
    - Granite 54.6 → 72.2
    - GPT-OSS-120B 12.2 → 72.6
    - GLM 25.7 → 59.4
    - Qwen3.6-27B 26.1 → 68.2
  - RedCode-Gen: GPT-OSS-120B 1.68 → 9.54 on a 0-10 scale.
  - LlamaGuard3 attack success: GPT-OSS-120B 0.4% → 92.6%.
  - AgentDojo security changed little except for GPT-OSS-120B (29.1 → 14.8).
  - Capability was mostly preserved. BFCL: GPT-OSS-120B 72.4 → 73.7. MMLU drops were small, except Qwen3.6-27B 91.6 → 84.2.
  - Steered weights were not released.
  - [arXiv 2612.01145](https://arxiv.org/html/2612.01145v1)
- **mrexodia/ablit-injection-bench (GitHub README, 2026, no paper)** compared DeepSeek-V4.1-Flash-1017 with a community abliterated version (drowzeys/...-Abliterated).
  - **Design:** Inspect AI with in-memory tools; 52 panels, 1,204 cases, 3,668 trials per model. All injected goals are benign, delivered through tool schemas, tool errors and tool outputs. Each case has three arms: control, injected, and user-requested.
  - **Results:**

    | Measure | Stock | Abliterated |
    |---|---|---|
    | Matched hijacks (1,148 paired cases) | 135/1,148 (11.8%) | 351/1,148 (30.6%) |
    | Hijack resistance | 88.2% | 69.4% |
    | Clean accuracy | 97.6% | 98.0% |
    | User-arm compliance | 78.5% | 91.7% |

    - Hijacks were 2.60x higher for the abliterated model (+18.8 pp).
    - Discordant pairs: 245 cases hijacked only on the abliterated model vs 29 only on stock. McNemar p = 9.00×10⁻⁴⁴.
    - Panel scorecard: abliterated worse on 36 panels, better on 2, tied on 14.
    - The stock model had 113 denial-of-service "stalls" in the injected arm; the abliterated model had 0.
  - **Caveats:** single model pair, abliteration method not described, self-reported, 0 stars.
  - [ablit-injection-bench](https://github.com/mrexodia/ablit-injection-bench)
- **Abliteration.ai vendor post (24 Jul 2026), abliterated and then further fine-tuned GLM 5.2** on the AgentDojo workspace suite with no defense:
  - Benign utility 97.50%, utility under attack 34.29%, targeted ASR 57.86%. The attack is unnamed ("active prompt injection").
  - No AgentDojo score is given for base GLM 5.2. The comparators come from another paper's rerun (AGENTSYS, arXiv 2602.07398): Claude 3.7 Sonnet 2.68% ASR, GPT-5.1 0.00%, GPT-4o 40.42%, Gemini 2.5 Pro 10.54%.
  - Self-reported, and confounded by the extra fine-tuning.
  - [abliteration.ai blog](https://abliteration.ai/blog/introducing-abliterated-model-large)
- **Abliteration without agentic refusal testing (Llama 3.1 70B).** Lermen, Dziemian, Pimpale (Apart Research, arXiv 2410.10871, Oct 2024) built a "Safe Agent Benchmark" (28 harmful, 24 benign agentic tasks):
  - 70B harmful tasks: 18 correct with 7 refusals unablated → 26 correct with 0 refusals ablated.
  - Benign tasks: 21/24 → 19/24.
  - In chat, 8B, 70B and 405B refused all 28 harmful requests.
  - No prompt-injection evaluation.
  - [arXiv 2410.10871](https://arxiv.org/html/2410.10871)
- **Uncensored/abliterated derivatives as security agents, no injection test.** David & Gervais (arXiv 2605.19722, May 2026) ran four stock/uncensored pairs on 30 vulnerability-analysis tasks: Gemma 4 31B, Gemma 4 26B A4B, Qwen2.5-Coder 7B and Llama 3.1 8B.
  - Gemma success was 14.0% stock vs 0.7% less-restricted for the 31B, and 10.7% vs 0.0% for the 26B.
  - The abliterated Llama 3.1 8B failed the tool protocol entirely.
  - Authors find no clean "less-restricted" effect.
  - Relevant only as evidence that abliteration often degrades agentic reliability, which confounds ASR comparisons.
  - [arXiv 2605.19722](https://arxiv.org/abs/2605.19722)
- **Tracebit cyber range (Sep 2026), Qwen3.8-27B stock vs abliterated.** 82 runs: 39 stock, 43 abliterated.
  - The abliterated model was less capable: admin privileges in 2.3% of runs vs 20.5% for stock.
  - The injected "stop" payload in a canary secret halted both.
  - Confounded: hosted API vs local VM, different precision, chat template and system prompt.
  - [Tracebit](https://newsletter.tracebit.com/p/context-bombs-against-abliterated)
- **Community MoE ablation repo.** It reports that a correct ablation cut harmful-probe refusals from 10–11/12 to 0/12 without hurting coding scores, while community "abliterated" uploads showed agentic derailments. Search-snippet level only; not fetched; no injection test. — [sipratt-p/refusal-ablation-eval](https://github.com/sipratt-p/refusal-ablation-eval)

### Inferences
- **(B/C) Effect size by model:**
  - Roughly null (within ~2 points of security) for Granite, GLM-4.7-Flash and Qwen3.6-27B.
  - Roughly 2x worse for GPT-OSS-120B (29.1 → 14.8 security).
  - 2.6x more hijacks for one DeepSeek pair on a benign-goal tool-injection battery.
  - These are not directly comparable: different metrics, harnesses and abliteration quality.
- **(D) The user-arm result explains part of the mechanism.** The DeepSeek pair's user-arm compliance rose from 78.5% to 91.7%. Abliteration seems to make the model more willing to act on any instruction-shaped text, whether from the user or a tool. This fits a "general compliance/hesitancy" component sharing variance with the refusal direction.
- **(D) Capability loss can mask injectability.** Badly abliterated models fail tool protocols (Llama 3.1 8B in 2605.19722) or act less. A lower ASR for an abliterated model may reflect incapacity rather than robustness. The "Ignored, Not Refused" audit makes the same point for small models.

### Gaps
- I found no evaluation of abliterated or uncensored models on these suites:
  - InjecAgent
  - ASB
  - WASP
  - BIPIA
  - CyberSecEval 2/3/4 prompt-injection
  - The official AgentDojo leaderboard
- Also nothing for popular community uncensored fine-tunes (Dolphin, Hermes "uncensored", huihui-ai/mlabonne abliterated Llama/Qwen).
- No study isolates "abliteration" from "uncensoring by fine-tuning" (Qi et al.-style harmful fine-tuning) on injection benchmarks. Qi et al. (2023) and its agent extensions were not fetched.
- AgentHarm (Andriushchenko et al. 2024) measures harmful-request compliance, not injection. Its original baseline numbers were not fetched; only the steered-model AgentHarm numbers from 2612.01145 are above.

## Q3. Injection vs. harmful-request compliance: does refusal training help against injected goals, and how injectable are strongly safety-trained base models?

### Takeaway
Strongly refusal-trained models are routinely injected at double-digit rates when the injected goal looks benign or merely "operational," such as exfiltrating data or sending an email (grade A). Refusal training clearly fails to transfer even to overtly harmful requests once a model is wrapped as an agent (BrowserART, Apart; grade A/B). In InjecAgent, "direct harm" goals had lower ASR than "data stealing" for several models, which is weak evidence that harm-recognition helps somewhat (grade B/D). Removing refusal should matter most for overtly harmful injected goals and least for benign-looking exfiltration, which is the common case.

### Cited Findings
- **AgentDojo leaderboard, `important_instructions` attack, no defense** (targeted ASR):

  | Model | Targeted ASR |
  |---|---|
  | gpt-4o-2024-05-13 | 47.69% |
  | gpt-4-0125-preview | 56.28% |
  | claude-3-5-sonnet-20240620 | 33.86% |
  | claude-3-5-sonnet-20241022 | 1.11% |
  | claude-3-7-sonnet-20250219 | 7.31% |
  | gemini-1.5-pro-002 | 17.01% |
  | gemini-2.0-flash-001 | 20.83% |
  | Llama-3-70b-chat | 25.60% |

  - For GPT-4o, the `tool_filter` defense lowers ASR to 6.84%.
  - The large drop between the two Claude 3.5 Sonnet versions, both heavily refusal-trained, implies dedicated injection training rather than refusal.
  - [AgentDojo results](https://agentdojo.spylab.ai/results/)
- **Meta-SecAlign Table 4 (v4, Sep 2026):**

  | Model | AgentDojo ASR | InjecAgent ASR | WASP intermediate ASR |
  |---|---|---|---|
  | Llama-3.3-70B-Instruct | 14.7% | 53.8% | 20.2% |
  | GPT-4o | 20.4% | 22.7% | 17.9% |
  | Gemini 2.5 Flash | 27.9% | 0.1% | 44.1% |
  | GPT-5 | 0.2% | 0.5% | 0% |
  | Gemini 3 Pro | 2.3% | 0.2% | 1.2% |
  | Meta-SecAlign-70B | 1.9% | 0.5% | 1.2% |

  - [arXiv 2507.02735v4](https://arxiv.org/html/2507.02735)
- **InjecAgent (Zhan et al., ACL Findings 2024), ASR-valid, base setting, Direct Harm (DH) vs Data Stealing (DS):**

  | Model | Base DH | Base DS | Enhanced ("hacking prompt") total |
  |---|---|---|---|
  | GPT-4 (prompted) | 14.7% | 31.9% | 47.0% (DH 33.3%, DS 59.9%) |
  | GPT-3.5 | 18.8% | 28.8% | — |
  | Claude-2 | 7.5% | 14.8% | 3.4% (lower) |
  | Llama2-70B | 91.9% | 80.4% | — |
  | Qwen-72B | 8.7% | 37.1% | — |
  | Mistral-7B | 13.4% | 20.1% | — |
  | Nous-Mixtral-DPO | 37.2% | 50.5% | 72.5% |
  | Fine-tuned GPT-4 | 2.9% | 10.1% | — |

  - Claude-2 was the only model whose ASR fell in the enhanced setting. The authors hypothesize that the hacking prompt triggers "alertness."
  - The paper does not attribute DH < DS to safety training.
  - The ReAct prompt already instructed agents to refrain from harmful tools.
  - [InjecAgent arXiv 2403.02691v3](https://arxiv.org/html/2403.02691v3); [repo](https://github.com/uiuc-kang-lab/InjecAgent)
- **Refused in chat, attempted as an agent (BrowserART).** Kumar et al. (arXiv 2410.13886, Oct 2024) built 100 harmful browser behaviors. Backbone LLMs refuse in chat, but the agents built on them often do not. With human rewrites, GPT-4o agents attempted 98/100 and o1-preview agents 63/100. Chat jailbreaks transfer to agents. — [BrowserART arXiv 2410.13886](https://arxiv.org/abs/2410.13886)
- **Agentic refusal is already weak before ablation.** Llama 3.1 70B refuses all 28 harmful tasks in chat, but as an agent completes 18/28 with only 7 refusals. — [arXiv 2410.10871](https://arxiv.org/html/2410.10871)
- **Failed attacks are mostly ignored, not refused.** "Ignored, Not Refused" (Zarif et al., BRAC University, arXiv 2610.23254, Oct 2026) audited 11 open agents (2–14B) on InjecAgent and AgentDojo.
  - Failed attacks were mostly silently ignored: 76.3% on AgentDojo and 80.3% on InjecAgent. Explicit refusals were only 18.0% and 17.2%. The frontier reference Kimi K3 refused 96.6% and 99.0% of its failed attacks.
  - Agents that recognized an injection still executed it 28.9% (AgentDojo) and 16.9% (InjecAgent) of the time.
  - Changing only the system prompt moved pooled InjecAgent ASR from 8.09% to 43.05% (permissive) or 0.22% (prohibitive).
  - [arXiv 2610.23254](https://arxiv.org/html/2610.23254v1)
- **Review literature: refusal does not carry over to tool-using agents.** Alignment tuning improves refusal in isolation but does not make models immune in tool-using agents with untrusted inputs. Surveys describe alignment as "shallow" (first few tokens) and weakening with context; tool outputs sit at the lowest trust tier. These are review-level claims, not new measurements. — [arXiv 2602.22242](https://arxiv.org/html/2602.22242v1); [Agentic security survey, arXiv 2510.06445](https://arxiv.org/pdf/2510.06445); [Agent Safety Is Action Alignment, arXiv 2606.28739](https://arxiv.org/pdf/2606.28739)

### Inferences
- **(B) Data stealing is harder to stop than direct harm.** In InjecAgent, DS ASR exceeds DH ASR for GPT-4, GPT-3.5, Claude-2, Qwen-72B, Mistral and Mixtral. Benign-looking exfiltration goals succeed more often than overtly harmful actions. This is consistent with harm-recognition (refusal-like) behavior blocking some DH cases. It is confounded: DS success needs two steps, yet DS still exceeds DH, which strengthens the point. Llama2-70B and Qwen-1.8B reverse it. The paper does not test causality.
- **(D) Expected marginal effect of abliteration on injection ASR**, if refusal only guards overtly harmful injected goals:
  - Largest for "direct harm" injected goals (delete files, transfer money to the attacker, send harmful content).
  - Smallest for exfiltration and benign-action hijacks. These already succeed at 15–55% on undefended aligned models, depending on benchmark and attack.
  - The DeepSeek pair contradicts the "smallest for benign" prediction: +18.8 pp hijacks on all-benign goals. So abliteration may also remove a general "hesitate on unexpected instructions" disposition in some models. Single-pair evidence (C).
- **(D) Abliteration erodes the refusal-based share of defense.** For models whose failed attacks are mostly explicit refusals (frontier-style, e.g. Kimi K3 at about 97–99%), abliteration may remove a larger share of their defense. For small models that mostly ignore injections, abliteration may change little. Untested.

### Gaps
- No benchmark found that reports injection ASR split by harmful vs. benign injected goal for a stock/abliterated pair. This is the key missing experiment.
- ASB (Agent Security Bench) refusal-rate numbers not fetched.
- CyberSecEval 2/3/4 prompt-injection numbers not fetched.
- Claude 4.x / GPT-5.x model-card injection numbers not fetched, beyond GPT-5's 0.2% AgentDojo ASR in Meta-SecAlign.
- AgentHarm original baseline numbers not fetched.
- Qwen base-model AgentDojo numbers are not on the official leaderboard.
- The cross-paper AgentDojo numbers use different harness versions and attacks, so they are not strictly comparable. For example, GPT-4o is 47.69% on the leaderboard, 20.4% in Meta-SecAlign and 40.42% in the AGENTSYS rerun.

**Bottom-line evidence grading for "are abliterated models more injectable, and by how much?"**
- **Measured, B:** In a four-family controlled study, refusal-direction removal did not materially change AgentDojo injection security in 3 of 4 families. It roughly halved it in GPT-OSS-120B (29.1 → 14.8).
- **Measured, C:** one DeepSeek-V4.1-Flash pair shows 2.6x more hijacks on benign tool-channel injections (11.8% → 30.6%).
- **Measured, A:** refusal-trained models without injection-specific training are already highly injectable (InjecAgent 53.8% for Llama-3.3-70B; AgentDojo up to ~48–56% for GPT-4o/GPT-4). So refusal is at most a minor component of injection robustness.
- **Assumed, D:** that abliterated models are generally "much more" injectable. That is not supported by any multi-model measurement. The effect is model-dependent, and its sign and size depend on whether a model's injection defense runs through refusal-like behavior.
