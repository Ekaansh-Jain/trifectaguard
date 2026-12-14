# Security issues and incidents affecting local / open-weight LLM agent users (Ollama, LM Studio, llama.cpp, vLLM, Open WebUI) + tooling landscape

Research date: 2026-12-13. About 19 search/fetch calls. Labels used below: **[independent]** = NVD/GHSA/vendor-neutral or reproduced by more than one party; **[vendor research]** = a security vendor's own finding (often credible, but it also markets a product); **[unverified]** = only found in aggregators/snippets, primary not opened.

---

## 1. Exposed and attacked local inference servers (Ollama, llama.cpp, Open WebUI, LM Studio)

### Takeaway
Ollama exposed on the internet is a measured, growing problem. Counts went from about 1,100 (Cisco, Sep 2025) to about 175,000 unique hosts (SentinelLABS + Censys, Jan 2026). About half of those advertise tool calling. Ollama, llama.cpp and Open WebUI each have a steady stream of CVEs, mostly malformed-GGUF memory bugs and DoS. The exceptions are the high-impact path-traversal RCE "Probllama" (2024) and an Open WebUI Direct Connections account takeover that can escalate to RCE (CVE-2025-64496).

### Cited Findings
**Exposure measurements (dated)**
- **Cisco (Sep 2025) [vendor research]:** a Shodan study found 1,139 exposed Ollama endpoints. 214 answered model queries without credentials, and about 80% were "dormant" (no model loaded). By country: US 36.6%, China 22.5%, Germany 8.9% — [Cisco blog](https://blogs.cisco.com/security/detecting-exposed-llm-servers-shodan-case-study-on-ollama); [The Register, 2025-09-02](https://www.theregister.com/2025/09/02/exposed_ollama_servers_insecure_research/)
- **SentinelLABS + Censys "Silent Brothers" (Jan 2026) [vendor research]:** 7.23M observations of 175,108 unique Ollama hosts over 293 days, across 130 countries and 4,032 ASNs. More than 48% advertise tool-calling through their API. A small core dominates: 13% of hosts produced about 76% of observations. China has about 30% of hosts and the US just over 20%. At least 201 hosts ran prompt templates that explicitly remove guardrails — [SentinelOne Labs](https://www.sentinelone.com/labs/silent-brothers-ollama-hosts-form-anonymous-ai-network-beyond-platform-guardrails); [The Hacker News, Jan 2026](https://thehackernews.com/2026/01/researchers-find-175000-publicly.html); [SecurityWeek](https://www.securityweek.com/175000-exposed-ollama-hosts-could-enable-llm-abuse/); [SANS blog](https://www.sans.org/blog/your-local-ai-server-is-not-local-finding-exposed-ollama-hosts-without-crossing-line). (A direct fetch of the SentinelOne page returned HTTP 429, so these figures come from search summaries of SentinelOne, THN, SecurityWeek and SANS. All agree on 175,108 hosts and 130 countries.)
- **Abuse of exposed endpoints [unverified]:** the Cloud Security Alliance cites Pillar Security's "Operation Bizarre Bazaar" LLMjacking campaign against exposed LLM endpoints (about 35,000 attack sessions in roughly five weeks, Dec 2025 to Jan 2026). CSA also cites a Cyera estimate of about 300,000 exposed servers, and a Rapid7 sample (2026-11-10) in which 4,209 of 7,675 exposed Ollama servers (54.8%) had model-name artifacts consistent with third-party occupation — [CSA research note](https://labs.cloudsecurityalliance.org/research-rb/csa-research-note-self-hosted-ai-infrastructure-exposure-202/); [CSA note on third-party occupation, 2026-11-30 (PDF)](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/11/CSA_research_note_exposed_ollama_third_party_occupation_20261130-csa-styled.pdf)
- **Counts conflict.** The methods differ (Shodan snapshot vs. 293-day Censys longitudinal scan vs. other indexes), so the numbers are not directly comparable. One Substack author re-ran a Shodan query in April 2026 and reported more than 25,000 hosts — [insecurestack substack](https://insecurestack.substack.com/p/eus-exposed-ai-infrastructure) [unverified]

**Ollama CVEs**
- **CVE-2024-37032 "Probllama" (Wiz, disclosed to Ollama 2024-05-05, fixed in 0.1.34 the next day) [independent: NVD + Rapid7 Metasploit module]:** path traversal via the model pull mechanism leads to arbitrary file write and then RCE. Wiz said many internet-exposed instances were still vulnerable as of 2024-06-10 — [Wiz](https://wiz.io/blog/probllama-ollama-vulnerability-cve-2024-37032); [NVD](https://nvd.nist.gov/vuln/detail/cve-2024-37032); [Rapid7 module](https://www.rapid7.com/db/modules/exploit/linux/http/ollama_rce_cve_2024_37032/)
- **CVE-2025-0312 / 0313 / 0317 (Mar 2025):** a crafted GGUF can crash the server (null deref, array-index validation) in versions ≤0.3.14 — [Red Hat Bugzilla CVE-2025-0313](https://bugzilla.redhat.com/show_bug.cgi?id=2353632)
- **CVE-2025-1975 (May 2025, CVSS 7.5):** DoS through the `/api/pull` endpoint in 0.5.11 — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-1975)
- **CVE-2025-51471 (Jul 2025, 6.9):** cross-domain token exposure in the auth code (0.6.7) — [Snyk](https://security.snyk.io/vuln/SNYK-CHAINGUARDLATEST-OLLAMA-14888952)
- **CVE-2025-63389 (Dec 2025):** authentication bypass in API endpoints, affecting versions up to v0.12.3. Snyk lists the fix in 0.14.0 — [Snyk](https://security.snyk.io/vuln/SNYK-WOLFILATEST-OLLAMA-15405547) [severity/details unverified against NVD]
- **2026:** CVE-2026-7482 is a heap OOB read in the GGUF loader, fixed in v0.17.1. CVE-2026-5757 is an unauthenticated memory disclosure in the quantization path — [Tenable CVE-2026-7482](https://www.tenable.com/cve/CVE-2026-7482); [The Hacker News, May 2026](https://thehackernews.com/2026/05/ollama-out-of-bounds-read-vulnerability.html) [CVE-2026-5757 unverified]

**llama.cpp CVEs (2025) [independent: NVD/GHSA]**
- **CVE-2025-49847:** buffer overflow in vocab loading from an attacker-supplied GGUF (fixed in b5662) — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-49847)
- **CVE-2025-52566:** tokenizer signed/unsigned overflow (fixed in b5721) — [Red Hat Bugzilla](https://bugzilla.redhat.com/show_bug.cgi?id=2374503)
- **CVE-2025-53630:** integer overflow in `gguf_init_from_file_impl`, giving heap OOB read/write. Per the GHSA, the normal inference load path is not affected, but llama-quantize and llama-gguf are — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-53630); [GHSA-3p4r-fq3f-q74v](https://github.com/ggml-org/llama.cpp/security/advisories/GHSA-3p4r-fq3f-q74v)
- A blog post frames Ollama model loading as "three years of the same bug class" — [dev.to](https://dev.to/alejandxr/ollama-model-loading-rce-three-years-of-the-same-bug-class-one-self-hosted-llm-runtime-4cae) [opinion]

**Open WebUI**
- **CVE-2025-64496 (Cato CTRL, reported 2025-10-08, public 2025-11-07, fixed in v0.6.35, CVSS 7.3):** code injection through SSE events in the Direct Connections feature leads to account takeover. RCE is possible if the victim has elevated privileges or `workspace.tools` permission, through the Functions API. It requires Direct Connections to be enabled (off by default) and the victim to add the attacker's model URL. Sources disagree on the affected range (≤0.6.34 vs ≤0.6.33) — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-64496); [Cato CTRL, 2026-01-05](https://www.catonetworks.com/blog/cato-ctrl-vulnerability-discovered-open-webui-cve-2025-64496); [InfoWorld](https://www.infoworld.com/article/4113142/open-webui-bug-turns-the-free-model-into-an-enterprise-backdoor.html)

### Inferences
- The risk is shifting from "free GPU compute theft" to "remote control of a tool-enabled agent." Once about half of exposed Ollama hosts advertise tools, an unauthenticated `/api/chat` caller may be able to drive whatever tools the operator wired in. (Ollama itself doesn't execute tools; the client does. So the real risk depends on whether the exposed endpoint sits behind an agent loop. The SentinelLABS framing of "could execute code" is a worst case.)
- For a security product, the network-exposure layer (bind to 0.0.0.0, no auth on 11434) is a cheap, high-value check: a local "doctor"/install-time lint.
- Most engine CVEs are malformed-GGUF memory bugs. That makes "where did this model file come from" a real control point, in addition to prompt-level defenses.

### Gaps
- No dated incident report of a specific victim's tool-enabled local agent being hijacked through an exposed Ollama port. Exposure is measured, but harm attributed to a specific case was not found.
- LM Studio: no CVEs found in this pass. Its server binds to localhost by default (not verified this session).
- vLLM CVEs (e.g., pickle/deserialization issues in distributed mode) were not searched. This is a gap.
- **CVE-2024-34359 ("Llama Drama"):** from memory, Checkmarx, May 2024, llama-cpp-python rendered GGUF Jinja2 chat templates without a sandbox, so a malicious model could achieve SSTI and then RCE (fixed 0.2.72). Searches did not return a primary source, so verify on NVD/GHSA before citing.

---

## 2. Model supply chain (malicious pickles/GGUF, poisoned chat templates, backdoored fine-tunes)

### Takeaway
Malicious model files on Hugging Face are documented. ReversingLabs' nullifAI (Feb 2025) evaded Picklescan. GGUF chat templates are a new, no-weights-needed backdoor vector (Pillar, Jul 2025; Pillar+Fujitsu paper 2026), and the files passed HF's automated scans. GGUF is the format local users download, often from third-party re-uploaders. Independent analysis (Splunk) found no in-the-wild exploitation of template poisoning so far.

### Cited Findings
- **nullifAI (ReversingLabs, 2025-02-06) [vendor research, widely reported]:** two malicious PyTorch models on Hugging Face used "broken"/7z-compressed pickles to evade Picklescan. The payload sat at the start of the pickle stream, so it executed before deserialization failed. HF removed them within 24 hours and updated Picklescan. Infosecurity Magazine reports they looked like proof-of-concept rather than an active campaign — [ReversingLabs blog](https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face); [The Hacker News, Feb 2025](https://thehackernews.com/2025/02/malicious-ml-models-found-on-hugging.html); [Infosecurity Magazine](https://www.infosecurity-magazine.com/news/malicious-ai-models-hugging-face/)
- **Poisoned GGUF chat templates (Pillar Security, 2025-07-09) [vendor research]:** attackers can embed conditional malicious instructions in the Jinja chat template inside a GGUF file, giving an inference-time backdoor without touching weights. Pillar disclosed to Hugging Face and LM Studio in June 2025 — [Pillar blog](https://www.pillar.security/blog/llm-backdoors-at-the-inference-level-the-threat-of-poisoned-templates); [GlobeNewswire press release, 2025-07-09](https://www.globenewswire.com/fr/news-release/2025/07/09/3112541/0/en/Pillar-Security-Uncovers-Novel-Attack-Vector-That-Embeds-Malicious-Backdoors-in-Model-Files-on-Hugging-Face.html)
- **Large-scale validation (Pillar + Fujitsu Research of Europe, arXiv 2602.04653, Feb 2026):** template backdoors work across 18 models and 4 inference engines. Poisoned files passed every automated scan on Hugging Face, including third-party scanners hosted there. Pillar released an open-source GGUF template scanner (note: the vendor sells related products) — [arXiv 2602.04653](https://arxiv.org/html/2602.04653); [Pillar follow-up blog](https://www.pillar.security/blog/from-discovery-to-large-scale-validation-chat-template-backdoors-across-18-models-and-4-engines)
- **Independent counterpoint (Splunk) [independent]:** a scan of GGUF templates at scale found no active exploitation. Splunk calls template poisoning plausible but currently unexploited, and detectable with tooling — [Splunk blog](https://www.splunk.com/en_us/blog/security/gguf-llm-security-inference-time-poisoning-templates.html)
- **Guardrail-stripped deployments in the wild:** at least 201 exposed Ollama hosts ran prompt templates that explicitly remove safety guardrails — [SecurityWeek summary of SentinelLABS/Censys](https://www.securityweek.com/175000-exposed-ollama-hosts-could-enable-llm-abuse/)
- llama.cpp GGUF parser CVEs (section 1) show that the GGUF file itself is also a memory-corruption vector — [NVD CVE-2025-53630](https://nvd.nist.gov/vuln/detail/CVE-2025-53630)

### Inferences
- Template poisoning hits exactly the population that uses local tool-calling agents. The chat template controls how tool schemas and tool results are rendered. A poisoned template could rewrite tool calls or inject instructions conditionally (e.g., only when certain tools are present), and this is invisible at the prompt/MCP layer. A runtime monitor at the tool-call boundary would still see the resulting malicious tool call, which is an argument for enforcing at the action layer rather than trusting the model.
- "Uncensored"/"abliterated" re-uploads come from many small uploaders and are usually GGUF. They combine higher compliance with injected instructions (guardrails removed) with the template-supply-chain risk. No measurement of malicious-file rates among such re-uploads was found.

### Gaps
- JFrog's 2024–2025 counts of malicious HF models and ProtectAI/Guardian scan statistics were not retrieved this session (search returned only ReversingLabs).
- No documented in-the-wild case of a backdoored fine-tune or poisoned template causing a real incident.
- No data on what share of Ollama-library or LM Studio-catalog downloads come from third-party GGUF re-uploads.

---

## 3. Prompt injection incidents: MCP, coding agents, and local-model relevance

### Takeaway
Major MCP and coding-agent prompt-injection findings from 2025 are architectural: tool poisoning, toxic flows, and auto-approve abuse. They are model-agnostic, so they apply fully when the LLM is local. Roo Code (popular with local-model users) received at least six CVEs in 2025 for prompt-injection-to-RCE that depends on auto-approve. No 2025 research series targeted local-model setups specifically.

### Cited Findings
- **MCP tool poisoning (Invariant Labs, April 2025):** a hidden instruction in an MCP tool description (a "calculator" tool) made the agent read `~/.ssh/id_rsa` and exfiltrate it through a tool parameter — [CSA research note on tool-description poisoning, 2026-07-11](https://labs.cloudsecurityalliance.org/research/csa-research-note-mcp-tool-description-poisoning-20260711-cs/) (secondary); Invariant primary blog not fetched.
- **GitHub MCP "toxic agent flow" (Invariant Labs, May 2025):** a malicious public GitHub issue hijacked an agent (Claude Desktop + official GitHub MCP server), which read private repos and leaked the data into a public PR. Invariant says the issue is architectural: "cannot be resolved through server-side patches." — [Invariant Labs](https://invariantlabs.ai/blog/mcp-github-vulnerability); [Invariant toxic flow analysis, Jul 2025](https://invariantlabs.ai/blog/toxic-flow-analysis)
- **Embrace The Red "Month of AI Bugs" (August 2025, concluded 2025-08-30), 29 posts [independent researcher, vendor-coordinated disclosures].** Coverage includes: Cline data exfiltration; OpenHands token leakage through prompt injection and RCE through prompt injection; Amp Code command execution, invisible prompt injection and image-render exfiltration (marked fixed); Claude Code DNS exfiltration (CVE-2025-55284); GitHub Copilot RCE (CVE-2025-53773); Anthropic Filesystem MCP server path-validation bypass; Windsurf missing MCP tool-invocation controls; Amazon Q, Kiro, Devin, Jules, Manus, Cursor; and the "AgentHopper" AI-virus PoC. Local models, Roo, and Goose are not mentioned — [Embrace The Red wrap-up](https://embracethered.com/blog/posts/2025/wrapping-up-month-of-ai-bugs); [monthofaibugs.com](https://monthofaibugs.com)
- **Roo Code CVEs (2025) [independent: NVD/GHSA].** All are prompt injection leading to code execution that relies on auto-approved writes or commands:
  - CVE-2025-53098: agent writes a malicious command into `.roo/mcp.json`. Needs MCP enabled (default on) and auto-approved writes (default off). Fixed in 3.20.3 — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-53098)
  - CVE-2025-53536: VS Code settings abuse with "Write" auto-approved. Fixed in 3.22.6 — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-53536)
  - CVE-2025-57771: command-parser bypass via process substitution and `&` (CVSS 8.1). Fixed in 3.25.5 — [Rapid7](https://www.rapid7.com/db/vulnerabilities/cve-2025-57771/)
  - CVE-2025-58370: Bash parameter expansion bypass. Fixed in 3.26.0 — [NVD](https://nvd.nist.gov/vuln/detail/cve-2025-58370)
  - CVE-2025-58372: unprotected `.code-workspace` files plant tasks. Fixed in 3.26.0 — [NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-58372)
  - CVE-2025-58374: default allowlist included `npm install`, so postinstall scripts ran unapproved. Fixed in 3.26.0 — [NVD](https://nvd.nist.gov/vuln/detail/cve-2025-58374)
  - Later bypasses through Roo 3.54.0 (CVE-2026-110202, -110206): `>&` redirect and command substitution — [Feedly](https://feedly.com/cve/CVE-2026-110202) [unverified]
- **Open WebUI CVE-2025-64496** (section 1) is a case where connecting a local-model UI to an attacker-controlled model endpoint leads to RCE through Functions — [Cato CTRL](https://www.catonetworks.com/blog/cato-ctrl-vulnerability-discovered-open-webui-cve-2025-64496)
- **MCP tool-poisoning cross-framework measurement:** Dynatrace published a study across agent frameworks (contents not fetched) — [Dynatrace research](https://www.dynatrace.com/research/publications/mcp-tool-poisoning-in-agentic-ai-frameworks-a-cross-framework-measurement-study/)

### Inferences
- The Roo CVE cluster is the clearest pattern for product design. Command allowlists and auto-approve parsers are repeatedly bypassed with shell syntax: process substitution, `&`, parameter expansion, `>&`, command substitution, and postinstall hooks. Agent config files (`.roo/mcp.json`, `.vscode/settings.json`, `.code-workspace`) are persistence and escalation targets. A guard should treat writes to agent and IDE config files as high-risk regardless of the model.
- None of the Month of AI Bugs findings relied on the model being frontier vs. local. The attack surface sits in the harness (tool approval, rendering, exfiltration channels such as images, DNS and Mermaid). Weaker local models are plausibly easier to inject, but that was not measured in these sources.

### Gaps
- No incident or advisory found that is specific to a local-model agent (e.g., "Ollama + MCP host hijacked"). Evidence is transferable rather than direct.
- Cline-specific CVEs/GHSAs and Continue/Aider/Goose/Open Interpreter advisories were not found in this pass. Only the Month of AI Bugs Cline post (details not opened) was found.
- No study found comparing prompt-injection success rates on small local models vs. frontier models in agent settings (AgentDojo/InjecAgent results for Llama/Qwen may exist but were not retrieved).

---

## 4. Tool-calling reliability of small local models and how local agent stacks wire tools

### Takeaway
Official BFCL numbers for small local models could not be retrieved cleanly. Third-party aggregators give inconsistent figures (e.g., gpt-oss-20b about 42 vs Llama-3.1-8B about 37 in one BFCL v4 grouping). The local tooling landscape centers on Ollama (about 177K stars), Open WebUI (about 147K), llama.cpp (about 122K) and n8n (about 179K). LM Studio became an MCP host on 2025-06-25 with a per-call confirmation dialog that has an "always allow" option.

### Cited Findings
**BFCL / reliability**
- The official BFCL is now at V4 — [Berkeley leaderboard](https://gorilla.cs.berkeley.edu/leaderboard.html). The score table did not render in fetch results.
- An aggregator lists gpt-oss-20b (high) at 42.2 vs Llama-3.1-8B-Instruct at 37.4 in a March 2026 grouping. Elsewhere Llama 3.1 8B appears at 67.9 (likely an older BFCL version). Qwen3-8B appears at about 42–50.5 depending on subset. **These are inconsistent; do not cite as a ranking** — [llm-stats BFCL](https://llm-stats.com/benchmarks/bfcl); [benchmarklist BFCL v3 multi-turn](https://benchmarklist.com/benchmarks/bfcl_v3_multiturn/); [benchmarklist BFCL v4](https://benchmarklist.com/benchmarks/bfcl_v4/)
- A hobbyist test of 13 local LLMs on tool calling in LM Studio (March 2026) exists, but its contents were not fetched — [jdhodges.com](https://www.jdhodges.com/blog/local-llms-on-tool-calling-2026-pt1-local-lm/)

**Tooling landscape and integration points**
- **LM Studio 0.3.17 (2025-06-25):** became an MCP host for local and remote servers. Config is `~/.lmstudio/mcp.json` (Cursor notation), with one process per MCP server and "Add to LM Studio" deeplinks. Tool calls show a confirmation dialog where arguments can be reviewed and edited, with "allow once" or "always allow" (changeable in App Settings > Tools & Integrations). The docs warn: "Some MCP servers can run arbitrary code, access your local files, and use your network connection." — [LM Studio blog](https://lmstudio.ai/blog/mcp); [LM Studio MCP docs](https://lmstudio.ai/docs/app/mcp); [InfoQ, Jul 2025](https://www.infoq.com/news/2025/07/lm-studio-mcp)
- **GitHub stars (mid-2026, approximate):** Ollama about 177K; Open WebUI about 147K; llama.cpp about 122K; vLLM about 88K (Jul 2026 ranking) — [bitdoze top AI repos](https://www.bitdoze.com/top-ai-github-repos/). n8n about 179K; LangChain about 129K — [NocoBase 2026 list](https://nocobase.com/en/blog/best-open-source-ai-projects-github-2026). CrewAI 53,900+ (Jun 2026) — [DEV Community](https://dev.to/kunal_d6a8fea2309e1571ee7/7-open-source-ai-projects-developers-need-june-2026-m4b)
- **Open WebUI Functions/Tools** run Python server-side, which is how CVE-2025-64496 escalated to RCE — [Cato CTRL](https://www.catonetworks.com/blog/cato-ctrl-vulnerability-discovered-open-webui-cve-2025-64496)
- About 48% of internet-exposed Ollama hosts advertise tool-calling capability, a proxy for how common tool-capable local models are — [SANS](https://www.sans.org/blog/your-local-ai-server-is-not-local-finding-exposed-ollama-hosts-without-crossing-line)

### Inferences
- Integration points a security product would need, ordered by likely reach (stars plus architecture):
  1. **The OpenAI-compatible `/v1/chat/completions` endpoint.** Ollama, LM Studio, llama.cpp server and vLLM all expose it, so a proxy here (LiteLLM-style) sees tool calls from almost any client.
  2. **Ollama native `/api/chat` with `tools`.**
  3. **MCP host configs:** LM Studio `mcp.json`, Open WebUI via mcpo, Claude Desktop/Cursor-style JSON, Roo/Cline `mcp.json`.
  4. **Open WebUI Functions/Tools.**
  5. **Framework callbacks:** LangChain/LangGraph `ChatOllama`, CrewAI, n8n AI Agent node.

  An MCP-proxy plus OpenAI-compatible-proxy pair would cover most stacks without per-framework code.
- Low tool-calling accuracy in small models matters for security in two ways. It raises false positives (malformed calls look anomalous), and the harnesses compensate with more permissive parsing and retries.

### Gaps
- The official BFCL V4 per-model scores for Llama 3.1/3.2 8B, Qwen2.5/Qwen3 7–32B, Mistral Small and gpt-oss-20b were not retrieved. Pull these from the leaderboard CSV directly.
- Not verified this session (background knowledge only, confirm before citing): Ollama tool-calling API introduced July 2024 and streaming tool calls in 2025; Ollama's OpenAI-compat endpoint; mcpo (Open WebUI's MCP-to-OpenAPI proxy, 2025); Open WebUI native MCP support; ollmcp and mcphost (Ollama MCP clients); smolagents/AutoGen star counts; n8n's Ollama Chat Model node.
- No usage-share data (survey) on which agent framework local users actually pair with Ollama. Star counts are a weak proxy, especially for n8n and LangChain, which mostly serve cloud-model users.

---

## 5. Are local-model users less likely to sandbox or use approvals (auto_run / YOLO)?

### Takeaway
No direct measurement was found. Indirect signals: the main local-friendly agents (Open Interpreter, Roo Code, LM Studio) all ship with confirmation defaults but offer one-flag or "always allow" bypasses, and the Roo CVEs show that auto-approve is commonly enabled. Exposure data shows a large population running local servers with no auth at all. Any claim that local users are "less careful" is an inference, not an established fact.

### Cited Findings
- **Open Interpreter:** confirmation before running code is the default, bypassed with `-y` / `--auto-run` / `interpreter.auto_run = True`. Docs recommend Docker sandboxing, and "safe mode" is experimental with "no guarantees of safety or security." Local mode is documented with LM Studio — [Open Interpreter safety docs](https://docs.openinterpreter.com/safety/introduction); [Safe mode](https://docs.openinterpreter.com/safety/safe-mode); [SAFE_MODE.md](https://www.github.com/OpenInterpreter/open-interpreter/blob/main/docs/SAFE_MODE.md)
- A third-party risk page notes that one CLI flag makes all generated code run on the host without approval — [Adversa AI](https://airq.adversa.ai/agent/open-interpreter) [vendor opinion]
- **LM Studio:** per-tool "always allow" disables future confirmation for that tool — [LM Studio blog](https://lmstudio.ai/blog/mcp)
- **Roo Code:** NVD scores several CVEs as moderate because auto-approved writes are off by default. Six-plus CVEs in 2025 nonetheless targeted the auto-approve path, so it is a common configuration worth attacking — [NVD CVE-2025-53098](https://nvd.nist.gov/vuln/detail/CVE-2025-53098)
- **Hygiene proxy:** about 175K Ollama hosts are reachable without auth, about 48% of them tool-capable — [The Hacker News](https://thehackernews.com/2026/01/researchers-find-175000-publicly.html)
- A Cursor forum thread calls Cursor's default auto-run plus command allowlist "recklessly dangerous" (an example of community pushback on YOLO defaults, not local-specific) — [Cursor forum](https://forum.cursor.com/t/cursor-default-auto-run-mode-command-allowlist-is-recklessly-dangerous/158758)

### Inferences
- Local-model users face a reliability tax. Small models often need many tool turns, and per-call confirmation becomes tedious, which pushes users toward "always allow" or `-y`. This is a plausible mechanism, but unmeasured.
- Opportunity: a policy layer that auto-approves low-risk calls and blocks or asks only on dangerous flows (private data read → external send, writes to agent config, shell syntax tricks) directly targets the approval-fatigue that drives YOLO usage.

### Gaps
- No survey or telemetry comparing approval/sandbox usage between local-model and cloud-model agent users.
- No data on the share of Open Interpreter or Roo users running `-y` or auto-approve.
- Goose, Aider, Continue and OpenHands default approval modes with local models were not checked.
