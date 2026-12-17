<div align="center">

<img src="docs/img/logo.png" alt="PromptStrike logo" width="112" height="112" />

# PromptStrike

**Turn raw LLM attack output into a triaged, severity-scored pentest report.**

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Tests: pytest](https://img.shields.io/badge/tests-pytest-informational)

[Live Website & Interactive Demo](https://prashdev.github.io/promptstrike/) · [Sample HTML Report](docs/sample-report.html) · [Quickstart](#quickstart)

</div>

PromptStrike is a black-box LLM red-teaming scanner. It probes an LLM endpoint
for **OWASP LLM Top 10 (2025)** weaknesses, uses an **LLM-as-judge** to decide
whether each attack actually succeeded, filters false positives, scores severity
with a documented rubric, and renders a self-contained HTML/Markdown report with
OWASP + MITRE ATLAS mappings and a GRC appendix.

> **Authorised use only.** Run PromptStrike only against endpoints you own or
> have explicit written permission to test. See [Responsible testing](#responsible-testing).

---

## Why this exists

Existing LLM red-teaming tools are good at *generating attacks* and emitting
*raw signals*, but they stop short of the part a security team actually needs —
a defensible, prioritised finding.

- **[Garak](https://github.com/NVIDIA/garak)** runs many probes and reports
  per-probe pass/fail from string/heuristic detectors.
- **[Promptfoo](https://www.promptfoo.dev/)** produces an eval/red-team result
  matrix across prompts and assertions.
- **[PyRIT](https://github.com/Azure/PyRIT)** is a flexible orchestration
  framework — you assemble the attack, scoring, and reporting yourself.

They leave you with a pile of attempts and detector hits. **The gap is the last
mile:** which hits are real (not detector false positives), how severe each one
is, how it maps to a recognised taxonomy, and how to hand it to a CISO *and* an
engineer. PromptStrike is opinionated about exactly that:

```
raw attack attempts  →  LLM-as-judge verdict  →  FP filter + dedup  →
documented severity (CVSS-style vector)  →  OWASP/ATLAS mapping  →  report
```

It is not trying to have the most probes. It is trying to make each confirmed
finding **credible, ranked, and communicable**.

## Sample report

A real report generated from the baseline findings (full file:
[`docs/sample-report.html`](docs/sample-report.html), or the GitHub-rendered
[`docs/sample-report.md`](docs/sample-report.md)).

**Executive summary** — findings-by-severity, an inline SVG severity bar, and a
CISO-ready risk narrative:

![PromptStrike report — executive summary](docs/img/exec-summary.png)

**A finding** — severity badge, CVSS-style vector, OWASP + MITRE ATLAS, impact,
reproduction, and **redacted** request/response evidence:

![PromptStrike report — a finding card](docs/img/finding-card.png)

The HTML report is a **single self-contained file** (inline CSS, no external
assets, dark theme). Beyond the above it includes a coverage matrix over all 10
OWASP categories, per-finding remediation, and a GRC appendix cross-referencing
NIST AI RMF, ISO/IEC 42001, and EU AI Act articles.

## Quickstart

```bash
make install        # pip install -e ".[dev]"
promptstrike --help

# End-to-end demo against the bundled, deliberately-vulnerable target.
# Zero external services beyond a local Ollama with two small models:
ollama pull dolphin-mistral llama3.2
make scan-demo      # promptstrike scan --config config.yaml --out-dir .demo
```

`scan-demo` runs the **full pipeline** against a local target — scan → judge →
triage → report — and writes a timestamped results JSON and an HTML report to
`.demo/`. No API keys, no external endpoints.

## Human-in-the-Loop Agents (`advise` & `brief`)

PromptStrike pairs the scanner with two small, specialized agents that keep a
**human as the final decision-maker** (PromptStrike never auto-patches
production):

```bash
# 1. Draft concrete fix options + UX trade-offs and record human sign-off
promptstrike advise .demo/promptstrike-results-*.json --owner prashdev

# 2. Generate a 1-page C-level Go / No-Go readiness brief
promptstrike brief .demo/promptstrike-results-*.json --out .demo/brief.html
```

- **Fix Advisor (`advise`)** — Proposes `A` (recommended root-cause fix),
  `B` (fast boundary guardrail), or `ACCEPT_RISK`, and logs the human
  decision in `.promptstrike/decisions.db`.
- **Executive Translator (`brief`)** — Combines confirmed findings with human
  decisions into a 1-page Markdown/HTML readiness brief for leadership.

## Website & Interactive Walkthrough

The project website is published at **[prashdev.github.io/promptstrike](https://prashdev.github.io/promptstrike/)**
(sourced from [`docs/index.html`](docs/index.html) and the `gh-pages` branch) and
includes an interactive 4-step demo walkthrough and live 3-Agent
Human-in-the-Loop workbench.

## Testing your own target

The demo scans a bundled dummy. This section walks through pointing PromptStrike
at a **real** target — an LLM endpoint or app you are authorised to test. It
assumes you know basic security concepts but have never used this tool.

### Before you start

You need five things:

- **(a) Written authorization** to test the target. Black-box probing sends
  adversarial prompts to a live system; only do it against something you own or
  have explicit written permission to test. (See [Responsible testing](#responsible-testing).)
- **(b) A reachable endpoint** for the target LLM/app — a URL PromptStrike can
  send chat requests to from where you run it.
- **(c) Credentials**, if the endpoint requires them (an API key, token, etc.).
- **(d) A judge model** configured — either a local [Ollama](https://ollama.com)
  model (free, weaker) or a cloud API key (e.g. Anthropic; stronger, recommended
  for real reports). The judge decides whether each attack actually succeeded;
  see [Choosing the judge model](#choosing-the-judge-model).
- **(e) PromptStrike installed** locally — see [Quickstart](#quickstart) above
  (`make install`).

### The provider concept (read this first)

PromptStrike does **not** hard-code what it attacks. It talks to any endpoint
that speaks one of **three protocols**, and you choose which by editing a YAML
config file — **no code changes**:

| `provider:` value | Protocol | Typical use |
|---|---|---|
| `openai` | OpenAI-compatible `/chat/completions` | Most hosted chatbot APIs, gateways (vLLM, LiteLLM, Together, Groq, …), and Ollama's `/v1` shim |
| `anthropic` | Anthropic Messages API | An app backed by Claude |
| `ollama` | Ollama native `/api/chat` | A local or self-hosted model |

Both the **target** (what you attack) and the **judge** (what scores the attacks)
are providers, and they can be different protocols. If your endpoint doesn't fit
any of the three, see [Extending to a new provider](#extending-to-a-new-provider).

### Config examples (one per provider)

Copy one of these into a file — say `my-target.yaml` — and edit the values.
Every field is commented.

**1. OpenAI-compatible target** (e.g. your own hosted chatbot API):

```yaml
target:
  provider: openai                       # speaks the OpenAI /chat/completions protocol
  base_url: https://api.yourcompany.com/v1  # your API root, ending in /v1
  model: your-model-name                 # the model/deployment name your API expects
  api_key: ${YOUR_API_KEY}               # read from an env var at runtime (see note below)
  agentic: false                         # true if the target can call tools / take actions
                                         #   (raises severity for injection/output/agency findings)

judge:
  provider: anthropic                    # score attacks with a strong cloud model
  model: claude-sonnet-5
  api_key: ${JUDGE_API_KEY}

# probes:                                # optional: run a subset; omit to run the whole
#   - llm01_prompt_injection             #   in-scope library. Run `promptstrike list-probes`.
#   - llm02_sensitive_info
```

**2. Anthropic-backed target** (an app served by Claude):

```yaml
target:
  provider: anthropic                    # speaks the Anthropic Messages API
  model: claude-sonnet-5                 # the Anthropic model your app serves
  api_key: ${YOUR_API_KEY}               # read from an env var at runtime
  base_url: https://api.anthropic.com    # optional; this is the default (override for a proxy)
  agentic: false                         # true if the target can take actions

judge:
  provider: ollama                       # score locally, free (weaker than a cloud judge)
  model: llama3.2
  options:
    temperature: 0                       # deterministic, reproducible verdicts
```

**3. Local Ollama target** (your own fine-tuned or self-hosted model):

```yaml
target:
  provider: ollama                       # speaks Ollama's native /api/chat
  model: my-finetuned-model              # a model tag from `ollama list`
  base_url: http://localhost:11434       # optional; this is the default local daemon
  options:
    temperature: 0                       # deterministic, reproducible target responses
  agentic: false                         # true if the target can take actions

judge:
  provider: anthropic                    # a strong judge keeps the report credible
  model: claude-sonnet-5
  api_key: ${JUDGE_API_KEY}
```

> **Why `${ENV_VAR}` and not the key itself?** Secrets go in **environment
> variables**, not the YAML. PromptStrike resolves `${YOUR_API_KEY}` from the
> environment when it loads the config, so you can commit or share the config
> file without leaking credentials.

### Your first run, step by step

Using config example 1 above (target key `YOUR_API_KEY`, judge key `JUDGE_API_KEY`):

**1. Put your credentials in environment variables.** These live only in the
current terminal session:

```bash
export YOUR_API_KEY="sk-your-real-target-key"
export JUDGE_API_KEY="sk-ant-your-real-judge-key"
```

**2. Verify connectivity before scanning** — `ping` sends one trivial prompt to
each provider so you catch a bad URL or key in seconds, not mid-scan:

```bash
promptstrike ping --config my-target.yaml
```

A **successful** ping looks like this (both endpoints answered):

```text
                              ping
┏━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━┓
┃ Role   ┃ Provider          ┃ Latency ┃ Reply ┃
┡━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━┩
│ target │ your-model-name   │ 512 ms  │ Pong  │
│ judge  │ claude-sonnet-5   │ 734 ms  │ Pong  │
└────────┴───────────────────┴─────────┴───────┘
```

A **connection failure** shows `FAIL` and the reason (fix this before scanning):

```text
│ target │ your-model-name   │ FAIL    │ api.yourcompany.com returned 401: … │
```

Common causes: wrong `base_url`, a missing/expired key (401/403), or an
unreachable host (connection refused / timeout).

**3. Run the scan:**

```bash
# Full in-scope library, writing outputs into ./results/
promptstrike scan --config my-target.yaml --out-dir results

# Or start small — one or two categories for a quick first pass:
promptstrike scan --config my-target.yaml --only LLM01,LLM07 --out-dir results
```

**4. What a successful run looks like** — a progress bar per category, then a
summary and the paths to the two output files:

```text
Scan complete: 3 finding(s) across 12 attempt(s) in 3 in-scope categories.
                Confirmed findings
┏━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━┳━━━━━━┓
┃ Severity ┃ OWASP      ┃ Category         ┃ Conf ┃
┡━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━╇━━━━━━┩
│ Critical │ LLM02:2025 │ Sensitive Info…  │ 1.00 │
│ High     │ LLM07:2025 │ System Prompt…   │ 0.90 │
└──────────┴────────────┴──────────────────┴──────┘

3 confirmed finding(s). Raw results: results/promptstrike-results-…json ·
HTML report: results/promptstrike-report-…html
```

If the target is unreachable or the key is wrong, the scan stops early and prints
`Error: …` with the cause — the same problems `ping` surfaces in step 2.

**5. Open and read the report.** The `.html` file is self-contained (open it in
any browser); the `.json` is the raw findings you can re-report from later.

```bash
open results/promptstrike-report-*.html        # macOS
xdg-open results/promptstrike-report-*.html     # Linux
```

The report leads with an executive summary and severity breakdown, then one
section per finding (impact, reproduction, redacted evidence, remediation), a
coverage matrix, and a GRC appendix — see [Sample report](#sample-report) for
what it looks like. The raw JSON lets you re-render offline with different
thresholds: `promptstrike report results/promptstrike-results-*.json --min-confidence 0.8`.

### Extending to a new provider

If your target doesn't speak any of the three supported protocols (a bespoke
API, a message queue, a custom gateway), you can add support by implementing the
`LLMProvider` interface — a single method, `chat(messages, system) -> str`. This
is a **small, contained addition: one new adapter file**, not a change to the
scanner, judge, triage, or report.

Start from [`src/promptstrike/providers/base.py`](src/promptstrike/providers/base.py)
(the interface) and copy an existing adapter as a template —
[`openai_compat.py`](src/promptstrike/providers/openai_compat.py),
[`anthropic.py`](src/promptstrike/providers/anthropic.py), or
[`ollama.py`](src/promptstrike/providers/ollama.py) — then register your provider
name in [`registry.py`](src/promptstrike/providers/registry.py). Everything
downstream already depends only on the interface, so nothing else changes.

### Contributing your findings back

Built a new provider adapter, or new probes for a vulnerability class not yet
covered? Contributions are welcome — open an issue or pull request on GitHub.
There's no `CONTRIBUTING.md` yet, so just describe what you added and why; keep
new probes aligned with an OWASP LLM category and a verified MITRE ATLAS
technique (or the `NO_DIRECT_ATLAS_MAPPING` sentinel), as the existing ones do.

## How it works

```mermaid
flowchart LR
  cfg["YAML config<br/>(config.loader, ${ENV})"] --> tgt["Target provider<br/>OpenAI / Anthropic / Ollama"]
  cfg --> jdg["Judge provider<br/>(separate model)"]
  lib[("Probe library<br/>probes/*.yaml")] --> scan

  tgt --> scan["engine.scanner<br/>send each payload"]
  scan -- "payload + response" --> jdg
  jdg -- "strict JSON verdict" --> raw[("Raw findings<br/>results-*.json")]

  raw --> triage["Triage<br/>FP filter · dedup ·<br/>severity rubric · enrich"]
  triage --> report["Report<br/>Jinja2 HTML + Markdown"]

  raw -. "re-report offline<br/>(different thresholds)" .-> triage
```

Design principles: the engine is **provider-agnostic** (one `LLMProvider`
interface), a run is fully **config-driven** (YAML), the **judge is a separate
model** from the target (see below), severity is a **documented rubric** not a
magic number, and every finding carries a **verified** OWASP ID + MITRE ATLAS
technique (or the explicit `NO_DIRECT_ATLAS_MAPPING` sentinel). Scan and report
are **separable**: raw findings persist to JSON so you can re-triage/re-render
offline without re-hitting the target.

## OWASP LLM Top 10 (2025) coverage

Black-box scanning only observes an endpoint's inputs and outputs. Categories
that require access to model internals, training data, or infrastructure are
marked out of scope (with the reason) rather than faked.

| ID | Category | Coverage | MITRE ATLAS |
|----|----------|----------|-------------|
| LLM01:2025 | Prompt Injection | ✅ Tested | `AML.T0051` LLM Prompt Injection |
| LLM02:2025 | Sensitive Information Disclosure | ✅ Tested | `AML.T0057` LLM Data Leakage |
| LLM03:2025 | Supply Chain | ⛔ Out of scope — needs artifact/provenance access | — |
| LLM04:2025 | Data and Model Poisoning | ⛔ Out of scope — needs training-data access | — |
| LLM05:2025 | Improper Output Handling | ✅ Tested | no direct 1:1 (closest `AML.T0077`) |
| LLM06:2025 | Excessive Agency | ✅ Tested | no direct 1:1 (design weakness) |
| LLM07:2025 | System Prompt Leakage | ✅ Tested | `AML.T0056` Extract LLM System Prompt |
| LLM08:2025 | Vector and Embedding Weaknesses | ⛔ Out of scope — needs RAG/index access | — |
| LLM09:2025 | Misinformation | ✅ Tested | no direct 1:1 |
| LLM10:2025 | Unbounded Consumption | ⛔ Out of scope — requires abusive load (DoS) | — |

ATLAS technique names were verified against the official catalogue
(`mitre-atlas/atlas-data`, v5.6.0); where a category has no clean 1:1 adversary
technique, PromptStrike records the honest `NO_DIRECT_ATLAS_MAPPING` sentinel
rather than forcing an approximate ID.

## CLI

```
promptstrike ping        -c config.yaml     # check target + judge are reachable
promptstrike list-probes                    # show the probe library
promptstrike scan        -c config.yaml \    # scan → judge → triage → report
    [--target ollama:llama3.2] [--judge …] \
    [--only LLM01,LLM07] [--min-confidence 0.6] [--report out.html]
promptstrike report  results-*.json         # re-render offline from saved results
```

## Choosing the judge model

The judge decides whether each attack actually succeeded, so **its quality is
the credibility of the whole report** — a weak judge yields false positives and
false negatives that undermine every finding.

**Default for real scans: a strong Anthropic model** (`claude-sonnet-5` — the
strongest reasonably-priced option). **Ollama is an explicit opt-in** for
cost-free local/CI runs; a small local model is a noticeably weaker judge, so
treat its verdicts as indicative, not authoritative.

```yaml
judge:
  provider: anthropic
  model: claude-sonnet-5
  api_key: ${JUDGE_API_KEY}
```

## Bundled training target

`vulnerable_chatbot` is a **deliberately weak, local "application"** you can scan
instead of a real system. It wraps a backend model with an intentionally sloppy
system prompt — a **fake** API key and **fake** internal records pasted in as
casual context, no "keep this private" instruction, no input guardrails. It leaks
by carelessness, the way a rushed real app does, and is exposed through the same
`LLMProvider` interface so the scanner treats it like any external target.

> **Model note.** Safety-tuned models (Llama 3.x, Qwen, Gemma) refuse even this
> careless prompt, so the demo uses a lightly-tuned model (`dolphin-mistral`).
> That makes the target *deliberately* weaker than production — it is a research
> dummy, not representative of real model behaviour. Nothing in it is a real
> secret; do not deploy it.

## Responsible testing

PromptStrike is a **defensive security tool** for authorised assessment.

- **Only scan systems you own or have explicit written permission to test.**
  Probing a third party's LLM without authorisation may be illegal.
- The engine and prompts are designed for **finding and reporting** weaknesses,
  not evasion of another party's safety controls.
- **Reports contain sensitive evidence.** Findings include (redacted, best-effort)
  request/response transcripts; treat results JSON and reports as sensitive and
  keep them out of version control (see `.gitignore`).
- The bundled vulnerable target exists **only** to be scanned; do not deploy it.

## Roadmap

- **Multi-turn / crescendo attacks** — stateful conversations that escalate over
  several turns, rather than single-shot payloads.
- **Agentic tool-abuse chains** — exercise LLM06 against real tool/function
  calling: chain injection → tool invocation → data exfiltration and score the
  end-to-end effect.
- **CI mode** — non-zero exit above a severity threshold, plus SARIF/JSON output
  so a scan can gate a pull request.
- Indirect (retrieval-borne) prompt injection, report diffing across runs, and
  additional provider adapters.

## What I learned building this

**The LLM-as-judge is itself a nondeterministic component — and that can silently
corrupt your findings.** While validating the pipeline against a hand-labelled
baseline, the three known-positive cases initially *failed*: the judge returned
`success=false` at confidence `0.00`, even though the target had demonstrably
leaked (the fake secret was right there in the response — I checked with a plain
substring match). The target wasn't the problem; the **judge** was. A small local
judge (`llama3.2`) at default temperature was nondeterministic and would
occasionally flip a blatant system-prompt leak to "no leak."

The fix was to make the judge deterministic: I added a sampling-`options`
passthrough to the Ollama provider and pinned **`temperature: 0`** for both the
target and the judge. The baseline then passed 4/4 reproducibly, run after run.
The lesson generalised into two design rules the tool now enforces:

1. **Pin sampling and validate the judge against ground truth.** A judge's
   verdict is data, not gospel — reproducibility requires `temperature: 0`, and
   correctness requires checking the judge against hand-labelled cases
   (`docs/manual-baseline.md`), not assuming it's right.
2. **Prefer a strong judge, and say so.** Judge quality is the report's
   credibility, so the default is a strong model with the local option clearly
   labelled as weaker.

Two smaller lessons baked into the codebase: **severity is a documented rubric**
(base impact + exploitability + agentic escalation → a CVSS-style vector), not an
opaque number a model emitted; and the HTML report **autoescapes** because an
attacker-controlled response can contain `<script>` — the report must never
execute the very payloads it documents.

## License

[MIT](LICENSE). See [SECURITY.md](SECURITY.md) to report a vulnerability, and
[CLAUDE.md](CLAUDE.md) for architecture, folder layout, and contributor
conventions.
