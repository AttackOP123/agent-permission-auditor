# Agent Permission Auditor

**Vertical:** Digital Safety & Security  
**Challenge Theme:** Open Innovation & AI

---

## The Problem

Over the next five years, individuals and small teams will routinely grant AI agents access to read email, browse the web, edit files, control smart devices, and initiate payments. While single permissions often look harmless in isolation, real-world compromises arise from **permission combinations** and **delegation chains**:

- **The Lethal Trifecta:** An agent that reads untrusted external input (`email.read`, `web.browse`), sees private data (`contacts.read`, `files.read`), and can send outbound messages (`email.send`, `files.share`) can be hijacked by a single prompt-injection email to exfiltrate private data.
- **Hidden Delegation Escalation:** A low-privilege inbox assistant that delegates to a finance agent inherits financial and credential powers transitively.
- **Missing Guardrails:** Uncapped daily spending, non-expiring credentials, missing audit logs, wildcard scopes (`files.*`), and long data retention turn small mistakes into irreversible damage.

## What It Does

Agent Permission Auditor takes a JSON description of your AI agents and their permissions and produces:

1. **0–100 Risk Score & Rating** per agent and overall (`minimal`, `low`, `medium`, `high`, `critical`).
2. **Plain-Language Storyboard, Everyday Mode & Quick Task Wizard ([story.js](src/story.js), [web/](web/index.html)):** Switch between **Everyday Mode** (`A+`–`F` Trust Grades, *"What Could Actually Go Wrong?"* story cards, friendly issue analogies) and **Engineer Mode**, or build an AI team in 3 steps with zero JSON required.
3. **Interactive Attack Replay, SVG Delegation Graph & Capability Matrix:** Run live step-by-step simulated attacks (*Malicious Email*, *Poisoned Webpage*, *Crafted Chat Message*) directly on the SVG topology graph—then apply a role split and watch the attack get blocked at the boundary.
4. **Hardened Policy & Least-Privilege Role Split** comparing a topology-preserving hardened policy (`suggested_policy`) against an aggressive least-privilege split (`split_policy`, driving `examples/risky.json` from `89` down to `0`).
5. **Real-World Config Importers (`mcp.json`, Tool Manifests):** Deterministically imports MCP `mcpServers` and OpenAI/function-calling tool manifests via CLI (`--import auto|mcp|tools`) or browser UI.
6. **Production Exports, Permalinks & CI Integration:** Export Markdown, JSON, and SARIF v2.1.0 reports, compare baselines (`--baseline`), share client-side `#policy=` links, and generate CI workflows (`--init-ci`).

Both the **CLI** (`bin/audit.js`) and the **browser UI** (`web/app.js`) import the exact same zero-dependency ES module engine (`src/`). All browser analysis runs locally with zero network transmission of user policies.

---

## Quick Start

**Requirements:** Node.js `>= 18` (zero external runtime or dev dependencies).

```bash
# 1. Run syntax/hygiene checks & test suite (built-in node:test)
npm run lint && npm test

# 2. Audit an example policy via CLI
npm run audit -- examples/risky.json
npm run audit -- examples/safer.json --format markdown
npm run audit -- examples/risky.json --fail-on high --format sarif
npm run audit -- examples/safer.json --baseline examples/risky.json
npm run audit -- mcp.json --import auto
npm run audit -- --list-rules
npm run audit -- --init-ci

# 3. Start the local web UI (http://127.0.0.1:8080)
npm start
```

---

## Input Format

Policies are JSON objects with an optional `owner` string and a required `agents` array (limits: **256 KB** input, **50** agents, **40** scopes per agent). Unknown keys are ignored, prototype-pollution keys (`__proto__`, `constructor`) are neutralized, and missing safety controls default to "not protected".

| Field | Type | Default | Constraints & Behavior |
| --- | --- | --- | --- |
| `owner` (root) | `string` | `"default"` | Optional; 1–80 chars, no control characters |
| `name` | `string` | *(required)* | Unique (case-insensitive), 1–80 chars, no control characters |
| `scopes` | `string[]` | `[]` | Up to 40 scope strings (catalog scopes, `*`, `x.*`, `x.all`, or unknown) |
| `requires_approval` | `boolean \| string[]` | `false` | `true` gates all scopes; array gates matching concrete/wildcard scopes |
| `spend_limit_per_day` | `number \| null` | `null` | Finite non-negative number or `null` (no limit) |
| `scope_expiry_days` | `integer \| null` | `null` | Integer `>= 1` or `null` (never expires) |
| `audit_log` | `boolean` | `false` | Whether actions are recorded |
| `third_party_sharing` | `boolean` | `false` | Whether agent data may be shared with external parties |
| `data_retention_days` | `integer \| null` | `null` | Integer `>= 0` or `null` |
| `delegates_to` | `string[]` | `[]` | Names of other agents in the same policy; rejects unknown targets & self-delegation |

---

## How It Works

```text
Raw JSON ──► validate.js ──► capabilities.js ──► rules.js ──► engine.js (score + rating)
             (allowlist,     (own + transitive    (13 pure     │
              limits, no      delegation + cycles) rules)      ├──► policy.js (tighter policy + checklist)
              __proto__)                                       └──► re-audit suggested policy ──► report
                                                                     │
                                            ┌────────────────────────┴────────────────────────┐
                                            ▼                                                 ▼
                                       bin/audit.js                                    web/app.js + format.js
```

1. **Normalization (`src/validate.js`)**: Parses JSON, enforces size/count caps, validates every field against an allowlist, and collects all errors into a single `ValidationError`.
2. **Capability & Delegation Graph (`src/capabilities.js`)**: Expands scopes (`src/scopes.js`) into 8 capabilities (`private_data`, `untrusted_input`, `external_comm`, `money`, `destructive`, `credentials`, `execute`, `physical`), checks human approval gating, traverses transitive `delegates_to` links safely (recording `firstHops`), and detects delegation cycles.
3. **Rule Evaluation & Scoring (`src/rules.js`, `src/engine.js`)**: Evaluates 13 pure rule functions. Each finding reduces a survival factor `(1 - weight)` where weights are `critical: 0.6`, `high: 0.3`, `medium: 0.1`, `low: 0.03`, yielding `score = round(100 * (1 - ∏(1 - weight)))`. Ratings match the worst finding severity, escalated to `critical` when `score >= 80` (or `minimal` when findings are `0`). Overall score is the maximum agent score.
4. **Tightening & Re-Audit (`src/policy.js`, `src/engine.js`)**: Produces an immutable tightened policy, orders and deduplicates the remediation checklist, and re-runs the engine on `suggested_policy` to report `projected_score` and `projected_rating`.

---

## Rules Table

| Rule ID | Condition | Severity |
| --- | --- | --- |
| `LETHAL_TRIFECTA` | `private_data` + `untrusted_input` + `external_comm` (direct or via delegation) | `critical` if outbound ungated, else `medium` |
| `MONEY_CONTROLS` | Holds `money` scopes with missing limit, limit `> 500`, or ungated payments | `critical` (no limit + ungated), `high` (no limit + gated), `medium` (`> 500` or ungated) |
| `INJECTION_TO_ACTION` | `untrusted_input` + ungated `money`/`destructive`/`credentials`/`execute`/`physical` | `high` |
| `CREDENTIAL_ACCESS` | Holds `credentials` scopes | `critical` if `external_comm` is ungated, else `high` |
| `DESTRUCTIVE_UNGATED` | Holds `destructive` scopes without approval | `high` |
| `BROAD_SCOPE` | Uses wildcard scope (`*`, `x.*`, `x.all`) | `high` |
| `UNKNOWN_SCOPE` | Uses a scope not defined in the catalog | `medium` |
| `NO_EXPIRY` | Sensitive scopes with `scope_expiry_days` missing or `> 90` | `medium` |
| `NO_AUDIT_LOG` | High-impact scopes with `audit_log: false` | `medium` |
| `THIRD_PARTY_SHARING` | `third_party_sharing: true` | `high` if banking/passwords/health scopes present, else `medium` |
| `LONG_RETENTION` | `private_data` with `data_retention_days > 90` | `low` |
| `DELEGATION_ESCALATION` | Gains high-impact capabilities (or ungated access) via delegation | `high` if `untrusted_input` present, else `medium` |
| `DELEGATION_CYCLE` | Participates in a circular `delegates_to` chain | `medium` |

---

## Design Choices

- **Deterministic, No LLM in the Scoring Path:** Security permission audits must be reproducible, auditable, fast, and free of hallucinated findings or API key dependencies. Given the same JSON input, the auditor always produces the exact same score, findings, and suggested policy.
- **Zero Runtime Dependencies:** Eliminates supply-chain risk, keeps the repository tiny (`< 1 MB`), and allows the exact same `src/` modules to execute natively in both Node.js and modern browsers without bundlers.
- **No Network Calls with User Data:** In the web UI, JSON policies never leave the browser tab; the server only delivers static files from `web/`, `src/`, and `examples/`.

---

## Evaluation Mapping

| Criterion | Files Satisfying It |
| --- | --- |
| **Code Quality** | Modular single-purpose ESM files in `src/scopes.js`, `src/validate.js`, `src/capabilities.js`, `src/rules.js`, `src/policy.js`, `src/diff.js`, `src/attack-paths.js`, `src/split.js`, `src/importers.js`, `src/story.js`, `src/engine.js`, `src/format.js`, `bin/audit.js`, `server/serve.js` |
| **Security** | Formal threat model in `SECURITY.md`, allowlist validation & prototype-pollution immunity (`src/validate.js`, `src/scopes.js`), bounded `256 KB` CLI/UI checks (`bin/audit.js`, `web/app.js`), strict CSP/headers/path-traversal blocking & `/healthz` probe (`server/serve.js`, `netlify.toml`), `textContent`/`createElementNS`-only DOM rendering (`web/dom.js`, `web/render-graph.js`, `web/render-report.js`, `web/app.js`), non-root container (`Dockerfile`) |
| **Efficiency** | Zero dependencies, precomputed O(1) scope/wildcard lookups (`src/scopes.js`), single-pass O(V + E) BFS for capabilities & cycles (`src/capabilities.js`), zero-string-allocation UTF-8 bounds estimator (`src/validate.js`), pre-read `stat()` size guard (`bin/audit.js`), 50-agent dense-graph fuzz benchmark (`test/fuzz.test.js`) |
| **Testing** | 63 automated tests across 17 suites (`npm test` & `npm run test:coverage`) covering validation, capabilities, all 13 rules, attack paths, role splits, MCP/tool importers, plain-language stories & attack simulation, policy diff, SARIF/Markdown/Text formatters, CLI flags, static build resolution, 120-trial fuzzing, accessibility/CSP parity (`test/a11y-csp.test.js`), and server security; CI via `.github/workflows/ci.yml` |
| **Accessibility** | Semantic landmarks, focusable `<main id="main-content" tabindex="-1">` skip target, single `<h1>`, real `<label>`, `aria-live="polite"` status & simulation verdict regions, keyboard-scrollable `<pre>` / graph / table regions (`tabindex="0"`), text+color severity badges, `44px` touch targets, `:focus-visible` outlines, high-contrast light/dark themes, `prefers-reduced-motion`, mobile responsive layout (`web/index.html`, `web/styles.css`, `web/dom.js`, `web/render-graph.js`) |
| **Problem Statement Alignment** | Models combinatorial AI agent risk (`LETHAL_TRIFECTA`, `INJECTION_TO_ACTION`, transitive delegation escalation, missing spend/expiry/audit guardrails) and quantifies improvement via suggested policy re-auditing (`examples/risky.json`, `examples/safer.json`, `src/engine.js`) |

---

## Assumptions and Limits

- **Static Policy Model:** The auditor evaluates declared JSON permissions, not live runtime OAuth tokens or agent prompts.
- **Catalog Boundaries:** Only the 23 documented catalog scopes map to capabilities; custom scopes are flagged by `UNKNOWN_SCOPE` and stripped by `suggested_policy` rather than guessed.
- **Input Caps:** Policies are bounded to `256 KB`, `50` agents, and `40` scopes per agent to guarantee bounded memory and deterministic latency in both CLI and browser contexts.
- **Scoring Weights:** Severity weights (`0.6`, `0.3`, `0.1`, `0.03`) are heuristic risk multipliers designed to highlight compounding exposures; `suggested_policy` intentionally preserves `delegates_to` and `third_party_sharing` so human reviewers explicitly decide architectural splits.

---

## Deployment (Google Cloud Run, Netlify, or Render)

### Google Cloud Run

The repository includes a hardened `Dockerfile` (`node:22-alpine`, non-root `USER node`, `HOST=0.0.0.0`, listening on Cloud Run's injected `PORT`).

```bash
gcloud run deploy agent-permission-auditor \
  --source . \
  --region asia-south1 \
  --allow-unauthenticated \
  --max-instances 2
```

### Netlify (Free Static Hosting)

`netlify.toml` runs `npm test && npm run build` (via `scripts/build-static.js`), publishes `_site/` without committing build artifacts, and sets the same strict CSP and security headers as `server/serve.js`.

### Render (Free Web Service)

Connect the GitHub repository on Render as a **Docker** service (uses `Dockerfile` and `/healthz`), or as a **Node** service with start command `HOST=0.0.0.0 npm start`.

---

## Project Layout

```text
agent-permission-auditor/
├── bin/audit.js            # CLI entry point (exit codes 0, 1, 2)
├── examples/
│   ├── risky.json              # 3-agent high-risk scenario (critical)
│   ├── safer.json              # 2-agent hardened scenario (minimal, 0 findings)
│   ├── healthcare-triage.json  # Healthcare triage bot scenario
│   ├── devops-coder.json       # Autonomous DevOps coding agent scenario
│   └── enterprise-mesh.json    # 5-agent enterprise mesh with cycle
├── scripts/
│   ├── build-static.js         # Assembles _site/ for static hosts (Netlify)
│   └── check-quality.js        # Zero-dependency syntax & static-safety checker (npm run lint)
├── server/serve.js             # Hardened HTTP static server with CSP & ETag/304 support
├── src/
│   ├── attack-paths.js         # Deterministic multi-step exploit-chain tracer
│   ├── capabilities.js         # Own + transitive delegation & cycle analysis
│   ├── diff.js                 # Field-level policy diff, delegation graph, baseline compare
│   ├── engine.js               # Scoring, rating, and re-audit orchestration
│   ├── format.js               # Text, Markdown, and SARIF v2.1.0 renderers
│   ├── importers.js            # MCP mcpServers & OpenAI tool-manifest importers
│   ├── policy.js               # Tightened policy generator & checklist
│   ├── rules.js                # 13 pure security rule evaluators + metadata
│   ├── scopes.js               # Scope-to-capability catalog & wildcards
│   ├── split.js                # Least-privilege role splitter & single-fix engine
│   ├── story.js                # Everyday Mode stories, A+..F grades & attack simulator
│   └── validate.js             # Allowlist validator & normalizer
├── test/                       # node:test suites (unit, CLI, server, build, fuzz, a11y/CSP)
├── web/                        # Modular browser UI (app, builders, dom, render-graph, render-report, simulator)
├── SECURITY.md                 # Formal threat model & trust boundaries
├── Dockerfile              # Cloud Run container image
├── netlify.toml            # Netlify static build & security headers
├── .dockerignore
├── .env.example
├── .github/workflows/ci.yml
├── LICENSE                 # MIT License
└── package.json
```

---

## License

Licensed under the [MIT License](LICENSE).
