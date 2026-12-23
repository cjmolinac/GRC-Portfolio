# 05 — Control Mapping (`AGT-001`): ISO/IEC 42001 & NIST SI RMF 2.0

**Asset ID:** `AGT-001` (GRC AI Evidence Evaluator)  
**Version:** `1.0`  
**Date:** `2026-12-23`  
**Assessor:** Carlos J. Molina (ISO/IEC 42001 Lead Auditor)  
**Sources Mapped:** ISO/IEC 42001:2023 (AIMS) · NIST SI RMF 2.0 Initial Public Draft (`SP 2400-101`, Dec 9, 2026)  
**Related Files:** [01-agent-identity-sheet.md](./01-agent-identity-sheet.md) · [03-validation-plan.md](./03-validation-plan.md) · [04-register-entry.md](./04-register-entry.md) · [agt-001-ai-bom.json](./agt-001-ai-bom.json) · [07-risk-register.md](./07-risk-register.md)

---

## Status Legend
- **Covered** — Implemented, evidenced, and operating across scope.
- **Partial** — Initial control or evidence exists with defined ownership/review, but incomplete enforcement or scope.
- **Gap** — Missing control, missing evidence (unauditable), or *"in development"* without target date and owner.

---

## Control Crosswalk

| # | Domain | ISO/IEC 42001 Focus | NIST SI RMF 2.0 Reference | Status | Current Evidence (`AGT-001`) | Finding & Remediation Direction |
| :-: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | **AI System Inventory & Component Registry** | AI system inventory & documentation | `MAP` (component control registry) | **Partial** | [04-register-entry.md](./04-register-entry.md) and [agt-001-ai-bom.json](./agt-001-ai-bom.json) document this single tool (`AGT-001`). | Only a single component is registered; no master enterprise `ai-registry.md` exists yet covering all AI agents/tools. |
| 2 | **Governance, Ownership & Operating Boundaries** | Roles, accountability & operating procedures | `GOVERN` | **Gap** | [01-agent-identity-sheet.md](./01-agent-identity-sheet.md) covers identity/boundaries, but dossier piece #2 (*Job description & operating procedure*) is missing. | Marked *"In development"* with no target completion date or assigned remediation owner — insufficient for audit readiness. |
| 3 | **Third-Party / Supplier Oversight (Groq)** | Supplier & third-party AI risk | `GOVERN` (incl. `GOVERN 6.2`) | **Gap** | Groq identified as sole inference API; runtime fallback switches from `openai/gpt-oss-120b` to `20b` on `404`/`429`/`503`. | No SLA, DPA, zero-retention verification, owner, or schedule. **Inherent risk noted:** provider terms reference model-change notifications without specifying change details. **Proposed compensating controls:** scheduled canary test (`AGT-002`) checking active `model_id`/output drift + periodic changelog review. |
| 4 | **Data Governance & Technical Safeguards** | Data quality, confidentiality & protection | `MAP` / `MEASURE` | **Partial** | UI disclaimer warns against entering PII/confidential data; API key held in browser memory only; strict CSP (`connect-src https://api.groq.com`). | Administrative warning is easily bypassed by users. Given potentially sensitive compliance evidence, a technical control (e.g., client-side PII redaction/DLP check) is required. |
| 5 | **Human Oversight & Override Tracking** | Human oversight & accountability | `MEASURE 3.3` (override tracking) | **Gap** | Human reviewer makes the final decision (Level 2 advisory scoring only). | Stateless SPA logs zero human overrides, acceptances, or corrections — control is **unauditable** under SI RMF 2.0 `MEASURE 3.3`. |
| 6 | **Resource Efficiency & Telemetry** | Operational monitoring & performance | `MEASURE 2.12` (resource efficiency) | **Gap** | No runtime telemetry; free-tier `8,000 TPM` ceiling only noted after `case-02` test failure. | No logging of Groq response `usage` tokens (`prompt_tokens`, `completion_tokens`, `total_tokens`), latency, retries, or fallback rate (`AGT-002` unbuilt). **Third-party visibility limit:** physical energy/GPU usage inside Groq is undisclosed to API consumers. |
| 7 | **Systematic Error & Reproducibility** | Continuous evaluation, verification & risk treatment | `MEASURE 2.11` & *Accurate, with Systematic Error Managed* | **Partial** | Reproducibility script (`tests/reproducibility-test.mjs`) run `2026-11-30`; risk **`R-001`** (unstable verdict) logged in [07-risk-register.md](./07-risk-register.md) with owner and closure/decommission deadline (`2027-05-31`). | Demonstrates awareness, initial measurement, and assigned deadline. Remains **High** open risk: identical runs varied in critical gap counts (`case-01`: 3–5; `case-02`: 2–4; `case-03`: 0–2); prompt `v1.1` still lacks a scoring rubric. |

---

## Summary Snapshot

- **Covered:** 0 / 7
- **Partial:** 3 / 7 (Inventory, Data Governance, Systematic Error)
- **Gap:** 4 / 7 (Operating Procedure, Third-Party Oversight, Override Tracking, Resource Telemetry)

> **Note:** NIST SI RMF 2.0 (`SP 2400-101 IPD`) is currently an initial public draft (comments open through `2027-02-08`). Subcategory wording may evolve upon final publication.
