# Agent Governance Dossier — GRC AI Evidence Evaluator

A dossier built piece by piece, applying the role defined in CertiProf's **AI Agent Manager (AIAM)** body of knowledge to a tool I built: the [GRC AI Evidence Evaluator](../). The tool is treated as an agent — it reads evidence, calls a language model, and produces a score a third party might rely on — and is governed accordingly.

"Agent Governance Dossier" is my own name for the set.

## Status

| # | Piece | What it is | Status |
|---|---|---|---|
| 1 | [Identity sheet](01-agent-identity-sheet.md) | What the agent is, who owns it, what it can touch, when it is switched off | **Published** (status: under review) |
| 2 | Job description and operating procedure | What it may do, and the steps for the person using it | In development |
| 3 | [Validation plan](03-validation-plan.md) | Five pre-production tests with their real status, and the pre-registered criteria for the reproducibility test | **Published** (v1.2: first reproducibility results, and rules for scheduled monitoring, not yet started) |
| 4 | Register entry & AI BOM | Canonical register row for the enterprise AI Registry (`AGT-001`) and machine-readable component inventory | Published ([04-register-entry.md](./04-register-entry.md) · [agt-001-ai-bom.json](./agt-001-ai-bom.json)) |
| 5 | Control mapping (ISO 42001 & NIST SI RMF 2.0) | Honest Lead Auditor crosswalk mapping `AGT-001` evidence and open gaps against ISO/IEC 42001 and NIST SI RMF 2.0 IPD | Published ([05-control-mapping.md](./05-control-mapping.md) — 0 Covered, 3 Partial, 4 Gap) |
| 6 | [Reproducibility test](tests/reproducibility-test.mjs) | Script that runs the same case several times and measures score variance; three fictional cases in [tests/cases](tests/cases); results in [tests/results](tests/results) | **Published**; first run 2026-11-30: 1 of 3 cases passed |
| 7 | [Risk register](07-risk-register.md) | What can go wrong, the treatment, and when each risk closes | **Published** (v1.0: R-001 unstable verdict, level High, open) |

Each piece is added here once I have reviewed it.

## Limits

Single author; no independent review. The identity sheet's structure is adapted from the AIAM study guide; field names are my own. This is a personal portfolio piece, not an audit or a certification.
