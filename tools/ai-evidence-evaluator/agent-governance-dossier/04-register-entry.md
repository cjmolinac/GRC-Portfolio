# 04 — Register Entry (`AGT-001`)

This file links `AGT-001` (GRC AI Evidence Evaluator) to the enterprise AI Registry and its machine-readable AI BOM. It intentionally avoids duplicating full dossier or BOM details to prevent drift.

- **Asset ID:** `AGT-001`
- **Enterprise AI Registry:** `../../../ai-registry.md` *(update path once created)*
- **Machine-Readable AI BOM:** [agt-001-ai-bom.json](./agt-001-ai-bom.json)
- **Identity Sheet:** [01-agent-identity-sheet.md](./01-agent-identity-sheet.md)
- **Validation Plan:** [03-validation-plan.md](./03-validation-plan.md)
- **Risk Register:** [07-risk-register.md](./07-risk-register.md)

## Registry Row (Source of Truth for Master Table)

| ID | Name | Owner | Provider / Model | Autonomy | Risk Level | Status | Next Review | Dossier |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `AGT-001` | GRC AI Evidence Evaluator | Carlos J. Molina | Groq (`openai/gpt-oss-120b`, fallback `20b`) | Level 2 (advisory) | High (`R-001`) | Under review | `2027-02-28` | [Dossier](./) · [AI BOM](./agt-001-ai-bom.json) |
