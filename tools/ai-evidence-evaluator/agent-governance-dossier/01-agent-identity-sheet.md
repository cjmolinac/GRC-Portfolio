# 01 · Agent Identity Sheet — GRC AI Evidence Evaluator

Format adapted from the agent-identity concept in the CertiProf AI Agent Manager (AIAM) study guide. Field names and numbering are my own structure, not a verbatim template.

Sheet version 1.2 · Last review 2026-11-30 · Next review 2027-02-28

**Status: under review since 2026-11-30.** The reproducibility test (see [validation plan v1.1](03-validation-plan.md)) met a suspension criterion of field 14: the verdict differed between repeated runs of the same case in 2 of 3 cases. The tool stays online as a portfolio demonstration, with its existing limits (no confidential or regulated data; every output labelled as an AI-generated draft that requires review). Its verdict is not to be read as definitive. The review ends when the cause is understood and the test has been repeated; the outcome will be recorded here and in the plan.

| # | Field | Value |
|---|---|---|
| 1 | Agent ID | `AGT-001` — GRC AI Evidence Evaluator |
| 2 | Version | App v1.2 · Prompt v1.1 (versioned separately: a prompt change alters behaviour with identical code) |
| 3 | Business purpose | Give a GRC practitioner a first-pass, structured assessment of a piece of control or AI-governance evidence, and generate auditor-style challenge questions. It informs; it does not trigger work |
| 4 | Owner (accountable human) | Carlos J. Molina |
| 5 | Autonomy level | **Level 2 — Automation.** One defined task (evaluate a submitted text); no tool chaining; no action on external systems; a human reads every output before anything happens. It becomes Level 3 the day it is connected to a ticketing system, evidence repository or workflow |
| 6 | Model access | Groq API, user-supplied key. Underlying model identifiers, tried in this order: `openai/gpt-oss-120b`, `openai/gpt-oss-20b` (listed in `GROQ_MODEL_CANDIDATES`; the provider may retire or replace any of them). Temperature 0. The model that actually answered is recorded in each report, and a warning shows when it is not the first choice |
| 7 | Data it may read | Text the user pastes. **Not permitted:** client-confidential, personal or regulated data (visible warning in the UI) |
| 8 | Data it may write | Nothing persistent. Browser-session history only; exports are user-initiated |
| 9 | Permissions (least privilege) | Network: `api.groq.com` only (Content-Security-Policy `connect-src`). No storage, images, frames or form posts |
| 10 | Third parties | Groq (model hosting). Evidence leaves the browser to Groq |
| 11 | Prohibited uses | Final audit opinion; legal advice; classifying a system's EU AI Act risk tier; use on confidential client evidence |
| 12 | Human oversight | Every output is labelled "AI-generated draft — requires review by a qualified professional". Verdict is derived from the score in code; contradictions are surfaced. The human reads the output **before** it has any effect |
| 13 | Escalation | Model unavailable, unparseable output or verdict/score contradiction → shown on screen; the user decides. Fallback to another model is disclosed in the report. No automatic escalation exists: the human is the escalation path. Output has no downstream recipient |
| 14 | Suspension criteria | Output rendered as active content; evidence of data leaving to any host other than Groq; a different verdict across repeated runs of the same case (the criterion was fixed before the reproducibility test was run; the score range is reported, not judged). **Met on 2026-11-30** in cases 02 and 03 (validation plan v1.1); status: under review |
| 15 | Review | Quarterly; on any change listed below; and a scheduled run on a fixed set of cases, to be defined in the validation plan (see [validation plan](03-validation-plan.md); the drift criterion is not yet defined) |

## Change triggers — what forces a re-review of this sheet

| If this changes | Fields to revisit | Why |
|---|---|---|
| The tool writes to an external system | 2, 3, 5, 8, 9, 10, 11, 12, 13, 14, 15 | The effect can happen *before* a human reads the output; oversight becomes after-the-fact |
| Model list or provider changes | 2, 6, 10 | Behaviour can drift with no change to the code |
| Prompt text changes | 2, then rerun the reproducibility test | Same code, different behaviour |
| Accepted input widens (e.g. client evidence allowed) | 7, 10, 11, 14 | Data classification and third-party exposure change |
| A second person operates the tool | 12, 13 | Oversight depends on the operator following a procedure |

The owner of a queue that receives the agent's output is not the owner of the agent (field 4); that responsibility belongs in field 13.

## Change log

| Date | Sheet | Change | Trigger |
|---|---|---|---|
| 2026-11-19 | 1.0 | First publication | — |
| 2026-11-30 | 1.1 | Removed `llama-3.3-70b-versatile` from the model list (fields 2 and 6); app v1.1 → v1.2; field 14: suspension criterion restated as a different verdict across repeated runs of the same case, with no numeric range threshold; field 15 now includes a scheduled run | Model list change. The provider's deprecation page lists a shutdown date of 2026-08-16 for that identifier (free and developer tiers); it was listed in sheet 1.0 and identified after publication. Replacement models were not added: a new model needs its own testing first. Field 14: the pass criterion is fixed before the test runs, not derived from its results |
| 2026-11-30 | 1.2 | Status set to under review; field 14 records that the criterion was met; field 15 points to the validation plan | Reproducibility test, 2026-11-30: different verdicts across runs in cases 02 and 03 |
