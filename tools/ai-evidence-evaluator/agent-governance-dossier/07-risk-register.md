# 07 · Risk register

**Register version 1.0 · 2026-12-01.** Risks of the agent `AGT-001` (GRC AI Evidence Evaluator): what can go wrong, what is done about it and when it closes. Single author; no independent review.

## Rating scale

| Likelihood | Definition |
|---|---|
| Low | Not observed in the tests performed |
| Medium | Observed in isolation, in a single case |
| High | Observed in more than one case |

This is a simple scale defined for this register, not taken from a standard. It was written on 2026-12-01, **after** the results of the first reproducibility test were known.

## Summary

| ID | Risk | Likelihood | Impact | Level | Status | Next review |
|---|---|---|---|---|---|---|
| R-001 | Unstable verdict | High | High | **High** | Open; temporarily tolerated | 2027-03-01 |

## R-001 · Unstable verdict

| Field | Content |
|---|---|
| Identified | 2026-11-30, reproducibility test ([validation plan](03-validation-plan.md)) |
| Owner | Carlos J. Molina |
| Risk | The same evidence can receive different verdicts, and a user may base a decision on one of them |
| Evidence | The verdict changed between runs in 2 of 3 cases (`openai/gpt-oss-120b`, temperature 0) |
| Cause | **Not established.** Untested hypotheses: the prompt asks for a score without a scoring rubric; variation in the hosted service or the model |
| Likelihood | **High.** Observed in 2 of 3 cases. Both had mean scores close to a verdict boundary; the stable case did not. The sample is small (3 cases written by the author, one model, one day), so the rating is provisional and will be revisited with monitoring data. It is not an estimate of frequency in real use |
| Impact | **High.** The tool is public, anyone can use it with their own evidence, and only a label discourages relying on the verdict |
| Current controls | On-screen and report labels stating that the output is an AI-generated draft requiring review by a qualified professional; verdict derived in code from the score; agent status "under review" ([identity sheet](01-agent-identity-sheet.md)) |
| Control weaknesses | A label depends on the user respecting it; nothing prevents use of the verdict. Deriving the verdict in code does not correct a variable score |

### Treatment

**Mitigate** through a verified correction. Transfer is ruled out; acceptance is not an option.

**Temporary tolerance.** Until the maximum date below, the tool stays online while the risk is open. This is an exception with an expiry date, not an acceptance of the risk. Meanwhile, the result must not be used as evidence or as a conclusion.

| Action | Type | Status |
|---|---|---|
| Warning next to the score stating that the verdict was unstable in testing | Interim, weak control: informs the user but does not reduce variation | Pending |
| Scheduled monitoring `AGT-002`, observation phase (validation plan v1.2), recording full responses | Detection, to investigate the cause; not mitigation | Not built |
| Define a scoring rubric in a new dated prompt version | Possible correction | Not started |
| Fix the criteria in advance and repeat the reproducibility test on the corrected version | Verification | Not started |

### Closure, deadline and review

| Item | Rule |
|---|---|
| Closure | The cause is documented, corrected, and the repeated test meets the registered rule: same verdict in all 5 runs of every case |
| Cause unknown, control proven | If a control tested against criteria fixed in advance mitigates the risk, the risk stays open and the tool is used only within the limits of that control |
| Decommissioning | If by the maximum date neither the cause is established nor a proven control manages the risk, the tool is considered unreliable and its decommissioning is recommended |
| Periodic review | Every 90 days; the first on **2027-03-01**. The review is recorded even if there was no progress |
| Maximum date | **2027-05-31.** Outcome: mitigated, an extension justified in writing before that date, or decommissioning |
| Early review triggers | The model changes or is withdrawn; the prompt changes; another failure appears; a report that the verdict was used as definitive |
| Residual risk | Even after closure, accuracy would remain unmeasured (calibration not run) |

## History

| Date | Version | Change |
|---|---|---|
| 2026-12-01 | 1.0 | Register created with R-001 |
