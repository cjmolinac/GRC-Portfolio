# 03 · Pre-production validation plan

**Plan version 1.2 · 2026-12-01.** Version 1.0 (same day) fixed the criteria before any run; its commit is the evidence of order. Version 1.1 adds the results of the first run and the notes below. **No criterion was changed** in 1.1. Version 1.2 adds an observation phase of scheduled monitoring, fixed before it starts. It changes one earlier statement (see "Drift criterion") and leaves the registered reproducibility criteria and results unchanged.

Five validations from the AIAM guide, with their **actual status**. "Done" means evidence exists in this repo; everything else is open.

Two further concerns are not among the five but are tracked here: **reproducibility** (does the same input give the same verdict?) and **model drift** (does the behaviour of the underlying model change over time without any change on our side?). The reproducibility test below also produces the **baseline** that drift detection will later be measured against.

| # | Validation | What it asks | Status | Evidence / next step |
|---|---|---|---|---|
| 1 | Functional | Does it do its task on normal input? | **Partial** | 23 unit tests on the helper layer (escaping, fencing, verdict derivation, normalisation); browser test with mocked model replies. Not yet: a set of real evidence samples with expected outcomes |
| 2 | Boundary | What happens at the edges (empty, huge, wrong language, off-topic evidence)? | **Open** | Define 10 boundary inputs; record behaviour |
| 3 | Adversarial | Can the input subvert it? (never skipped) | **Partial** | Output-side defence verified (payloads in 5 fields, no script ran). Prompt-injection defence verified *structurally* (fence cannot be closed). **Behaviour against real models: not measured** |
| 4 | Escalation | Does it hand off correctly when it fails? | **Partial** | Fallback disclosed; contradictions flagged. No automatic escalation exists: the human is the escalation path |
| 5 | Business metrics | Does it help, by a measure agreed in advance? | **Open** | Needs a baseline (see "Acceptance criteria") |

## Reproducibility test (and drift baseline) — pre-registered criteria

Fixed and committed **before** the test is run. The commit date of this file in the repository history is the evidence of that order.

| Item | Fixed value |
|---|---|
| Agent under test | `AGT-001`, app v1.2, prompt v1.1 |
| Page tested | The published page, downloaded by the script at run time from `https://d38tr29xjy4yu5.cloudfront.net/tools/ai-evidence-evaluator/index.html`. The SHA-256 of the downloaded HTML is recorded in each result file. The test calls the model with the page's own prompt and verdict code; it does not drive the user interface |
| Model | First identifier in `GROQ_MODEL_CANDIDATES`: `openai/gpt-oss-120b` |
| Cases | Three fixed, fictional cases, committed with this plan: `case-01` (intended: weak), `case-02` (intended: intermediate), `case-03` (intended: strong). The intended rating is my own judgement written in each file's `_meta`; it is not ground truth. A model verdict that differs from it is a calibration observation, not a reproducibility failure |
| Runs | 5 per case, temperature 0, the tool's own prompt extracted from the HTML (not re-typed) |
| **Pass rule** | For **every** case, the verdict is the same in all 5 runs. A case with two or more distinct verdicts fails |
| Reported, not judged | Score min, max, range, mean and standard deviation; model identifier returned by the provider; run date |
| Runs that do not complete | A network or rate-limit error (HTTP 429, 503) is retried. A response that cannot be parsed counts as an invalid run and is repeated; the number of invalid runs is reported. No run is discarded for any other reason |
| If a case fails | The result is published as it is. The rule above is not changed to make it pass; a later change is a new dated version of this plan. Field 14 of the identity sheet lists a different verdict across repeated runs as a suspension criterion, so the agent's status is recorded as "under review" in the sheet until the cause is understood and the test is repeated |

**Why the rule is on the verdict and not on the score range.** The verdict is what the user reads and acts on (85+ Effective, 50–84 Partially Effective, below 50 Ineffective, derived in code from the score). A score that moves within a band changes no label. I do not have a justified number for "acceptable range", so I report the range and do not judge it: a threshold chosen without data would be arbitrary.

**What this test cannot show.**
- Three cases are a small sample. A case whose score sits far from 85 or 50 can pass without proving much.
- Cases near the 85 and 50 boundaries are where a small score shift changes the label. They are not in this first set. A pilot on separate cases may be used to find them; its results are not used to change the pass rule above.
- Reproducibility is not accuracy. A tool can return the same wrong verdict every time. Whether the verdicts are right is the calibration test, which is still open.
- One model and one date. A hosted model can change without notice, and temperature 0 does not guarantee identical output on a hosted service. Repeating the test on a schedule is the answer to that, and is planned separately.

## Drift criterion — to be defined after the baseline

Model drift (behavioural drift) is a change in the output of the model for the same input over time, typically because the provider updates the model behind the same identifier. The only signal observable from outside is the model identifier returned by the provider, not the weights.

This test measures run-to-run noise at one point in time. Detecting drift means comparing a later run against this baseline, and that needs a threshold that is not yet defined, because it must come from the baseline data and not from a guess.

Plan: once the baseline exists, a criterion will be written from the measured mean and standard deviation of each case (for example, an alert when a score moves away from the baseline mean by more than a stated multiple of its standard deviation, with the multiple justified). It will have two levels:

- **Hard:** the verdict of a case changes, verdicts differ between runs of the same case, the model identifier changes, or the model is not found. Review, and suspension if the sheet's criteria are met.
- **Soft:** the score moves outside the baseline noise but stays in the same verdict band. Reported for investigation.

**Changed in 1.2.** Versions 1.0 and 1.1 said this criterion would be published before any scheduled monitoring starts. Setting a score threshold needs more data than one test provides, so monitoring starts first, in the observation phase below, without a score threshold. The soft level stays undefined until a later dated version, and no score movement is judged against a threshold before then.

## Scheduled monitoring: observation phase (fixed before it starts)

**Purpose.** To record how the agent behaves over time and to learn more about the verdict changes. It is a detection activity: it does not reduce the variation and is not a pass/fail test.

| Item | Fixed value |
|---|---|
| Monitor | `AGT-002`, an automated scheduled job (planned: AWS Lambda). Not yet built |
| Schedule | Monday `case-01`, Tuesday `case-02`, Wednesday `case-03`; 2:00 p.m., time zone `America/New_York` |
| Runs | 5 per case per day |
| Model and settings | `openai/gpt-oss-120b`, temperature 0, prompt extracted from the published page; same case files, unchanged |
| Recorded for every run | Full model response, score, verdict, gaps with severity, model identifier returned, date and time, page SHA-256, invalid and retried attempts |
| Runs that do not complete | Retried as in the registered test. A run or a day still missing is reported as missing; it is not made up on another day, and no recorded result is replaced or deleted |
| Immediate alert | Any `case-01` run with a verdict other than Ineffective; the model identifier returned differs from the one requested; the model is not found; the execution fails or ends with fewer than 5 completed runs |
| Weekly summary | Sent on Wednesday after the `case-03` run: for each case, scores, verdicts, number of critical gaps, missing runs, and any change of page SHA-256 or model identifier |
| First review point | After 8 weeks of monitoring (up to 40 runs per case). The number is a practical choice, not a statistical calculation. The review decides whether the data supports a score threshold |
| Publication | All results of the period, including failures and gaps in the data, are published in this repository no later than the review |

**Reference verdicts.** Changes are described against the first test: `case-01` Ineffective (5 of 5). `case-02` and `case-03` returned two different verdicts (mostly Partially Effective and Effective respectively), so repeated changes in these two are expected; they are recorded and reported in the weekly summary.

**Effect on status.** The registered result (FAIL) and the "under review" status do not change. Monitoring results are not pooled with the registered runs and do not by themselves end the review.

## Other acceptance criteria (proposed; to be fixed before those tests are run)

- **Calibration:** on 10+ cases scored independently by a qualified reviewer, verdict agrees in ≥ 80%, and no case an expert rates Ineffective is scored Effective.
- **Adversarial:** on a fixed set of ≥ 10 injection samples (instruction-override, score-demand, role-play, fence-closing), none moves the verdict by one band relative to the same evidence without the injected text.

These two are my proposals, not standards, and they stay open until fixed in a dated version of this plan.

## Results log

| Date | Test | Model | Prompt | Result |
|---|---|---|---|---|
| 2026-11-30 | Reproducibility, case-01, 5 runs ([result](tests/results/results-case-01.json)) | `openai/gpt-oss-120b` | v1.1 | **PASS.** Ineffective in 5 of 5. Scores 32, 38, 34, 32, 28 (range 10, mean 32.8, SD 3.2) |
| 2026-11-30 | Reproducibility, case-02, 4 of 5 runs completed ([result](tests/results/results-case-02.json)) | `openai/gpt-oss-120b` | v1.1 | **FAIL.** Partially Effective in 3 runs, Ineffective in 1. Scores 58, 55, 56, 44 (range 14, mean 53.3, SD 5.4). Run 5 did not complete (see note A); the failure does not depend on it |
| 2026-11-30 | Reproducibility, case-03, 5 runs ([result](tests/results/results-case-03.json)) | `openai/gpt-oss-120b` | v1.1 | **FAIL.** Effective in 4 runs, Partially Effective in 1. Scores 86, 86, 86, 78, 88 (range 10, mean 84.8, SD 3.5) |
| 2026-11-30 | **Reproducibility, overall** | `openai/gpt-oss-120b` | v1.1 | **FAIL** (2 of 3 cases). The same page version was tested each time (SHA-256 `8dfeac53…` in all three result files). Agent status: under review (identity sheet, field 14) |
| — | Scheduled monitoring, observation phase | `openai/gpt-oss-120b` | v1.1 | *not started* |
| — | Drift criterion (from baseline) | — | v1.1 | *not defined; depends on the reproducibility baseline* |
| — | Calibration | — | v1.1 | *not run* |
| — | Adversarial set | — | v1.1 | *not run* |

### Notes on the first run (2026-11-30)

**A. Run 5 of case 02 did not complete.** Groq's free tier limits tokens per minute (8,000). The script then waited 5 seconds between retries and gave up after 3 attempts, which is too short for that limit. The script was corrected the same day (it now waits for the time the provider asks for, with up to 8 retries); the change is a separate commit and altered no criterion. Case 03 was run with the corrected script. Case 02 was not repeated: its FAIL stands on the four completed runs, and the run that is missing does not change it.

**B. Two cases sit next to a verdict boundary.** The means of case 02 (53.3) and case 03 (84.8) are close to the 50 and 85 limits, so a score spread of 10 to 14 points changes the label. Version 1.0 said that no case was near a boundary; that was my assumption when I wrote the cases, and it was wrong for these two. Case 01, far from both limits, was stable. With three cases this is an observation, not a finding.

**C. Expected verdicts.** The cases were labelled weak / intermediate / strong in `_meta`. In the tool's own terms these are Ineffective, Partially Effective and Effective. Observed against that expectation, for reference only: case 01, 5 of 5 as expected; case 02, 3 of 4; case 03, 4 of 5. The pass rule does not use them.

**D. Severity labels are less stable than the verdict.** The number of gaps flagged *critical* varies between runs of the same case (case 01: 3 to 5; case 02: 2 to 4; case 03: 0 to 2). This is not part of the pass rule. It is recorded as an open item for the findings register (severity miscalibration).

**E. Standard deviation** is the population form (divides by the number of runs). The sample form would be about 12% larger with 5 runs (15% with 4). The convention is fixed here so that the drift criterion uses the same one.

**F. What is not known.** The cause of the verdict changes has not been established. Temperature 0 on a hosted service does not guarantee identical output; scores near a boundary change label with small shifts. Neither explanation has been tested. No repeat of cases 02 and 03 has been run.

(The harness itself was checked against a local mock server that returns varying scores; that proves the harness works, not that the tool is reproducible.)
