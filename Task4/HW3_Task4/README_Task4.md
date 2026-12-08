# HW3 Task 4 – version 4: defensive evidence review and synthetic risk model

**Scope:** This package is a working, tested partial Task 4 contribution. It reads the supplied ACME Task 1–3 outputs, checks their internal consistency and produces a defensive evidence register for the three official goals. It independently evaluates a five-state synthetic example and tests an abstract mitigation interface. It does not derive actual CVE-based exploit sequences, assert ACME goal reachability, estimate ACME path-based baseline risk or implement Elena's real MITIGATE.py. Never treat the synthetic outputs as ACME results.

## Run on your Mac

The existing Python 3.12.4 / NetworkX 3.2.1 / Matplotlib 3.8.4 / pytest 8.4.2 environment already satisfies the requirements. No new environment or installation is required on that Mac. Extract the ZIP on Desktop; open Terminal in the extracted folder.

```sh
cd ~/Desktop/rebecca_task4_v5_group
python3 -m pytest -q
python3 script/validate_inputs.py
python3 script/defensive_review.py
python3 script/AG.py --horizon 24 --out output/demo_ag
python3 script/AG.py --horizon 720 --out output/demo_ag_30d
python3 script/mitigation_demo.py
```

Run the commands separately. Expected test count for the full v4 suite: 29. The original model and Task 1–3 data are unchanged. The included v3 test log was generated on Linux; the previous v2 Mac run passed 11 tests. Rerun v3 on Mac to verify it there. Outputs are reproducible apart from execution times, platform-specific rendering and floating-point rounding. No network activity is needed. On another machine use the versions in `requirements.txt` or compatible higher versions in an isolated environment if practical.

## Outputs and interpretation

| File or directory | Meaning |
| --- | --- |
| output/input_audit.json | 14 consistency checks; source hash, associations, exposure rows, goals, model version, counts and policy |
| output/defensive_acme/evidence_review.json | ACME evidence summary, status counts, review rubric and limitations |
| output/defensive_acme/goal_evidence_register.csv | Unique threats already linked to each official goal by Task 2; counts by evidence status and property-aligned subset |
| output/defensive_acme/scenario_goal_risk_status.csv | Six official scenario/goal pairs with impact and mathematical score bounds, not a path-risk estimate; blank fields denote unknown |
| output/demo_ag/ | Synthetic GraphML, edge JSON, path CSV, risk CSV, risk configuration and highlighted image at 24 h |
| output/demo_ag_30d/ | Equivalent synthetic outputs at proposed 720 h (30 days) |
| output/demo_mitigation/before_after.csv | 48 synthetic comparisons; two horizons × four interventions × six pairs |
| output/task4_test_results.txt | Actual v3 test execution log |
| output/library_versions.json | Task 3 supplied provenance and pinned catalogue versions |

## Method

The defensive review uses STRIDE's pre-existing goal tags, deduplicated by threat ID for each goal, and exact matching of the violated property. A criticality of at least four and at least one linked, property-aligned supported record triggers high review priority. This is a proposed governance rubric, not the lecturer's requirement or a probability. A threat may be linked to more than one goal. Supported status is relative to the upstream model, not proof of exploitation. All three official impacts are five. A path risk between zero and five is mathematically possible under the proposed scale, but no point estimate, MTAO or path count is available for ACME. Blank values are not zero. No proposed P-goals are silently added. Assumptions A1–A10 are inherited as a reference baseline and still require group agreement where applicable.

The synthetic MultiDiGraph contains explicitly declared states, directional parallel edges and positive mean durations. The search stops at the first qualifying target, avoids revisiting states, distinguishes parallel edges, and uses limits of eight transitions and 10,000 paths per pair. Risk uses MTAO (sum of hours), L = 1 - exp(-H/MTAO), and R = L × impact. Target risk is maximum modeled path risk. No path and no truncation yields zero only within the model; incomplete searches are flagged. The 24-hour example reproduces the previous results; 720 hours is a proposed sensitivity setting, not a confirmed course requirement. No CVSS is interpreted as probability. The separate access-policy example demonstrates role thresholds and retention in fictional documents; it is not an ACME privilege model.

## Handoff to Elena (abstract interface only)

- `script.AG.evaluate(model, scenario, goal, *, disabled=(), time_factor=1.0, horizon=24.0, cutoff=8, max_paths=10000)` evaluates one explicit synthetic state graph. Hours are the common unit. Return fields: paths, path_count, runtime_seconds, target_risk, truncated, status. Each path includes path_id, ordered edge_ids, final_state, MTAO, likelihood, impact and risk. Path IDs encode rank in that evaluation; use edge IDs to identify the synthetic path across evaluations.
- `script.mitigation_demo.compare(model, scenario, goal, *, disabled=(), time_factor=1.0, residual_impact=None, horizon=720.0, cutoff=8, max_paths=10000)` returns before, after, comparison_complete, risk_reduction and path_reduction. Edge IDs must exist; time factors must be >= 1; residual impact stays within [1, original impact]. Inputs are not mutated. A truncated comparison returns null reductions rather than a misleading number. An unchanged control is a no-op, not an asserted detection benefit.
- For a reproducible comparison, explicitly pass the same horizon and limits rather than rely on differing defaults. Confirm 24 vs 720 h with the group. These interfaces are tested only on the synthetic model; MITIGATE.py was not supplied. ACME evidence priorities are for review, not objective scores for Task 5 budget optimisation. Do not feed unknown risk fields into a numerical optimiser as zeros.

## Verification and outstanding items

The v3 suite has 26 tests: 11 retained tests and 15 additional tests, covering evidence counts, correct property subsets, unknown risk, 720 h sensitivity, no-op control, abstract edge removal, time/impact changes, truncation, invalid controls, experiment dimensions and toy authorization policies. The 14 input audit checks also pass. This does not establish feasibility of multi-step attacks in ACME or actual residual risk. Full ACME attack-graph generation, ACME MTAO/likelihood/path-count/risk, ACME policy sensitivity, integration with the actual MITIGATE.py and the combined group PDF remain outstanding. Use the accompanying report as a documented partial contribution; do not describe the assignment as fully complete.

## Sources and AI use

Course slides `HMW 3.pdf`, pp. 9, 11–12; lecture guide `Homework 3.pdf`, section 6; Rebecca individual guide, pp. 1–4; group guide; original `network.json` v1.0; Stefano Task 1–2 data; Rageny Task 3 data and `library_versions.json`. The report lists versions and methods. Generative AI tools assisted with Python, tests, calculations, interpretation and report drafting; the student must review, understand and disclose the contribution. No exploitation or network probing was performed.

## Version 4: aggregate ACME defensive baseline
Run `python3 script/exposure_baseline.py` from the project directory.
The script creates `output/acme_exposure_baseline/{summary.json,zones.csv,zone_exposure.png}`.
The denominator is the number of exposed service pairs in the supplied baseline snapshot. Counts are not unique vulnerabilities or independent probabilities. The aggregate baseline may be compared with a separately validated post-mitigation snapshot using identical definitions. It is not the attack-graph baseline needed for Task 5; compromise risk is explicitly null. The synthetic demonstration remains separate. No attack graph or real attack-path calculation was added in v4.
Run `python3 -m pytest -q` for the full test suite. The v4 result file records execution in the authoring environment, not on the student's Mac.

## Version 5: ACME attack graph and baseline
Report: `docs/Rebecca_Task4_Report_v5.docx`. Added `script/acme_ag.py`, `script/acme_ag_report.py`, `test/test_acme_ag.py` and `output/acme_ag/`. See `README_ACME_AG.md`. The full suite now has 42 tests.
