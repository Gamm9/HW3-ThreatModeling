# ACME attack graph and path-based baseline risk (Task 4, version 5.1)

**Status.** Parametric baseline: the topology comes from the Task 1-3 files and the effects of the CVEs from Stefano's
`cve_kb.json`; the step durations come from one explicit model (section 3). Nothing here is an observed incident rate.

Run (from this folder, no network): `python3 script/acme_ag.py && python3 script/acme_ag_report.py && python3 -m pytest -q`
(expected: 42 tests = 29 retained + 13 new).

## 0. What changed in 5.1 (after Elena's three checks)

1. **Privilege follows the CVE effect, not the service account.** A CVE step now gives the privilege stated by its effect in
   `data/cve_effects_kb.json` (copy of Stefano's `data/knowledge/cve_kb.json`: effects rce, backdoor, remote_privilege, lpe).
   Targets changed for EternalBlue (H07), BlueKeep (H08), PrintNightmare (H10) and SambaCry (H14): root instead of user.
2. **Conditional steps are explicit.** CVE-2021-41773 (H01, needs CGI), CVE-2021-26855 (H03, needs the companion flaw CVE-2021-27065)
   and CVE-2019-11510 (H04, needs an admin session or a crackable hash) are edges with `status = conditional` and the condition text.
   Two policies: **with_conditional** (reference, upper bound) and **supported_only** (conditional edges disabled, lower bound).
   Extra network needs from the dictionary are checked against the reference reachability: CVE-2011-2523 (inbound 6200/tcp) and
   CVE-2021-44228 (outbound callback) have no firewall path under default deny, so they have no edge.
3. **Exclusion by effect, not by I:N.** CVE-2018-15473 (user_enum) and CVE-2021-43798 (file_read) are excluded because the dictionary
   gives them no privilege-gaining effect; the CVSS I:N flag is no longer a criterion.

Effect on the numbers: the six reference values of the baseline (section 2) and the path counts are **unchanged**; the graph is 38 states /
108 edges (was 37 / 111). Under supported_only the three S1 pairs become unreachable (risk 0) because every Internet entry point is conditional
or blocked; the S2 pairs are unchanged. In `mitigation_edge_map.json` only M04 changes (its vsftpd edge is gone, so it disables no edge).

## 1. Model

* **State** = (host, privilege) with privilege in {user, root}, plus `INTERNET`. 38 states, 108 edges (73 exploit of which 52 supported and
  21 conditional, 6 misconfiguration, 7 local escalation, 8 trust, 14 implicit root->user); 27 states reachable (22 under supported_only).
* **Scenarios**: S1 `INTERNET`; S2 `H10:user`. **Goals** (impact 5): G1 `H20:root`; G2 `H13:root`; G3 `H21:user` or `H21:root`.
* **Network step**: attacker holds `src:user` (or is `INTERNET`; a CVE whose dictionary entry needs a domain or local user cannot start from
  `INTERNET`), the reference policy (A2, A1) allows the source to reach an exposed service with the CVE, the CVE has a gaining effect and its
  extra network needs are met. Postcondition: the host at the privilege given by the CVE effect.
* **Local step**: `h:user -> h:root` for CVEs with effect `lpe` (also PrintNightmare used locally on H10).
* **Trust step** (T1-T9): required privilege on the source, a network channel (T7, T8 usable from corp-lan; T4 has none and is dormant).
* **Implicit step** `SUB:h` (root -> user, 0 h) is not an attacker action.
* **Paths**: state-simple, first arrival at a goal ends the path, parallel edges distinct; complete search (cutoff = states - 1), exact
  agreement with a minimum-MTAO (Dijkstra) computation.
* Every edge has provenance (`attack_edges.csv`: rule, CVE / MC / trust, vector, time basis, status, condition).

## 2. Baseline for Task 5 (`baseline_risk.csv`, `baseline_risk_supported_only.csv`)

R = L x I, L = 1 - exp(-H/MTAO), I = 5; target risk = maximum over enumerated paths (= minimum-MTAO path).

| Scenario | Goal | Paths | min MTAO (h) | L (24 h) | **R (24 h)** reference | R (24 h) supported_only | R (720 h) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| S1 | G1 | 292 | 51.66 | 0.3716 | **1.8579** | 0 (unreachable) | 5.0000 |
| S1 | G2 | 19 | 16.00 | 0.7769 | **3.8843** | 0 (unreachable) | 5.0000 |
| S1 | G3 | 17 | 48.90 | 0.3878 | **1.9392** | 0 (unreachable) | 5.0000 |
| S2 | G1 | 185 | 48.63 | 0.3895 | **1.9476** | 1.9476 | 5.0000 |
| S2 | G2 | 18 | 8.00 | 0.9502 | **4.7511** | 4.7511 | 5.0000 |
| S2 | G3 | 15 | 35.94 | 0.4872 | **2.4360** | 2.4360 | 5.0000 |

Use the reference policy as the main baseline and run supported_only as the lower bound: a missing condition in network.json does not show
that it is absent, but the evidence for S1 is only conditional. Unreachable means no path in the model, not zero business risk.

## 3. Assumptions

Confirmed by Elena: horizon 24 h, T_REF = 8 h, impact 5 for every goal, target risk = maximum path risk, A1 active and default deny.
Still to confirm: (1) step time t = T_REF x 3.887 / E with E the CVSS 3.1 exploitability sub-score; MC2 as AV:N/AC:H/PR:N/UI:N (14 h), trust steps
as AV:N/AC:L/PR:L/UI:N (10.97 h); (2) CVE effects and privileges as in Stefano's dictionary; (3) CVE-2012-2122 has no CVSS 3.1 vector: effect auth bypass
giving user (dictionary), time from the NVD CVSS v2 record AV:N/AC:H (14 h, `data/cve_2012_2122_nvd_v2.json`); (4) MC1 is on no path (no firewall path to H12:80),
so M16 has no effect; (5) no foothold can be gained on H02, H05, H06, H09, H11, H12, H19, H22, H23, H24, H25 and H27.
The ranking S2/G2 > S1/G2 > S2/G3 > S2/G1 > S1/G3 > S1/G1 holds for T_REF = 4, 8, 16 and 24 h (`sensitivity.csv`); the last three are near-ties.

## 4. Interface for Task 5

* `script/acme_ag.py: evaluate(model, scenario, goal, *, disabled=(), time_factor=1.0, horizon=24.0, cutoff=None, max_paths=100000, exclude_conditional=False)`;
  same contract as `AG.evaluate` plus `exact_target_risk`. `exclude_conditional=True` is the supported_only policy, equivalent to adding
  `conditional_edge_ids.json` (21 ids) to `disabled`.
* `acme_model.json` (every edge has `status` and `condition`), `mitigation_edge_map.json` (M04, M16, M18 map to no edge; M14 = time factor 2).
  Combine mitigations by uniting the edge sets and multiplying the factors; keep model, policy, horizon and T_REF identical before and after.
* `baseline_risk*.csv` have a final column `policy`; unreachable pairs have `target_risk = 0.0` and an empty `min_MTAO_h`.

## 5. Files (`output/acme_ag/`)

`acme_model.json`, `attack_edges.csv`, `attack_graph.graphml`, `attack_paths.csv` and `attack_paths_supported_only.csv`, `baseline_risk.csv`,
`baseline_risk_supported_only.csv`, `conditional_edge_ids.json`, `sensitivity.csv`, `mitigation_edge_map.json`, `risk_config.json`, `top3_24h.json`, figures.

## 6. Consistency with the colleagues' deliverables

Inputs are byte-identical (SHA-256) to the colleagues' files (Stefano: `system_model.json`, `reachability.csv`, `reachable_services.csv`, `security_goals.json`,
`threat_table.json`, `stride_summary.json`; Rageny: `cve_enriched.json`, `mapping_table.csv`, `mapping_coverage.csv`, `library_versions.json`). The conditional edges match
the conditional P-E1 threats of `threat_table.json` (H01, H03, H04) and every other CVE step is supported there; T4, T7, T8 follow Stefano's report.
