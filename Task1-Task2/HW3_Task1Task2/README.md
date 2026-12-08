# HW3 - Automated Threat Modeling (Security Governance, Sapienza, A.Y. 2026-27)

Group: Elena, Rebecca, Rageny, Stefano. Input: `data/network.json` (ACME Retail Ltd, 27 hosts, 6 zones + Internet).

| Task | Script | Owner | Main outputs |
|---|---|---|---|
| 1 System model | `script/LOADER.py`, `script/DFD.py` | Stefano | `system_model.json/.graphml`, `reachability*.csv`, `security_goals.json`, `dfd_level0.png`, `dfd_level1.png` |
| 2 Threat elicitation | `script/STRIDE.py` | Stefano | `threat_table.csv/.json`, `top_threats_shortlist.csv` |
| 3 Attack libraries | `script/MAPPER.py` | Rageny | *to be added* |
| 4 Attack graph and risk | `script/AG.py` | Rebecca | *to be added* |
| 5 Mitigation selection | `script/MITIGATE.py` | Elena | *to be added* |

## Setup

```bash
python -m pip install -r requirements.txt      # networkx, matplotlib, pytest
# Graphviz is needed only for output/connectivity_graph.png:
#   Debian/Ubuntu: sudo apt install graphviz   macOS: brew install graphviz   Windows: winget install graphviz
```

Python 3.10 or newer. Tested with Python 3.13, NetworkX 3.7, matplotlib 3.11, pytest 9.1, Graphviz 2.43.

## Run Tasks 1 and 2

```bash
python script/LOADER.py          # validate network.json, build model, reachability, goals
python script/DFD.py             # DFD Level 1, firewall rule graph, reachability matrix (PNG)
python script/STRIDE.py          # threat table, coverage, exclusions, top-5 shortlist
python -m pytest -v test/        # 47 sanity tests (loader + STRIDE)
```

Or simply `make all`. Every script accepts `--input`, `--assumptions`, `--strict`, `--intra-zone {deny,allow}` and `--out`.

Sensitivity variants (same scripts, different policy):

```bash
python script/LOADER.py --strict --out output/variants/strict             # no inferred services (A1 off)
python script/STRIDE.py --strict --out output/variants/strict
python script/LOADER.py --intra-zone allow --out output/variants/flat_zones   # zones not segmented inside
python script/STRIDE.py --intra-zone allow --out output/variants/flat_zones
```

Invalid input stops the run with exit code 2 and a message such as
`[references] Firewall rule FW01: destination host 'H99' not found`.

## Repository layout

```
data/network.json                 original input, never modified (sha256 036fef52...)
data/assumptions.json             versioned assumption overlay A1-A10 (applied in memory by LOADER)
data/security_goals_rationale.json  justification of G1-G3 and proposed goals P1-P5
data/knowledge/                   CVE effects, misconfigurations, asset sensitivity, protocols (used by STRIDE)
script/                           LOADER, DFD, STRIDE (+ MAPPER, AG, MITIGATE from the group)
test/                             pytest sanity checks
output/                           all generated artefacts (variants/ for strict and flat-zone runs)
```

## Model version and changes to network.json

`network.json` is never edited. LOADER applies `data/assumptions.json` and stamps every output with
`model_version`, e.g. `network.json v1.0 + assumptions v1.0 (A1 applied)`.

| Id | Assumption | Why |
|---|---|---|
| A1 | SSH (22/tcp) added to H20, H21, H22 | F5-F7 (SSH), T2, T3 and FW18/FW25 all need it; only the services list omits it |
| A2 | Default deny, intra-zone included; rules one-way; replies not modelled | the JSON is an allow-list and contains an explicit intra-zone rule (FW19) |
| A3 | ext-* entities and `INTERNET` live in zone internet | they appear only in data flows |
| A4 | Port 0 = local service, never network-reachable | dataset convention |
| A5 | Trust relations without `requires` need user on source | T1-T5 |
| A6 | Flow direction = connection initiation (F5-F7: H18 pulls backups) | consistent with FW18 |
| A7 | Firewall rules numbered FW01-FW28 in file order | no ids in the JSON |
| A8 | Protocol -> service and trust type -> channel tables | needed to check flows and trusts |
| A9 | Application forwarding (H06 -> H15, H01 -> H17) is not network reachability | written as a hypothesis in threats |
| A10 | One DFD process per host, one data store per (host, asset) | readable Level 1 |

All 35 inconsistencies and remarks found in the input are listed in `output/validation_report.txt`.

## Output contracts (for Tasks 3-5)

Integration notes for the attack graph (in Italian, internal): `docs/HANDOFF_Task4_AG.md`.

**`output/system_model.json`** - `zones[]` (trusted, trust_rank, hosts), `hosts[]` (services with
`service_id = host:name`, `scope` network/local, `inferred`, `cves`; `vulnerabilities`; `misconfigurations`;
`accounts`; `data_assets` with `store_id`), `firewall_rules[]` (`rule_id`, expanded sources/destinations),
`trust_relations[]` (requires_privilege, channel_services, direct_path, channel_reachable_from),
`data_flows[]` (port, service_id, boundary, permitted), `attacker_scenarios[]` (entry_nodes), `goals[]`,
`mitigations[]`, `model_changes[]`, `findings[]`, `counts`.

**`output/reachability.csv`** - one row per (source, destination, port), one hop, no transitivity:
`src_host, src_zone, dst_host, dst_zone, port, allowed, service_id, service_exposed, service_inferred, rule_ids, basis, note`.
`INTERNET` is the external source; rows with `dst_host = INTERNET` are egress.
**`output/reachable_services.csv`** - only `service_exposed = true` rows, with product, version, CVEs and
misconfigurations: the attack surface to feed the attack graph. **`output/reachability_matrix.csv`** - pivot
(cells = allowed ports).

**`output/security_goals.json`** - official goals G1-G3 (host, privilege, property, rationale) used by AG,
and proposed goals P1-P5 (not used unless the group agrees).

**`output/threat_table.csv`** - one row per threat. `threat_id` is stable and deterministic:
`TH-<host>-<STRIDE>-<evidence>` for processes, `TH-DS-<host>.<asset>-<STRIDE>`, `TH-DF-<flow>-<STRIDE>`,
`TH-EE-<entity>-<STRIDE>`. Columns: element, STRIDE category, violated property, description,
`trust_boundary_crossed` (`none` if none), source, destination, evidence, status
(`supported` / `conditional` / `hypothetical` + `condition`), rule, criticality, `goal_link`,
`candidate_mitigations` (JSON mitigation ids touching the evidence), triage class, `root_cause`.

## Tests

`test/test_loader.py` (31 checks) and `test/test_stride.py` (16 checks): original file loaded and unchanged,
malformed JSON and dangling IDs rejected, wildcards expanded, local ports never remote, rules one-way,
permission vs exposure, inconsistencies reported, goals recognisable, threats tied to real elements,
stable IDs, no blanket STRIDE, MC1/MC2 handled without over-claiming, network preconditions checked.
Last run: `output/test_results.txt` (47 passed).

## Use of generative AI

Code, figures and the draft of the Task 1-2 report section were produced with the help of Claude
(Anthropic) and reviewed by the task owner; see the report for the declaration.
