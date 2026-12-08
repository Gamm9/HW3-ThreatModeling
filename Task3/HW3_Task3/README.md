# HW3 - Task 3: Mapping to attack libraries

## Run

```bash
python3 -m pip install -r requirements.txt

```
The first run downloads the required sources into `cache/` (the NVD API may introduce a delay between requests). Delete `cache/` to refresh the downloaded sources.

The `--no-nvd-api` option uses the public GitHub mirror of NVD (`fkie-cad/nvd-json-data-feeds`) instead of the NVD API.

Versions, source URLs, retrieval dates and SHA-256 hashes are recorded in `output/library_versions.json`.

## Method

- Explicit mapping chain: NVD CWE → CAPEC related weakness → CAPEC ATT&CK reference → ATT&CK technique and tactic.
- All available many-to-many relationships are retained. Deprecated CAPEC patterns and deprecated ATT&CK techniques are excluded.
- Mapping status is evaluated using the explicit chain only:
  - `complete`: at least one explicit chain reaches an ATT&CK technique.
  - `partial`: a CAPEC pattern is found, but no linked pattern provides a valid ATT&CK cross-reference.
  - `unmapped`: no suitable CAPEC pattern is found, or no specific CWE is available.
- Inferred mapping: `script/analyst_mappings.json` provides a separate analyst-assigned technique for CVEs without a complete explicit chain, and CAPEC-based mappings for misconfigurations MC1 and MC2. Inferred mappings are kept distinguishable from explicit mappings.
- STRIDE classification: for explicit rows, STRIDE categories are derived from CAPEC consequences (Read Data: I; Modify Data: T; Gain Privileges or Bypass Protection on Access Control/Authorization: E; Execute Unauthorized Commands: T,E; availability effects: D; Authentication scope: S; accountability or hiding activity: R). A value is left empty when the selected CAPEC consequence rules do not provide a STRIDE classification.
- For inferred rows, STRIDE categories are assigned manually and documented with a rationale.
- Task 2 traceability: `threat_ids`, `task2_stride` and `threat_status` link mapping rows to the corresponding threats from `input/threat_table.csv`. The association uses the host and the CVE or misconfiguration identifier found in the Task 2 evidence.
- The `stride` field represents the CAPEC-derived or analyst-assigned classification, whereas `task2_stride` preserves the STRIDE classification produced by Task 2. The two fields are kept separate because they originate from different methods.
- The mapping table represents traceable potential attack actions. It does not impose an execution order on those actions; multi-step attack paths are analysed in Task 4.

## Outputs

- `output/mapping_table.csv`: detailed mapping rows, including host, service, weakness, CWE, CAPEC, ATT&CK technique, tactic, STRIDE classification and Task 2 threat references.
- `output/mapping_coverage.csv`: coverage statistics for explicit and inferred mappings, including partial and unmapped CVEs.
- `output/cve_enriched.json`: CVE information retrieved from NVD.
- `output/attack_tactic_heatmap.png`: distribution of mapped ATT&CK techniques across tactics.
- `output/library_versions.json`: source versions, URLs, retrieval dates and SHA-256 hashes.
