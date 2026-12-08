# Group handoff — Task 4, version 4

Status: partial contribution; not a final Task 4 submission.

Included: original v4 Python, inputs, aggregate ACME exposure results, synthetic demonstration, test logs, and the matching Word report. No calculation code was changed in this packaging revision.

The ACME attack graph and path-based baseline are not available. The files under output/demo_ag and output/demo_ag_30d are synthetic examples only. Do not copy their numbers into the ACME baseline or Task 5. The ACME risk status file records unknown values, not zero.

Before final submission, the group must validate the missing ACME model and results in the authorized course setting, reconcile the report with those results, verify Task 5 compatibility, and rerun tests. Do not use the aggregate exposure indicators as a substitute for compromise risk.

The report is in docs/. See README_Task4.md for reproducibility and scope. The 29-test log is from the prior v4 authoring environment; this packaging revision does not constitute a new execution.

## Version 5 (supersedes the "not available" statements above)
The ACME privilege attack graph and the path-based baseline risk are now in `output/acme_ag/`; see `README_ACME_AG.md`.
The baseline is parametric (step-time model and assumptions in section 3 of that file must be confirmed by the group).
The Word report in docs/ (Rebecca_Task4_Report_v5.docx) includes the ACME graph and baseline (Section 7); version 5.1 adds effect-based privileges and conditional steps (README_ACME_AG.md, section 0). The synthetic demo files remain separate.
