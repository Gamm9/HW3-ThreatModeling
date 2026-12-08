#!/usr/bin/env python3
"""Task 5: audit candidate annotations and re-apply Task 2 rules to defensive variants.
Threat-record counts are not probabilities, attack-path counts, or residual-risk scores.
"""
from pathlib import Path
from collections import Counter
import argparse, csv, hashlib, json, re
import LOADER, STRIDE
from MITIGATE import apply_mitigations

ROOT = Path(__file__).resolve().parents[1]
CLASSES = ('unqualified_candidate', 'partial_only', 'detection_only', 'no_candidate')
STATUSES = ('supported', 'conditional', 'hypothetical')


def candidates(text, catalogue):
    result = {}
    for item in filter(None, (v.strip() for v in text.split(';'))):
        match = re.fullmatch(r'(M\d{2})(?: \((partial|detection only)\))?', item)
        if not match or match[1] not in catalogue or match[1] in result:
            raise ValueError(f'Invalid candidate annotation: {item}')
        result[match[1]] = match[2] or 'unqualified'
    return result


def coverage_type(items):
    if 'unqualified' in items.values(): return CLASSES[0]
    if 'partial' in items.values(): return CLASSES[1]
    if 'detection only' in items.values(): return CLASSES[2]
    return CLASSES[3]


def treatment(t):
    """Analyst proposals, not additional selectable controls or accepted risks."""
    h, root, rule = t['host_id'], t['root_cause'], t['rule_id']
    if t['scenario_premise']:
        return ('reduce', 'Scenario S2 is fixed; reduce real phishing exposure with phishing-resistant MFA, endpoint hardening and awareness; retain initial H10 user state in all reference runs.')
    if root == 'flow:F8' or (h == 'H05' and rule == 'EE-S1'):
        return ('avoid', 'Retire plaintext FTP F8 and migrate the partner exchange to authenticated encrypted SFTP; rotate exposed credentials and validate business compatibility. M04 models CVE removal only.')
    if root == 'flow:F2':
        return ('reduce', 'Protect order-requests between H01 and H17 with authenticated TLS, certificate validation and service authentication; test confidentiality and integrity.')
    if root == 'flow:F10':
        return ('reduce', 'Protect metrics between H19 and H27 with authenticated TLS and restrict service identity and network access.')
    if root in ('flow:F3','flow:F4'):
        return ('reduce', 'Verify database transport encryption and peer verification; require TLS for the declared database connection if absent. Do not treat undocumented TLS as confirmed missing.')
    if rule == 'P-S5' or root in ('F3','F4','F5','F7'):
        return ('reduce', 'Verify the credentials actually required by this declared flow; replace shared or stored secrets with scoped identities, vault/rotation and least privilege; reconcile undocumented trust with Task 1.')
    if rule == 'P-R2':
        return ('reduce', f'Verify audit coverage on {h}; design authenticated protected log forwarding to H19 or an approved collector, retention and tamper-resistant storage. IDS alone is insufficient.')
    if rule == 'P-D2':
        return ('reduce', f'Assess availability requirements and existing DoS protections for {h}; apply upstream rate limiting, capacity and recovery controls appropriate to the exposed service.')
    if rule in ('EE-S3','EE-R1'):
        return ('reduce', f'Verify authentication and transaction audit for {t["element_name"]}; use strong authentication and attributable, timestamped records. Detection does not prove non-repudiation.')
    if root in ('T1','T2','T3','T7','T8','T5','T4','T6','T9'):
        specific = {'T1':'Scope backup access from H26 to H18 to dedicated identities.', 'T2':'Restrict H26-to-H20 administrative identity and use short-lived scoped credentials.', 'T3':'Limit H18-to-H21 backup-agent privileges and rotate the agent secret.', 'T7':'Separate H13 domain administration from H14 file administration; restrict privileged credential reuse.', 'T8':'Separate H13 domain administration from H26 management access; use tiered privileged access.', 'T5':'Scope CI runner token and protect its lifecycle.', 'T4':'Scope deploy identity and require approved deployments.', 'T6':'Remove cached domain-admin credentials and enforce tiered administration.', 'T9':'Vault and scope application database credentials.'}[root]
        if h == 'H18' and t['element_type']=='data_store':
            specific += ' Encrypt backups, segregate backup administration, use immutable copies and test recovery.'
        return ('reduce', specific + ' Validate legitimate service continuity and remaining access routes.')
    if h == 'H20' and t['element_type']=='data_store':
        return ('reduce','Restrict database access and rotate secrets, including residual T2; confirm F5 backup identity and encryption; enforce least privilege and protect raw data. Patch alone is not full coverage.')
    if h == 'H21' and t['element_type']=='data_store':
        return ('reduce','Restrict T3 backup-agent privileges and verify F4 application credentials; require least privilege and encrypted financial data. Local escalation patch alone does not remove user-level access.')
    if h == 'H26' and t['element_type']=='data_store':
        return ('reduce','Restrict privileged access and protect SSH keys; assess residual T8 and rotate keys. Fixing MC2 alone does not remove trust-based exposure.')
    if h == 'H14':
        return ('reduce','Patch Samba CVE-2017-7494, constrain share write permissions and separate privileged identities (T7); protect shared documents and test backup recovery.')
    if h == 'H16':
        return ('reduce','Patch GitLab CVE-2021-22205, restrict service exposure and CI/deploy identities; protect source code and deploy keys. M11 only segments corporate sources.')
    if h == 'H18':
        return ('reduce','Patch kernel CVE-2022-0847, segregate backup privileges and protect backups with encryption and immutable copies; test restore.')
    if h == 'H19':
        return ('reduce','Patch Log4j CVE-2021-44228, verify egress restrictions and protect central logs against modification/deletion using independent tamper-resistant storage.')
    if h == 'H26' and 'CVE-2018-15473' in root:
        return ('reduce','Upgrade OpenSSH and restrict management access. M17 changes password authentication, not this CVE.')
    if h == 'H10' and root == 'S2':
        return ('reduce','Limit data accessible to the assumed compromised HR session using least privilege, data access controls, endpoint detection and response and user/session containment; keep S2 as an initial condition. M13 cannot remove the premise.')
    if h == 'H10':
        return ('reduce','Patch Print Spooler CVE-2021-34527 or disable if unnecessary; enforce endpoint hardening and least privilege. M13 restricts VPN reachability, not all origins or S2.')
    if h in ('H23','H24'):
        return ('reduce',f'Patch the declared vulnerable software on {h}, preserve default-deny segmentation and verify whether the service is needed; conditional exposure is not evidence of a successful incident.')
    if 'CVE-' in root or root in ('MC1','MC2'):
        return ('reduce',f'Address {root} using a targeted correction where available, review remaining access vectors on {h}, and validate the correction and service continuity; selection depends on final budget analysis.')
    return ('reduce',f'Review the remaining evidence and condition for {t["threat_id"]}; confirm required access, enforce least privilege and validate the specific {t["violated_property"]} control for {t["element_id"]}.')


def verify_baseline(model, recorded):
    if model.model_version != recorded['model_version']:
        raise ValueError('Task 2 model version mismatch')
    fresh = STRIDE.run(model).threats
    fields = recorded['fields']
    a = {t['threat_id']: {k:t[k] for k in fields} for t in fresh}
    b = {t['threat_id']:t for t in recorded['threats']}
    if len(a)!=len(fresh) or len(b)!=len(recorded['threats']) or a!=b:
        raise ValueError('Task 2 baseline not reproduced; review model and inputs')
    return b


def candidate_rows(base, catalogue):
    rows=[]
    for t in base.values():
        c=candidates(t['candidate_mitigations'],catalogue)
        klass=coverage_type(c)
        action, proposal=treatment(t) if klass != CLASSES[0] else ('', '')
        rows.append({**t, 'coverage_class':klass,'weak_candidate_coverage':klass!=CLASSES[0],
                     'proposed_treatment':action,'proposed_control':proposal})
    return rows


def compare(base, after, selected, catalogue):
    rows=[]
    for tid in sorted(base.keys() | after.keys()):
        b,a=base.get(tid),after.get(tid)
        # Candidate annotations are always taken from the baseline; re-elicited annotations
        # are not a statement of the mitigation's remaining availability or efficacy.
        c=candidates(b['candidate_mitigations'],catalogue) if b else {}
        sel={k:v for k,v in c.items() if k in selected}
        change='new' if b is None else 'not_reelicited' if a is None else 'same_status' if b['status']==a['status'] else 'status_changed'
        act,proposal=treatment(a) if a else ('','')
        t=a or b
        rows.append(dict(threat_id=tid,host_id=t['host_id'],stride=t['stride'],element_id=t['element_id'],
                         baseline_status=b['status'] if b else '',after_status=a['status'] if a else '',change=change,
                         baseline_candidate_mitigations=b['candidate_mitigations'] if b else '',
                         selected_candidate_mitigations='; '.join(k + (' ('+v+')' if v!='unqualified' else '') for k,v in sorted(sel.items())),
                         selected_candidate_class=coverage_type(sel) if b else 'not_applicable',
                         baseline_evidence=b['evidence'] if b else '',after_evidence=a['evidence'] if a else '',
                         after_condition=a['condition'] if a else '',goal_link=t['goal_link'],scenario_premise=t['scenario_premise'],
                         proposed_treatment=act,proposed_control=proposal,risk_status='not_estimated'))
    return rows


def csv_out(path, rows):
    with path.open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument('--all-catalogue', action='store_true',help='Full catalogue sensitivity test, NOT a budget plan')
    g.add_argument('--select',nargs='*',help='Specified subset; not an optimizer')
    p.add_argument('--budget',type=int)
    p.add_argument('--out',type=Path,default=ROOT/'output/task5_coverage')
    args=p.parse_args()
    model=LOADER.build_model(); cat=model.mitigations
    recorded_path=ROOT/'output/threat_table.json'; recorded=json.loads(recorded_path.read_text())
    base=verify_baseline(model,recorded)
    selected=sorted(cat) if args.all_catalogue else args.select
    result=apply_mitigations(model,selected,args.budget)
    after={t['threat_id']:t for t in STRIDE.run(result.model).threats}
    cand=candidate_rows(base,cat); diffs=compare(base,after,set(result.selected),cat)
    args.out.mkdir(parents=True,exist_ok=True)
    csv_out(args.out/'candidate_coverage.csv',cand)
    csv_out(args.out/'coverage_by_status.csv',[{'coverage_class':k,**{s:sum(r['coverage_class']==k and r['status']==s for r in cand) for s in STATUSES},'total':sum(r['coverage_class']==k for r in cand)} for k in CLASSES])
    csv_out(args.out/'weak_coverage_treatments.csv',[r for r in cand if r['weak_candidate_coverage']])
    csv_out(args.out/'threat_comparison.csv',diffs)
    csv_out(args.out/'remaining_threats.csv',[r for r in diffs if r['after_status']])
    sums=Counter((r['baseline_status'] or 'absent',r['after_status'] or 'not_reelicited') for r in diffs)
    csv_out(args.out/'status_transitions.csv',[{'before':b,'after':a,'count':n} for (b,a),n in sorted(sums.items())])
    summary={'model_version':model.model_version,'source_threat_table_sha256':hashlib.sha256(recorded_path.read_bytes()).hexdigest(),
             'source_network_sha256':hashlib.sha256((ROOT/'data/network.json').read_bytes()).hexdigest(),
             'baseline_reproduced':True,'mode':'all_catalogue_sensitivity_not_budget_plan' if args.all_catalogue else 'selected_subset_not_optimized',
             'selected':list(result.selected),'cost_eur':result.cost,'budget_eur':args.budget,
             'baseline_status_counts':dict(Counter(t['status'] for t in base.values())),
             'after_status_counts':dict(Counter(t['status'] for t in after.values())),
             'changes':dict(Counter(r['change'] for r in diffs)),
             'supported_remaining_excluding_scenario_premise':sum(t['status']=='supported' and not t['scenario_premise'] for t in after.values()),
             'risk_status':'not_estimated','limitations':'Task 2 rule re-elicitation only; counts are not path risk, absence is not proof of elimination; M14 and M18 have no modeled STRIDE effect.'}
    (args.out/'coverage_summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary,indent=2))

if __name__=='__main__': main()
