#!/usr/bin/env python3
"""HW3 Task 5: defensive mitigation simulation. Owner: Elena.
Structural simulation and optional Task 4 v5.1 path-risk recomputation (--risk).
Uses the Task 1 LOADER model and its permission/relation semantics.
"""
from copy import deepcopy
from pathlib import Path
import argparse
import csv
import json
from dataclasses import dataclass
from decimal import Decimal
import LOADER

ROOT = Path(__file__).resolve().parent.parent

@dataclass
class MitigationResult:
    model: LOADER.NetworkModel
    selected: tuple
    cost: int
    time_factor: float
    time_scope: str | None
    detection_only: tuple


def budget_limits(model):
    total = sum(m['cost'] for m in model.mitigations.values())
    return {p: int(Decimal(total)*Decimal(p)/100) for p in (30, 60)}


def apply_mitigations(baseline, selected_ids, budget=None):
    """Apply a subset to an independent copy of the validated baseline.

    Cost catalogue and original source stay intact. Time scaling is returned
    separately for the Task 4 evaluator; no probabilities are invented.
    """
    ids = tuple(sorted(set(selected_ids)))
    unknown = set(ids) - baseline.mitigations.keys()
    if unknown:
        raise ValueError(f'Unknown mitigation IDs: {sorted(unknown)}')
    cost = sum(baseline.mitigations[i]['cost'] for i in ids)
    if budget is not None and (budget < 0 or cost > budget):
        raise ValueError('Mitigation selection exceeds budget')
    model = deepcopy(baseline)
    factor, scope, detection = 1.0, None, []
    for i in ids:
        m = baseline.mitigations[i]
        kind = m['type']
        if kind == 'patch':
            for host, cve in m['targets']:
                h = model.hosts[host]
                h['vulnerabilities'] = [v for v in h['vulnerabilities'] if v['cve'] != cve]
                for service in h['services']:
                    service['cves'] = [v for v in service['cves'] if v != cve]
        elif kind == 'fix_misconfig':
            targets = set(m['targets'])
            for h in model.hosts.values():
                h['misconfigurations'] = [v for v in h['misconfigurations'] if v['id'] not in targets]
                for service in h['services']:
                    service['misconfigurations'] = [v for v in service['misconfigurations'] if v not in targets]
        elif kind == 'remove_trust':
            for tid in m['trusts']:
                model.trusts.pop(tid, None)
        elif kind == 'block_flow':
            # LOADER deny rules override any allow, including intra-zone defaults.
            for j, (src, dst, port) in enumerate(m['flows'], 1):
                sz = model.zone_of(src) if src in model.hosts else src
                dz = model.zone_of(dst) if dst in model.hosts else dst
                model.rules.append({'rule_id': f'{i}-DENY-{j:02d}', 'src_zone': sz,
                    'src_host': src if src in model.hosts else '*', 'dst_zone': dz,
                    'dst_host': dst if dst in model.hosts else '*', 'ports': [port], 'action': 'deny'})
        elif kind == 'scale_time':
            if scope is not None and scope != m['scope']:
                raise ValueError('Mixed time scopes require an explicit evaluator')
            factor *= m['factor']; scope = m['scope']
        elif kind == 'detect_only':
            detection.append(i)
        else:
            raise ValueError(f'Unsupported mitigation type: {kind}')
    LOADER._compute_permissions(model)
    LOADER._enrich_relations(model)
    model.graph = LOADER.build_graph(model)
    # Findings produced by Task 1 describe the original baseline, not this variant.
    model.findings = [] if ids else model.findings
    if ids:
        model.changes.append({'type': 'mitigation_overlay', 'selected_ids': list(ids),
                              'cost': cost, 'time_factor': factor, 'time_scope': scope,
                              'detect_only': detection})
    return MitigationResult(model, ids, cost, factor, scope, tuple(detection))


def summarize(baseline, result):
    a, b = baseline, result.model
    cv = lambda m: {(h['id'], v['cve']) for h in m.hosts.values() for v in h['vulnerabilities']}
    mc = lambda m: {v['id'] for h in m.hosts.values() for v in h['misconfigurations']}
    expos = lambda m: {(r['src_host'], r['service_id']) for r in LOADER.exposed_service_rows(m)}
    return {'selected': ';'.join(result.selected), 'cost_eur': result.cost,
            'removed_host_cve_pairs': len(cv(a)-cv(b)), 'removed_permissions': len(set(a.permissions)-set(b.permissions)),
            'removed_exposed_service_pairs': len(expos(a)-expos(b)), 'removed_trusts': len(set(a.trusts)-set(b.trusts)),
            'fixed_misconfigurations': len(mc(a)-mc(b)), 'time_factor': result.time_factor,
            'time_scope': result.time_scope or '', 'detect_only': ';'.join(result.detection_only),
            'risk_status': 'not_estimated'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--select', nargs='*', default=[])
    p.add_argument('--budget', type=int)
    p.add_argument('--risk', action='store_true', help='Recompute baseline and residual risk using Task 4 v5.1')
    p.add_argument('--policy', choices=['with_conditional','supported_only'], default='with_conditional')
    p.add_argument('--catalogue', action='store_true', help='Evaluate structural effect of each control separately')
    p.add_argument('--out', type=Path, default=ROOT/'output'/'task5_preliminary')
    args = p.parse_args()
    if args.catalogue and args.risk:
        p.error('--risk requires a selected subset, not --catalogue')
    baseline = LOADER.build_model()
    args.out.mkdir(parents=True, exist_ok=True)
    if args.catalogue:
        rows = [summarize(baseline, apply_mitigations(baseline,[mid])) for mid in sorted(baseline.mitigations)]
        with (args.out/'mitigation_effects.csv').open('w', newline='') as f:
            w=csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    else:
        r = apply_mitigations(baseline, args.select, args.budget)
        data = LOADER.model_to_dict(r.model)
        data['mitigation_simulation'] = summarize(baseline, r)
        data['baseline_model_version'] = baseline.model_version
        data['model_version'] = baseline.model_version + ' + mitigation overlay ' + (','.join(r.selected) or 'none')
        data['findings_scope'] = 'baseline only; omitted for changed model'
        data['risk_status'] = 'not_estimated'
        (args.out/'mitigated_system_model.json').write_text(json.dumps(data, indent=2), encoding='utf-8')
        for name, rows in [('reachability.csv', LOADER.reachability_rows(r.model)), ('reachable_services.csv', LOADER.exposed_service_rows(r.model))]:
            if rows:
                with (args.out/name).open('w', newline='') as f:
                    w=csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    if args.risk:
        from task5_integrated import Assessment
        assessment=Assessment()
        assessment.structural_verify(r.selected)
        after=assessment.verify(r.selected,args.policy)
        rows=[]
        for (scenario,goal), value in after.items():
            before=assessment.baselines[args.policy][scenario,goal]
            rows.append(dict(policy=args.policy,scenario=scenario,goal=goal,baseline_risk=before['target_risk'],residual_risk=value['target_risk'],paths_before=before['path_count'],paths_after=value['path_count'],status=value['status'],cost_eur=r.cost))
        with (args.out/'risk_comparison.csv').open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
        data['risk_status']='estimated_in_task4_model'
        data['mitigation_simulation']['risk_status']='estimated_in_task4_model'
        data['risk_policy']=args.policy
        (args.out/'mitigated_system_model.json').write_text(json.dumps(data,indent=2),encoding='utf-8')
        print('Risk recomputed under', args.policy, '| aggregate:', assessment.objective(after))
    else:
        print('Budgets:', budget_limits(baseline), '| risk_status: not_estimated')

if __name__ == '__main__':
    main()
