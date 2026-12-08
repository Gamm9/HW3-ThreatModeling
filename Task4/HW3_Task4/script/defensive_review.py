"""Offline governance evidence review; never infers exploit paths or probabilities."""
import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path
try:
    from .validate_inputs import audit, read_json
except ImportError:
    from validate_inputs import audit, read_json

ROOT = Path(__file__).resolve().parents[1]
STATUSES = ('supported', 'conditional', 'hypothetical')


def count_status(rows):
    c = Counter(r['status'] for r in rows)
    if set(c) - set(STATUSES):
        raise ValueError('Unknown STRIDE evidence status')
    return {s: c[s] for s in STATUSES}


def review(root=ROOT):
    root = Path(root)
    check = audit(root)
    if not all(check['checks'].values()):
        raise ValueError('Input consistency audit failed')
    out = root / 'output'
    data = read_json(out / 'threat_table.json')['threats']
    goals = read_json(out / 'security_goals.json')['goals']
    scenarios = read_json(out / 'system_model.json')['attacker_scenarios']
    if len({r['threat_id'] for r in data}) != len(data):
        raise ValueError('Duplicate threat identifiers')
    overall = count_status(data)
    known = {g['id'] for g in goals}
    tags = {r['threat_id']: set(re.findall(r'\bG\d+\b', r['goal_link'])) for r in data}
    if any(v - known for v in tags.values()):
        raise ValueError('Unknown goal in STRIDE linkage')
    records, bounds = [], []
    for g in goals:
        impact = g['criticality']
        if not isinstance(impact, int) or not 1 <= impact <= 5:
            raise ValueError('Invalid impact scale')
        linked = [r for r in data if g['id'] in tags[r['threat_id']]]
        aligned = [r for r in linked if r['violated_property'] == g['property']]
        counts = count_status(linked)
        matching = count_status(aligned)
        priority = 'high_review_priority' if impact >= 4 and matching['supported'] > 0 else 'manual_review_required'
        records.append(dict(goal_id=g['id'], property=g['property'], impact=impact,
                            linked_total=len(linked), **counts,
                            property_aligned_total=len(aligned),
                            **{f'property_aligned_{k}':v for k,v in matching.items()},
                            supported_evidence_fraction=counts['supported']/len(linked) if linked else None,
                            review_priority=priority, risk_status='not_estimated'))
        for s in scenarios:
            bounds.append(dict(scenario_id=s['id'], goal_id=g['id'], impact=impact,
                               path_count=None, MTAO=None, likelihood=None, target_risk=None,
                               mathematical_risk_lower=0, mathematical_risk_upper=impact,
                               status='not_estimated'))
    return dict(model_version=check['model_version'], input_audit_passed=check['passed'],
                threat_status_counts=overall, goals=records, scenario_goal_bounds=bounds,
                missing_cvss=check['missing_cvss'],
                method='Group supplied STRIDE goal tags; counts of unique threat IDs; exact property match subset; qualitative review priority. No path inference or likelihood estimate.',
                priority_rule='High review priority if impact >= 4 and at least one linked, property-aligned supported threat; otherwise manual review. Proposed rubric, not a professor rule.',
                caution='Counts are evidence inventory, not risk, probability or independent events. Multi-goal tags may overlap. Mathematical bounds are not confidence intervals and are not estimates.')


def save_csv(path, rows):
    with path.open('w', encoding='utf-8', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', type=Path, default=ROOT)
    args = p.parse_args()
    result = review(args.root)
    dest = args.root / 'output/defensive_acme'
    dest.mkdir(parents=True, exist_ok=True)
    (dest/'evidence_review.json').write_text(json.dumps(result, indent=2)+'\n', encoding='utf-8')
    save_csv(dest/'goal_evidence_register.csv', result['goals'])
    save_csv(dest/'scenario_goal_risk_status.csv', result['scenario_goal_bounds'])
    print(json.dumps(result, indent=2))

if __name__ == '__main__':
    main()
