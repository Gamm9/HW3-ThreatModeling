"""Synthetic-only handoff example for an abstract risk model; no ACME path generation."""
import argparse
import copy
import json
import math
from pathlib import Path
try:
    from .AG import evaluate, write_csv
except ImportError:
    from AG import evaluate, write_csv

ROOT = Path(__file__).resolve().parents[1]


def compare(model, scenario, goal, *, disabled=(), time_factor=1.0, residual_impact=None,
            horizon=720.0, cutoff=8, max_paths=10000):
    """Compare before/after on the same explicit synthetic graph and limits."""
    disabled = tuple(disabled)
    if set(disabled) - {e['id'] for e in model['edges']}:
        raise ValueError('Unknown abstract edge ID')
    if not math.isfinite(horizon) or horizon <= 0:
        raise ValueError('Positive finite horizon required')
    if not math.isfinite(time_factor) or time_factor < 1:
        raise ValueError('A mitigation time factor must be >= 1')
    new_goal = copy.deepcopy(goal)
    if residual_impact is not None:
        if not math.isfinite(residual_impact) or not 1 <= residual_impact <= goal['impact']:
            raise ValueError('Residual impact must be within [1, original impact]')
        new_goal['impact'] = residual_impact
    limits = dict(horizon=horizon, cutoff=cutoff, max_paths=max_paths)
    before = evaluate(model, scenario, goal, **limits)
    after = evaluate(model, scenario, new_goal, disabled=disabled, time_factor=time_factor, **limits)
    complete = not (before['truncated'] or after['truncated'])
    return {'before':before, 'after':after, 'comparison_complete':complete,
            'risk_reduction':before['target_risk']-after['target_risk'] if complete else None,
            'path_reduction':before['path_count']-after['path_count'] if complete else None}


def experiment(root=ROOT):
    root = Path(root)
    model = json.loads((root/'data/demo_states.json').read_text())
    # These are labels for abstract interventions, not a mapping to ACME controls.
    cases = [('no_change',{}),('remove_abstract_edge',{'disabled':['e4']}),
             ('double_mean_time',{'time_factor':2.0}),('lower_impact',{'residual_impact':2.0})]
    rows = []
    for horizon in (24., 720.):
        for case, opts in cases:
            for s in model['scenarios']:
                for g in model['goals']:
                    r = compare(model,s,g,horizon=horizon,**opts)
                    b,a = r['before'],r['after']
                    rows.append(dict(model='synthetic_demo', case=case, horizon_hours=horizon,
                                     scenario_id=s['id'], goal_id=g['id'], before_paths=b['path_count'],
                                     after_paths=a['path_count'], before_risk=b['target_risk'],
                                     after_risk=a['target_risk'], risk_reduction=r['risk_reduction'],
                                     path_reduction=r['path_reduction'], complete=r['comparison_complete'],
                                     before_status=b['status'], after_status=a['status']))
    return rows


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,default=ROOT)
    args=p.parse_args()
    rows=experiment(args.root)
    out=args.root/'output/demo_mitigation'
    out.mkdir(parents=True,exist_ok=True)
    write_csv(out/'before_after.csv',rows,list(rows[0]))
    print(f'{len(rows)} synthetic comparison rows written; no ACME mitigation result.')

if __name__=='__main__':
    main()
