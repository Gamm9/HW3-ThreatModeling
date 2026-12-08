"""Offline risk analysis of an analyst-approved abstract state graph.
No network access, vulnerability execution, or automatic exploit inference.
"""
import argparse
import csv
import json
import math
import time
from pathlib import Path
import networkx as nx


def precondition(state, edge):
    return state == edge['source']


def postcondition(state, edge):
    if not precondition(state, edge):
        raise ValueError('Transition not permitted in this state')
    return edge['target']


def build_graph(model, disabled=(), time_factor=1.0):
    if not math.isfinite(time_factor) or time_factor <= 0:
        raise ValueError('time_factor must be positive and finite')
    g = nx.MultiDiGraph()
    states = model['states']
    if len(set(states)) != len(states):
        raise ValueError('Duplicate states')
    g.add_nodes_from(states)
    seen = set()
    for e in model['edges']:
        key = e['id']
        if key in seen or e['source'] not in g or e['target'] not in g:
            raise ValueError(f'Invalid edge: {key}')
        seen.add(key)
        hours = float(e['hours']) * time_factor
        if not math.isfinite(hours) or hours <= 0:
            raise ValueError(f'Invalid hours: {key}')
        if key not in disabled:
            g.add_edge(e['source'], e['target'], key=key, hours=hours)
    return g


def score(hours, impact, horizon=24.0):
    if not all(math.isfinite(x) for x in (hours, impact, horizon)) or hours < 0 or not 1 <= impact <= 5 or horizon <= 0:
        raise ValueError('Invalid risk parameters')
    likelihood = -math.expm1(-horizon / hours) if hours else 1.0
    return {'MTAO': hours, 'likelihood': likelihood, 'impact': impact, 'risk': likelihood * impact}


def evaluate(model, scenario, goal, *, disabled=(), time_factor=1.0, horizon=24.0, cutoff=8, max_paths=10000):
    start = time.perf_counter()
    if not math.isfinite(horizon) or horizon <= 0:
        raise ValueError('Invalid horizon')
    if cutoff < 0 or max_paths < 1:
        raise ValueError('Invalid limits')
    g = build_graph(model, disabled, time_factor)
    source = scenario['state']
    targets = set(goal['states'])
    if source not in g or not targets <= set(g):
        raise ValueError('Unknown scenario or goal state')
    paths = []
    truncated = False
    stack = [(source, (source,), ())]
    while stack:
        node, visited, edges = stack.pop()
        if node in targets:
            if len(paths) == max_paths:
                truncated = True
                break
            hours = sum(g[u][v][k]['hours'] for u, v, k in edges)
            paths.append({'scenario_id': scenario['id'], 'goal_id': goal['id'], 'edge_ids': [k for u,v,k in edges], 'final_state': node, **score(hours, goal['impact'], horizon)})
            continue
        candidates = [(u,v,k) for u,v,k in g.out_edges(node, keys=True) if v not in visited]
        if len(edges) >= cutoff:
            if candidates:
                truncated = True
            continue
        for u,v,k in reversed(sorted(candidates)):
            stack.append((v, visited+(v,), edges+((u,v,k),)))
    paths.sort(key=lambda p: (-p['risk'], p['edge_ids']))
    for i,p in enumerate(paths,1):
        p['path_id'] = f"{scenario['id']}-{goal['id']}-{i:05d}"
    return {'paths': paths, 'path_count': len(paths), 'runtime_seconds': time.perf_counter()-start, 'target_risk': max((p['risk'] for p in paths), default=0.0), 'truncated': truncated, 'status': 'reachable' if paths else ('unknown' if truncated else 'unreachable')}


def write_csv(path, rows, fields):
    with path.open('w', newline='', encoding='utf-8') as f:
        w=csv.DictWriter(f, fieldnames=fields)
        w.writeheader(); w.writerows(rows)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', type=Path, default=Path('data/demo_states.json'))
    parser.add_argument('--out', type=Path, default=Path('output/demo_ag'))
    parser.add_argument('--horizon', type=float, default=24.0, help='Synthetic example horizon in hours')
    args=parser.parse_args()
    if not math.isfinite(args.horizon) or args.horizon <= 0:
        parser.error('horizon must be positive and finite')
    model=json.loads(args.input.read_text())
    args.out.mkdir(parents=True, exist_ok=True)
    g=build_graph(model)
    nx.write_graphml(g, args.out/'attack_graph.graphml')
    summary=[]; paths=[]
    for s in model['scenarios']:
        for goal in model['goals']:
            result=evaluate(model,s,goal,horizon=args.horizon)
            paths.extend(result.pop('paths'))
            summary.append({'scenario_id':s['id'],'goal_id':goal['id'],**result})
    write_csv(args.out/'baseline_risk.csv',summary,['scenario_id','goal_id','path_count','runtime_seconds','target_risk','truncated','status'])
    write_csv(args.out/'attack_paths.csv',[{**p,'edge_ids':json.dumps(p['edge_ids'])} for p in paths],['scenario_id','goal_id','edge_ids','final_state','MTAO','likelihood','impact','risk','path_id'])
    (args.out/'attack_edges.json').write_text(json.dumps(model['edges'],indent=2))
    (args.out/'risk_config.json').write_text(json.dumps({'model':'synthetic demo','horizon_hours':args.horizon,'cutoff':8,'max_paths_per_pair':10000,'method':'aggregate exponential approximation; not empirical'},indent=2))
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    fig,ax=plt.subplots(figsize=(8,5))
    from matplotlib.patches import FancyArrowPatch
    from matplotlib.lines import Line2D
    pos={'A':(-1,0.65),'B':(-1,-0.65),'C':(0,0),'D':(1,0.65),'E':(1,-0.65)}
    if set(g) != set(pos):
        pos=nx.spring_layout(g,seed=12)
    nx.draw_networkx_nodes(g,pos,ax=ax,node_color='#dbeafe',node_size=1300,edgecolors='#37516d')
    nx.draw_networkx_labels(g,pos,ax=ax,font_weight='bold')
    top=sorted(paths,key=lambda p:(-p['risk'],p['scenario_id'],p['goal_id'],p['edge_ids']))[:3]
    highlighted={k for p in top for k in p['edge_ids']}
    for u,v in sorted(set((u,v) for u,v,k in g.edges(keys=True))):
        keys=sorted(g[u][v]); x1,y1=pos[u]; x2,y2=pos[v]
        for i,k in enumerate(keys):
            rad=(i-(len(keys)-1)/2)*0.45
            color='#b91c1c' if k in highlighted else '#667085'
            patch=FancyArrowPatch((x1,y1),(x2,y2),connectionstyle=f'arc3,rad={rad}',
                                  arrowstyle='-|>',mutation_scale=17,shrinkA=24,shrinkB=24,
                                  linewidth=2.5 if k in highlighted else 1.4,color=color)
            ax.add_patch(patch)
            dx,dy=x2-x1,y2-y1
            ax.text((x1+x2)/2+rad*dy/2,(y1+y2)/2-rad*dx/2+0.035,
                    f'{k}: {g[u][v][k]["hours"]:g} h',fontsize=9,color=color,
                    ha='center',va='center',bbox=dict(facecolor='white',edgecolor='none',pad=1.5))
    ax.set_title(f'Synthetic demonstration | H = {args.horizon:g} hours',fontweight='bold',pad=14)
    ax.legend(handles=[Line2D([0],[0],color='#b91c1c',lw=2.5,label='Union of global top 3 paths'),
                       Line2D([0],[0],color='#667085',lw=1.4,label='Other abstract edges')],loc='lower center',frameon=False)
    ax.margins(0.25); ax.axis('off'); fig.tight_layout(); fig.savefig(args.out/'attack_graph_top3.png',dpi=180); plt.close(fig)

if __name__=='__main__':
    main()
