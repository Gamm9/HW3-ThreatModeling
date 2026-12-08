"""Sensitivity runs and figures for the ACME attack graph (offline, reads script/acme_ag.py)."""
import copy
import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import FancyArrowPatch

try:
    from . import acme_ag as A
except ImportError:
    import acme_ag as A

ROOT = Path(__file__).resolve().parents[1]
ZONE_ORDER = ['internet', 'dmz', 'corp-lan', 'server-lan', 'mgmt', 'db-zone']


def uniform(model, hours):
    m = copy.deepcopy(model)
    for e in m['edges']:
        if e['kind'] != 'implicit':
            e['hours'] = hours
    return m


def variants():
    yield 'reference (T_REF 8 h, CVE-2012-2122 from NVD v2 AC:H, T7/T8 usable, T4 dormant)', A.build_model()
    for t in (4.0, 16.0, 24.0):
        yield f'T_REF = {t:g} h', A.build_model(t_ref=t)
    yield 'CVE-2012-2122 step time = median of other steps (earlier assumption)', A.build_model(fallback='median')
    yield 'CVE-2012-2122 step as fast as the fastest step', A.build_model(fallback='fast')
    yield 'CVE-2012-2122 step as slow as the slowest step', A.build_model(fallback='slow')
    yield 'all 9 declared trust relations (adds T4, which has no channel)', A.build_model(trust='declared')
    yield 'T7 and T8 not usable (direct firewall path only)', build_model_direct()
    yield 'supported only: conditional edges removed', build_model_supported()
    yield 'structure only: every step 24 h', uniform(A.build_model(), 24.0)


def build_model_direct():
    m = A.build_model()
    drop = {'TR:T7', 'TR:T8'}
    m['edges'] = [e for e in m['edges'] if e['id'] not in drop]
    return m


def build_model_supported():
    m = A.build_model()
    m['edges'] = [e for e in m['edges'] if e['status'] != 'conditional']
    return m


def sensitivity(out):
    rows = []
    for name, m in variants():
        g = A.build_graph(m)
        for h in A.HORIZONS:
            for s in m['scenarios']:
                for goal in m['goals']:
                    r = A.evaluate(m, s, goal, horizon=h, graph=g)
                    best = r['paths'][0] if r['paths'] else None
                    rows.append({'variant': name, 'horizon_h': h, 'scenario_id': s['id'], 'goal_id': goal['id'],
                                 'status': r['status'], 'path_count': r['path_count'], 'truncated': r['truncated'],
                                 'min_MTAO_h': round(best['MTAO'], 4) if best else '',
                                 'target_risk': round(best['risk'], 6) if best else ''})
    A.write_csv(out / 'sensitivity.csv', rows, list(rows[0]))
    return rows


def layout(states):
    zone_of = {}
    for st in states:
        zone_of[st] = 'internet' if st == A.INTERNET else HOSTZONE[st.split(':')[0]]
    cols = {z: sorted([s for s in states if zone_of[s] == z], key=lambda s: (s.split(':')[0], s.endswith('root'))) for z in ZONE_ORDER}
    pos = {}
    for zi, z in enumerate(ZONE_ORDER):
        for i, st in enumerate(cols[z]):
            pos[st] = (zi * 3.0 + (0.55 if st.endswith(':root') else 0), -i * 0.9)
    return pos


def draw(model, paths_by_pair, highlighted, title, fname, legend_items, edge_colors, compact=False):
    used = {k for ps in paths_by_pair.values() for p in ps for k in p['edge_ids']}
    eds = [e for e in model['edges'] if e['id'] in used]
    states = sorted({e['source'] for e in eds} | {e['target'] for e in eds})
    pos = layout(states)
    ymin = min(y for x, y in pos.values())
    fig, ax = plt.subplots(figsize=(10, 0.42 * abs(ymin) + 3.2) if compact else (17, 0.55 * abs(ymin) + 4.5))
    fs = 1.45 if compact else 1.0
    for st, (x, y) in pos.items():
        goal = st in ('H20:root', 'H13:root', 'H21:user')
        ax.scatter([x], [y], s=1050 if compact else 520, c='#fde68a' if goal else ('#dbeafe' if st.endswith('user') or st == A.INTERNET else '#fecaca'),
                   edgecolors='#37516d', zorder=3)
        ax.text(x, y, st.replace(':', '\n') if st != A.INTERNET else 'INTER-\nNET', ha='center', va='center', fontsize=6.5 * fs, zorder=4)
    pairs = {}
    for e in eds:
        pairs.setdefault((e['source'], e['target']), []).append(e)
    for (u, v), es in pairs.items():
        (x1, y1), (x2, y2) = pos[u], pos[v]
        for i, e in enumerate(sorted(es, key=lambda z: z['id'])):
            hl = e['id'] in highlighted
            rad = 0.18 + 0.12 * i
            ax.add_patch(FancyArrowPatch((x1, y1), (x2, y2), connectionstyle=f'arc3,rad={rad}', arrowstyle='-|>',
                                         mutation_scale=11, shrinkA=13, shrinkB=13, zorder=2 if hl else 1,
                                         lw=2.4 if hl else 0.6, color=edge_colors.get(e['id'], '#b91c1c') if hl else '#cbd5e1'))
            if hl and e['kind'] != 'implicit':
                mx, my = (x1 + x2) / 2 - rad * (y2 - y1) / 2, (y1 + y2) / 2 + rad * (x2 - x1) / 2
                my = min(my, 0.45)
                ax.text(mx, my, f"{e['hours']:.1f} h", fontsize=7 * fs, ha='center', va='center', zorder=5,
                        color=edge_colors.get(e['id'], '#b91c1c'), bbox=dict(facecolor='white', edgecolor='none', pad=0.8, alpha=0.9))
    ax.set_title(title, fontweight='bold', fontsize=10 if compact else 12)
    ax.legend(handles=legend_items, loc='lower right', frameon=False, fontsize=8 * fs)
    for zi, z in enumerate(ZONE_ORDER):
        ax.text(zi * 3.0 + 0.3, 1.0, z, ha='center', fontweight='bold', color='#475569', fontsize=10 * fs)
    ax.margins(0.04)
    ax.set_ylim(ymin - 0.9, 1.7)
    ax.axis('off')
    fig.tight_layout()
    fig.savefig(fname, dpi=200 if compact else 150)
    plt.close(fig)


def main():
    global HOSTZONE
    out = ROOT / 'output/acme_ag'
    model = A.build_model()
    sm = json.loads((ROOT / 'output/system_model.json').read_text())
    HOSTZONE = {h['id']: h['zone'] for h in sm['hosts']}
    sensitivity(out)
    g = A.build_graph(model)
    allp, best = {}, {}
    for s in model['scenarios']:
        for goal in model['goals']:
            r = A.evaluate(model, s, goal, horizon=24.0, graph=g)
            allp[(s['id'], goal['id'])] = r['paths']
            best[(s['id'], goal['id'])] = r['paths'][0]
    flat = sorted((p for ps in allp.values() for p in ps), key=lambda p: (-p['risk'], p['MTAO'], p['scenario_id'], p['goal_id'], p['edge_ids']))
    top3 = flat[:3]
    hl = {k for p in top3 for k in p['edge_ids']}
    draw(model, allp, hl, 'ACME attack graph | H = 24 h | union of the global top-3 paths by risk (all enumerated paths in grey)',
         out / 'attack_graph_top3.png',
         [Line2D([0], [0], color='#b91c1c', lw=2.4, label='Global top-3 paths'), Line2D([0], [0], color='#cbd5e1', lw=1, label='Other enumerated steps')], {})
    colors = {'G1': '#b91c1c', 'G2': '#1d4ed8', 'G3': '#15803d'}
    ecol, hl2 = {}, set()
    for (s, gl), p in best.items():
        for k in p['edge_ids']:
            hl2.add(k)
            ecol[k] = colors[gl]
    draw(model, allp, hl2, 'ACME attack graph | best (minimum-MTAO) path for each scenario-goal pair, coloured by goal',
         out / 'attack_graph_best_per_goal.png',
         [Line2D([0], [0], color=c, lw=2.4, label=f'{k} best path(s)') for k, c in colors.items()] + [Line2D([0], [0], color='#cbd5e1', lw=1, label='Other enumerated steps')], ecol)
    rep = out / 'report_figures'
    rep.mkdir(exist_ok=True)
    draw(model, allp, hl, 'Global top-3 paths by risk (H = 24 h); other enumerated steps in grey', rep / 'fig_top3.png',
         [Line2D([0], [0], color='#b91c1c', lw=2.4, label='Global top-3 paths'), Line2D([0], [0], color='#cbd5e1', lw=1, label='Other enumerated steps')], {}, compact=True)
    draw(model, allp, hl2, 'Best (minimum-MTAO) path per scenario-goal pair, coloured by goal', rep / 'fig_best_per_goal.png',
         [Line2D([0], [0], color=c, lw=2.4, label=f'{k} best path(s)') for k, c in colors.items()] + [Line2D([0], [0], color='#cbd5e1', lw=1, label='Other enumerated steps')], ecol, compact=True)
    (out / 'top3_24h.json').write_text(json.dumps([{k: p[k] for k in ('path_id', 'scenario_id', 'goal_id', 'MTAO', 'likelihood', 'risk', 'edge_ids')} for p in top3], indent=1))
    print('top3:', [(p['scenario_id'], p['goal_id'], round(p['MTAO'], 2), round(p['risk'], 4)) for p in top3])


if __name__ == '__main__':
    main()
