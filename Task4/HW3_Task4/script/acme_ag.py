"""ACME privilege attack graph and path-based baseline risk (Task 4, definitive).

Offline and abstract: reads the Task 1-3 outputs, builds a directed multigraph whose
states are (host, privilege), enumerates state-simple paths per official
scenario/goal pair and scores them with MTAO, L = 1 - exp(-H/MTAO), R = L x I.
No network access, no exploit code, no payloads: an edge only records that a
documented weakness or trust relation could change the attacker's state.
"""
import argparse
import csv
import json
import math
import statistics
import time
from pathlib import Path

import networkx as nx

ROOT = Path(__file__).resolve().parents[1]
INTERNET = 'INTERNET'

# ---- step-time model (single calibration knob: T_REF) -----------------------
# CVSS 3.1 exploitability sub-score E = 8.22 * AV * AC * PR * UI (max 3.887).
# Mean time of a step: t = T_REF * E_MAX / E  (hours). CVSS is used only to order
# the *difficulty* of steps, never as a probability.
AV = {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.20}
AC = {'L': 0.77, 'H': 0.44}
PR_U = {'N': 0.85, 'L': 0.62, 'H': 0.27}
PR_C = {'N': 0.85, 'L': 0.68, 'H': 0.50}
UI = {'N': 0.85, 'R': 0.62}
E_MAX = 8.22 * AV['N'] * AC['L'] * PR_U['N'] * UI['N']
T_REF = 8.0
HORIZONS = (24.0, 720.0)

# Effects that change the attacker's state (Stefano's cve_kb.json vocabulary). Everything else
# (file_read, ssrf, user_enum, credential_disclosure, auth_bypass on its own) grants no host privilege.
GAIN = {'rce', 'backdoor', 'remote_privilege', 'lpe'}

# Analyst-assigned vectors for steps that are not CVEs (documented assumptions).
NON_CVE_VECTORS = {
    'misconfig:MC1': 'AV:N/AC:L/PR:N/UI:N/S:U',   # default admin credentials
    'misconfig:MC2': 'AV:N/AC:H/PR:N/UI:N/S:U',   # password guessing, no lockout
    'trust': 'AV:N/AC:L/PR:L/UI:N/S:U',           # logon with a stored credential/key
}


def parse_vector(vec):
    return dict(p.split(':') for p in vec.split('/')[1:]) if vec.startswith('CVSS') else dict(p.split(':') for p in vec.split('/'))


def exploitability(vec):
    m = parse_vector(vec)
    pr = (PR_C if m.get('S') == 'C' else PR_U)[m['PR']]
    return 8.22 * AV[m['AV']] * AC[m['AC']] * pr * UI[m['UI']]


def step_hours(vec, t_ref=T_REF):
    return t_ref * E_MAX / exploitability(vec)


def score(hours, impact, horizon):
    if not all(math.isfinite(x) for x in (hours, impact, horizon)) or hours <= 0 or not 1 <= impact <= 5 or horizon <= 0:
        raise ValueError('Invalid risk parameters')
    likelihood = -math.expm1(-horizon / hours)
    return {'MTAO': hours, 'likelihood': likelihood, 'impact': impact, 'risk': likelihood * impact}


# ---- model construction ------------------------------------------------------
def load_inputs(root=ROOT):
    sm = json.loads((root / 'output/system_model.json').read_text())
    cves = json.loads((root / 'output/cve_enriched.json').read_text())
    rows = list(csv.DictReader((root / 'output/reachability.csv').open(newline='', encoding='utf-8')))
    return sm, cves, rows


def load_kb(root=ROOT):
    return json.loads((root / 'data/cve_effects_kb.json').read_text())['cves']


def host_privilege(host):
    return 'root' if any(a['privilege'] == 'root' for a in host['accounts']) else 'user'


def effect_of(kb):
    """Effect-based privilege (Stefano's cve_kb.json), not the service account.

    Returns (gains_privilege, status, condition, privilege, reason_if_not).
    status = 'conditional' when every privilege-gaining effect needs a non-default condition."""
    eff, cond = set(kb['effects']), kb.get('conditional', {})
    gaining = (eff & GAIN) | ({'admin_takeover'} & eff)
    if not gaining or kb['privilege'] == 'none':
        return False, None, '', None, 'no privilege-gaining effect (effects: %s)' % ', '.join(sorted(eff))
    status = 'conditional' if all(g in cond for g in gaining) else 'supported'
    return True, status, '; '.join(cond[g] for g in sorted(gaining) if g in cond), kb['privilege'], ''


def unmet_requirement(kb, src_host, dst_host, rows):
    """Extra network needs of the exploit, checked against the reference reachability (A2 default deny)."""
    req = kb.get('requirements', {})
    if 'inbound_port' in req and not any(r['allowed'] == 'true' and r['dst_host'] == dst_host and int(r['port']) == req['inbound_port']
                                         and r['src_host'] == src_host for r in rows):
        return f"needs inbound {req['inbound_port']}/tcp to {dst_host}; no firewall rule permits it (A2 default deny)"
    if req.get('egress_callback') and not any(r['allowed'] == 'true' and r['src_host'] == dst_host and r['dst_zone'] == 'internet' for r in rows):
        return f'needs an outbound callback from {dst_host}; the reference policy has no egress for it (A2 default deny)'
    return None


def build_model(root=ROOT, *, t_ref=T_REF, trust='channel', fallback='nvd_v2'):
    """Return the abstract ACME model.

    trust='channel': a trust relation is an edge only if a network channel exists for it (Task 1: T4 has none,
    T7/T8 are usable from corp-lan). trust='declared': all nine declared relations.
    fallback: time basis for the CVE without CVSS 3.1 vector ('nvd_v2' = AV:N/AC:H from the NVD CVSS v2 record |
    'median' | 'fast' | 'slow' = sensitivity bounds).
    """
    sm, cves, rows = load_inputs(root)
    KB = load_kb(root)
    hosts = {h['id']: h for h in sm['hosts']}
    services = {s['service_id']: (h['id'], s) for h in sm['hosts'] for s in h['services']}
    edges, excluded, seen = [], [], set()

    def add(eid, src, dst, vec, kind, **meta):
        if eid in seen:
            return
        seen.add(eid)
        edges.append({'id': eid, 'source': src, 'target': dst, 'kind': kind, 'vector': vec,
                      'hours': None if vec is None else step_hours(vec, t_ref), **meta})

    # 1) network steps: allowed firewall permission to an exposed, weak service
    for r in rows:
        if r['allowed'] != 'true' or r['service_exposed'] != 'true' or not r['service_id']:
            continue
        for sid in r['service_id'].split(';'):
            dst_host, svc = services[sid]
            src = INTERNET if r['src_host'] == INTERNET else f"{r['src_host']}:user"
            common = dict(src_host=r['src_host'], src_zone=r['src_zone'], dst_host=dst_host,
                          dst_zone=r['dst_zone'], port=int(r['port']), service_id=sid, rules=r['rule_ids'])
            for cve in svc['cves']:
                kb = KB[cve]
                gain, status, cond, priv, why = effect_of(kb)
                if not gain:
                    item = {'host': dst_host, 'cve': cve, 'reason': why}
                    if item not in excluded:
                        excluded.append(item)
                    continue
                if kb['authentication'] != 'none' and src == INTERNET:
                    continue                         # needs a domain/local user: only from a foothold
                unmet = unmet_requirement(kb, r['src_host'], dst_host, rows)
                if unmet:
                    item = {'host': dst_host, 'cve': cve, 'reason': unmet}
                    if item not in excluded:
                        excluded.append(item)
                    continue
                vec = cves[cve].get('cvss_vector')
                basis = 'cvss_vector'
                if vec is None:                     # CVE-2012-2122: no CVSS 3.1 vector upstream
                    basis = 'analyst_inferred_no_cvss'
                    if fallback == 'nvd_v2':        # NVD CVSS v2 AV:N/AC:H/Au:N, see data/cve_2012_2122_nvd_v2.json
                        vec, basis = 'AV:N/AC:H/PR:N/UI:N/S:U', 'nvd_v2_derived'
                add(f"EX:{r['src_host']}>{dst_host}:{cve}:{r['port']}", src, f'{dst_host}:{priv}', vec, 'exploit',
                    cve=cve, time_basis=basis, status=status, condition=cond, effects=sorted(kb['effects']), **common)
            for mc in svc['misconfigurations']:
                grant = next(m['grants'] for m in hosts[dst_host]['misconfigurations'] if m['id'] == mc)
                add(f"MC:{r['src_host']}>{dst_host}:{mc}:{r['port']}", src, f'{dst_host}:{grant}',
                    NON_CVE_VECTORS[f'misconfig:{mc}'], 'misconfiguration', misconfig=mc,
                    time_basis='analyst_vector', status='supported', condition='', **common)
    # 2) local privilege escalation: KB effect 'lpe' (user -> root on the same host)
    for h in sm['hosts']:
        for sv in h['services']:
            for cve in sv['cves']:
                kb = KB[cve]
                if 'lpe' not in kb['effects']:
                    continue
                vec = cves[cve]['cvss_vector']
                if kb['attack_vector'] == 'network':   # e.g. PrintNightmare also works locally; use the local-user step
                    vec = 'AV:L' + vec[vec.index('/AC:'):]
                add(f"LP:{h['id']}:{cve}", f"{h['id']}:user", f"{h['id']}:root", vec, 'local_escalation', cve=cve,
                    dst_host=h['id'], src_host=h['id'], service_id=sv['service_id'], time_basis='cvss_vector',
                    status='supported', condition='', effects=sorted(kb['effects']))
    # 3) trust relations (stolen key/credential reuse)
    dormant = []
    for t in sm['trust_relations']:
        if trust == 'channel' and not t['channel_known']:
            dormant.append(t['id'])
            continue
        add(f"TR:{t['id']}", f"{t['from_host']}:{t['requires_privilege']}", f"{t['to_host']}:{t['grants']}",
            NON_CVE_VECTORS['trust'], 'trust', trust_id=t['id'], src_host=t['from_host'], dst_host=t['to_host'],
            src_zone=t['from_zone'], dst_zone=t['to_zone'], channel_ports=t['channel_ports'],
            time_basis='analyst_vector', status='supported', condition='')
    # time basis for the CVE without vector
    known = [step_hours(e['vector'], t_ref) for e in edges if e['vector'] and e['kind'] in ('exploit', 'misconfiguration', 'trust')
             and e['source'] != e['target']]
    fb = {'median': statistics.median(known), 'fast': t_ref, 'slow': max(known), 'nvd_v2': None}[fallback]
    for e in edges:
        if e['hours'] is None:
            e['hours'] = fb
    # 4) implicit root => user subsumption (zero-length, not an attacker action)
    for h in sorted({e['target'].split(':')[0] for e in edges if e['target'].endswith(':root')}):
        edges.append({'id': f'SUB:{h}', 'source': f'{h}:root', 'target': f'{h}:user', 'kind': 'implicit',
                      'vector': None, 'hours': 0.0, 'dst_host': h, 'src_host': h, 'time_basis': 'implicit', 'status': 'supported', 'condition': ''})
    states = sorted({INTERNET} | {e['source'] for e in edges} | {e['target'] for e in edges} | {'H10:user', 'H13:root', 'H20:root', 'H21:user', 'H21:root'})
    return {
        'model': 'ACME privilege attack graph (reference policy A2, A1 applied; effects from cve_kb.json)',
        'parameters': {'T_REF_hours': t_ref, 'E_MAX': E_MAX, 'trust': trust, 'cve_without_vector_time': fallback,
                       'cve_without_vector_hours': next((e['hours'] for e in edges if e.get('cve') == 'CVE-2012-2122'), None), 'dormant_trusts': dormant},
        'states': states, 'edges': edges,
        'scenarios': [{'id': 'S1', 'state': INTERNET}, {'id': 'S2', 'state': 'H10:user'}],
        'goals': [{'id': 'G1', 'states': ['H20:root'], 'impact': 5},
                  {'id': 'G2', 'states': ['H13:root'], 'impact': 5},
                  {'id': 'G3', 'states': ['H21:user', 'H21:root'], 'impact': 5}],
        'excluded_effects': excluded,
    }


# ---- graph, enumeration, scoring --------------------------------------------
def build_graph(model, disabled=(), time_factor=1.0):
    if not math.isfinite(time_factor) or time_factor <= 0:
        raise ValueError('time_factor must be positive and finite')
    g = nx.MultiDiGraph()
    g.add_nodes_from(model['states'])
    ids = set()
    for e in model['edges']:
        if e['id'] in ids or e['source'] not in g or e['target'] not in g:
            raise ValueError(f"Invalid edge: {e['id']}")
        ids.add(e['id'])
        hours = float(e['hours'])
        if not math.isfinite(hours) or hours < 0 or (hours == 0 and e['kind'] != 'implicit'):
            raise ValueError(f"Invalid hours: {e['id']}")
        if e['id'] not in disabled:
            g.add_edge(e['source'], e['target'], key=e['id'], hours=hours * time_factor)
    return g


def conditional_edge_ids(model):
    return sorted(e['id'] for e in model['edges'] if e.get('status') == 'conditional')


def evaluate(model, scenario, goal, *, disabled=(), time_factor=1.0, horizon=24.0, cutoff=None, max_paths=100000, graph=None,
             exclude_conditional=False):
    """Same contract as script.AG.evaluate, plus exact_target_risk (Dijkstra, independent of truncation).

    exclude_conditional=True evaluates the evidence-supported policy: edges whose privilege gain needs a
    non-default condition (status 'conditional') are disabled in addition to `disabled`."""
    if exclude_conditional:
        disabled = set(disabled) | set(conditional_edge_ids(model))
    t0 = time.perf_counter()
    cutoff = len(model['states']) - 1 if cutoff is None else cutoff   # default: complete search
    if not math.isfinite(horizon) or horizon <= 0 or cutoff < 0 or max_paths < 1:
        raise ValueError('Invalid horizon or limits')
    if set(disabled) - {e['id'] for e in model['edges']}:
        raise ValueError('Unknown edge ID')
    g = graph if graph is not None and not disabled and time_factor == 1.0 else build_graph(model, disabled, time_factor)
    source, targets = scenario['state'], set(goal['states'])
    if source not in g or not targets <= set(g):
        raise ValueError('Unknown scenario or goal state')
    paths, truncated = [], False
    stack = [(source, (source,), ())]
    while stack:
        node, visited, edges = stack.pop()
        if node in targets:
            if len(paths) == max_paths:
                truncated = True
                break
            hours = sum(g[u][v][k]['hours'] for u, v, k in edges)
            if hours > 0:
                paths.append({'scenario_id': scenario['id'], 'goal_id': goal['id'], 'edge_ids': [k for u, v, k in edges],
                              'states': [source] + [v for u, v, k in edges], 'final_state': node,
                              **score(hours, goal['impact'], horizon)})
            continue
        cand = [(u, v, k) for u, v, k in g.out_edges(node, keys=True) if v not in visited]
        if len(edges) >= cutoff:
            truncated = truncated or bool(cand)
            continue
        for u, v, k in reversed(sorted(cand)):
            stack.append((v, visited + (v,), edges + ((u, v, k),)))
    paths.sort(key=lambda p: (-p['risk'], p['MTAO'], p['edge_ids']))
    for i, p in enumerate(paths, 1):
        p['path_id'] = f"{scenario['id']}-{goal['id']}-{i:05d}"
    dist = [nx.dijkstra_path_length(g, source, t, weight='hours') for t in targets if t in g and nx.has_path(g, source, t)]
    exact = score(min(dist), goal['impact'], horizon) if dist and min(dist) > 0 else None
    return {'paths': paths, 'path_count': len(paths), 'runtime_seconds': time.perf_counter() - t0,
            'target_risk': max((p['risk'] for p in paths), default=0.0), 'truncated': truncated,
            'exact_target_risk': exact['risk'] if exact else (None if truncated else 0.0),
            'exact_min_MTAO': min(dist) if dist else None,
            'status': 'reachable' if paths else ('unknown' if truncated else 'unreachable')}


# ---- Task 5 interface: mitigations of network.json -> edges of this graph ----
def mitigation_edge_map(model, network_json):
    edges = model['edges']

    def match(spec, host, zone):
        return spec in (host, zone)
    out = {}
    for m in network_json['mitigations']:
        ids, factor, note = [], 1.0, ''
        t = m['type']
        if t == 'patch':
            for host, cve in m['targets']:
                ids += [e['id'] for e in edges if e.get('cve') == cve and e.get('dst_host') == host]
        elif t == 'block_flow':
            for s, d, p in m['flows']:
                for e in edges:
                    if e['kind'] in ('exploit', 'misconfiguration') and e.get('port') == p and match(s, e['src_host'], e['src_zone']) and match(d, e['dst_host'], e['dst_zone']):
                        ids.append(e['id'])
                    if e['kind'] == 'trust' and p in e.get('channel_ports', []) and match(s, e['src_host'], e['src_zone']) and match(d, e['dst_host'], e['dst_zone']):
                        ids.append(e['id'])
        elif t == 'remove_trust':
            ids += [e['id'] for e in edges if e.get('trust_id') in m['trusts']]
        elif t == 'fix_misconfig':
            ids += [e['id'] for e in edges if e.get('misconfig') in m['targets']]
        elif t == 'scale_time':
            factor = float(m['factor'])
        elif t == 'detect_only':
            note = 'detection only: no effect on path feasibility or duration'
        if t in ('patch', 'block_flow', 'remove_trust', 'fix_misconfig') and not ids:
            note = 'no edge of the reference graph is affected (target not on an enumerated step)'
        out[m['id']] = {'name': m['name'], 'cost': m['cost'], 'type': t, 'disabled_edge_ids': sorted(set(ids)),
                        'time_factor': factor, 'note': note}
    return out


# ---- outputs ----------------------------------------------------------------
def write_csv(path, rows, fields):
    with path.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def run_all(model, horizon, cutoff, max_paths, exclude_conditional=False):
    g = build_graph(model)
    summary, paths = [], []
    for s in model['scenarios']:
        for goal in model['goals']:
            r = evaluate(model, s, goal, horizon=horizon, cutoff=cutoff, max_paths=max_paths, graph=g, exclude_conditional=exclude_conditional)
            ps = r.pop('paths')
            paths += ps
            best = ps[0] if ps else None
            summary.append({'scenario_id': s['id'], 'goal_id': goal['id'], 'horizon_h': horizon, 'status': r['status'],
                            'path_count': r['path_count'], 'min_MTAO_h': best['MTAO'] if best else '',
                            'likelihood': best['likelihood'] if best else 0.0, 'impact': goal['impact'],
                            'target_risk': best['risk'] if best else 0.0,
                            'exact_target_risk': r['exact_target_risk'] if r['exact_target_risk'] is not None else 0.0,
                            'truncated': r['truncated'], 'runtime_seconds': round(r['runtime_seconds'], 6),
                            'best_path_edges': ' > '.join(best['edge_ids']) if best else '',
                            'policy': 'supported_only' if exclude_conditional else 'with_conditional'})
    return summary, paths


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', type=Path, default=ROOT / 'output/acme_ag')
    ap.add_argument('--cutoff', type=int, default=None, help='max transitions; default = number of states - 1 (complete search)')
    ap.add_argument('--max-paths', type=int, default=100000)
    ap.add_argument('--t-ref', type=float, default=T_REF)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    model = build_model(t_ref=args.t_ref)
    args.cutoff = args.cutoff if args.cutoff is not None else len(model['states']) - 1
    (args.out / 'acme_model.json').write_text(json.dumps(model, indent=1))
    g = build_graph(model)
    nx.write_graphml(nx.MultiDiGraph((u, v, k, {'hours': d['hours']}) for u, v, k, d in g.edges(keys=True, data=True)),
                     args.out / 'attack_graph.graphml')
    meta = ['id', 'source', 'target', 'kind', 'cve', 'misconfig', 'trust_id', 'src_host', 'dst_host', 'port', 'rules',
            'vector', 'hours', 'time_basis']
    write_csv(args.out / 'attack_edges.csv', [{k: e.get(k, '') for k in meta} for e in model['edges']], meta)
    for tag, excl in (('', False), ('_supported_only', True)):
        base, allp = [], []
        for h in HORIZONS:
            sm_, p = run_all(model, h, args.cutoff, args.max_paths, excl)
            base += sm_
            allp += [{**q, 'horizon_h': h, 'edge_ids': json.dumps(q['edge_ids']), 'states': ' > '.join(q['states'])} for q in p]
        write_csv(args.out / f'baseline_risk{tag}.csv', base, list(base[0]))
        write_csv(args.out / f'attack_paths{tag}.csv', allp, ['path_id', 'scenario_id', 'goal_id', 'horizon_h', 'MTAO', 'likelihood', 'impact', 'risk', 'final_state', 'edge_ids', 'states'])
        if not excl:
            primary = base
    base = primary
    (args.out / 'conditional_edge_ids.json').write_text(json.dumps(
        {e['id']: {'condition': e['condition'], 'cve': e['cve'], 'src_host': e['src_host'], 'dst_host': e['dst_host']}
         for e in model['edges'] if e['status'] == 'conditional'}, indent=1))
    net = json.loads((ROOT / 'data/network.json').read_text())
    (args.out / 'mitigation_edge_map.json').write_text(json.dumps(mitigation_edge_map(model, net), indent=1))
    (args.out / 'risk_config.json').write_text(json.dumps({
        'model': model['model'], 'horizons_hours': list(HORIZONS), 'cutoff': args.cutoff, 'max_paths_per_pair': args.max_paths,
        'policies': {'with_conditional': 'reference: conditional edges included (upper bound)', 'supported_only': 'conditional edges disabled (lower bound)'},
        'method': 'MTAO = sum of step means; L = 1 - exp(-H/MTAO); R = L x I; target risk = max over enumerated paths',
        **model['parameters']}, indent=1))
    print(f"states={len(model['states'])} edges={len(model['edges'])}")
    for r in base:
        print(r['scenario_id'], r['goal_id'], r['horizon_h'], r['status'], r['path_count'], r['min_MTAO_h'], r['target_risk'], r['truncated'])


if __name__ == '__main__':
    main()
