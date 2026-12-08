"""Offline consistency audit for Task 1–3 outputs. Does not infer attack paths."""
import argparse
import csv
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def read_json(path):
    return json.loads(path.read_text(encoding='utf-8'))

def read_csv(path):
    with path.open(encoding='utf-8-sig', newline='') as f:
        return list(csv.DictReader(f))

def audit(root=ROOT):
    root = Path(root)
    out = root / 'output'
    network = read_json(root / 'data/network.json')
    assumptions = read_json(root / 'data/assumptions.json')
    model = read_json(out / 'system_model.json')
    goals = read_json(out / 'security_goals.json')
    enriched = read_json(out / 'cve_enriched.json')
    mappings = read_csv(out / 'mapping_table.csv')
    reach = read_csv(out / 'reachability.csv')
    exposed = read_csv(out / 'reachable_services.csv')
    threats = read_json(out / 'threat_table.json')
    summary = read_json(out / 'stride_summary.json')
    checks = {}
    def check(name, condition):
        checks[name] = bool(condition)
    digest = hashlib.sha256((root / 'data/network.json').read_bytes()).hexdigest()
    check('source_hash', digest == model['source']['sha256'] == assumptions['applies_to']['sha256'])
    check('model_versions', model['model_version'] == goals['model_version'] == threats['model_version'] == summary['model_version'])
    raw_hosts = {h['id']: h for h in network['network']['hosts']}
    hosts = {h['id']: h for h in model['hosts']}
    check('host_ids', set(raw_hosts) == set(hosts) and len(hosts) == len(model['hosts']))
    check('host_criticality', all(hosts[k]['criticality'] == v['criticality'] for k,v in raw_hosts.items()))
    expected = {(h['id'],v['cve'],v['service']) for h in raw_hosts.values() for v in h.get('vulnerabilities',[])} | {(h['id'],v['id'],v['service']) for h in raw_hosts.values() for v in h.get('misconfigurations',[])}
    actual = {(r['host_id'],r['weakness_id'],r['service']) for r in mappings}
    check('mapping_associations', expected == actual)
    check('enriched_coverage', {w for _,w,_ in expected} == set(enriched))
    check('official_goals', {(g['id'],g['host'],g['privilege'],g['property']) for g in goals['goals']} == {(g['id'],g['host'],g['privilege'],g['property']) for g in network['goals']})
    check('scenario_ids', {s['id'] for s in model['attacker_scenarios']} == {s['id'] for s in network['attacker_scenarios']})
    services = {s['service_id']:s for h in hosts.values() for s in h['services']}
    check('exposed_services_exist', all(r['service_id'] in services and int(r['port']) == services[r['service_id']]['port'] and int(r['port'])>0 for r in exposed))
    def key(r): return (r['src_host'],r['dst_host'],r['port'],r['service_id'])
    check('exposure_consistency', {key(r) for r in exposed} == {(r['src_host'],r['dst_host'],r['port'],sid) for r in reach if r['allowed'].lower()=='true' and r['service_exposed'].lower()=='true' for sid in r['service_id'].split(';')})
    tids = {t['threat_id'] for t in threats['threats']}
    check('threat_count', len(tids) == len(threats['threats']) == summary['threats'])
    check('mapping_threat_references', all(t in tids for r in mappings for t in r['threat_ids'].split(';') if t))
    check('baseline_policy', model['options']['intra_zone']=='deny' and model['options']['strict'] is False)
    check('declared_counts', model['counts']['hosts']==len(hosts) and model['counts']['exposed_service_pairs']==len(exposed))
    return {'model_version':model['model_version'], 'checks': checks, 'passed':sum(checks.values()), 'total':len(checks), 'counts':{'hosts':len(hosts),'mapping_rows':len(mappings),'weakness_associations':len(expected),'exposed_service_pairs':len(exposed),'threats':len(tids)}, 'missing_cvss':[k for k,v in enriched.items() if k.startswith('CVE-') and v.get('cvss_score') is None], 'scope':'Input consistency only; not a validation of attack feasibility or empirical risk.'}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,default=ROOT)
    args=p.parse_args()
    result=audit(args.root)
    target=args.root/'output/input_audit.json'
    target.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8')
    print(json.dumps(result,indent=2))
    return 0 if all(result['checks'].values()) else 1

if __name__=='__main__':
    raise SystemExit(main())
