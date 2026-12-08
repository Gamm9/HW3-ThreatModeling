"""Aggregate defensive inventory indicators; no path or compromise inference."""
import csv
import json
from collections import Counter
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]

def summarize(root=ROOT):
    root = Path(root)
    out = root / 'output'
    model = json.loads((out / 'system_model.json').read_text())
    threats = json.loads((out / 'threat_table.json').read_text())['threats']
    with (out / 'reachable_services.csv').open(newline='') as f:
        rows = list(csv.DictReader(f))
    hosts = Counter(h['zone'] for h in model['hosts'])
    pairs = Counter(r['dst_zone'] for r in rows)
    if set(pairs) - set(hosts):
        raise ValueError('Unknown destination zone')
    if len(rows) != model['counts']['exposed_service_pairs']:
        raise ValueError('Exposure count disagrees with model')
    if len({r['threat_id'] for r in threats}) != len(threats):
        raise ValueError('Duplicate threat identifiers')
    status = Counter(r['status'] for r in threats)
    if set(status) - {'supported','conditional','hypothetical'}:
        raise ValueError('Unknown evidence status')
    zones = [dict(zone=z, hosts=hosts[z], exposed_service_pairs=pairs[z],
                  share_percent=round(100*pairs[z]/len(rows),2) if rows else None)
             for z in sorted(hosts)]
    return dict(model_version=model['model_version'], zones=zones,
                totals=dict(hosts=sum(hosts.values()), exposed_service_pairs=len(rows), threats=len(threats)),
                evidence_status=dict(status), compromise_risk=None,
                metric_scope='Aggregate defensive exposure and evidence counts; not attack paths, likelihood or risk.')

def write(root=ROOT):
    root = Path(root)
    data = summarize(root)
    dest = root / 'output' / 'acme_exposure_baseline'
    dest.mkdir(parents=True, exist_ok=True)
    (dest / 'summary.json').write_text(json.dumps(data, indent=2)+'\n')
    with (dest / 'zones.csv').open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=['zone','hosts','exposed_service_pairs','share_percent'])
        w.writeheader(); w.writerows(data['zones'])
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(8,4))
    ax.bar([z['zone'] for z in data['zones']], [z['exposed_service_pairs'] for z in data['zones']], color='#4477aa')
    ax.set_ylabel('Exposed service pairs'); ax.set_title('ACME defensive exposure by destination zone')
    ax.tick_params(axis='x', labelrotation=25); fig.tight_layout()
    fig.savefig(dest / 'zone_exposure.png', dpi=180); plt.close(fig)
    return data

if __name__ == '__main__':
    print(json.dumps(write(), indent=2))
