import json
import math
from pathlib import Path

import pytest

from script import acme_ag as A

ROOT = Path(__file__).resolve().parents[1]
COUNTS = {('S1', 'G1'): 292, ('S1', 'G2'): 19, ('S1', 'G3'): 17, ('S2', 'G1'): 185, ('S2', 'G2'): 18, ('S2', 'G3'): 15}


@pytest.fixture(scope='module')
def model():
    return A.build_model()


def run(model, s, g, **kw):
    sc = next(x for x in model['scenarios'] if x['id'] == s)
    gl = next(x for x in model['goals'] if x['id'] == g)
    return A.evaluate(model, sc, gl, **kw)


def test_model_integrity(model):
    ids = [e['id'] for e in model['edges']]
    assert len(ids) == len(set(ids))
    states = set(model['states'])
    assert all(e['source'] in states and e['target'] in states for e in model['edges'])
    for e in model['edges']:
        assert e['hours'] >= 0 and (e['hours'] > 0 or e['kind'] == 'implicit')
        assert e['time_basis']
        if e['kind'] in ('exploit', 'misconfiguration'):
            assert e['rules'] and e['port'] > 0          # every network step rests on a firewall permission
        if e['kind'] == 'trust':
            assert e['trust_id']


def test_official_scenarios_and_goals(model):
    assert [(s['id'], s['state']) for s in model['scenarios']] == [('S1', 'INTERNET'), ('S2', 'H10:user')]
    assert {g['id']: (g['states'], g['impact']) for g in model['goals']} == {
        'G1': (['H20:root'], 5), 'G2': (['H13:root'], 5), 'G3': (['H21:user', 'H21:root'], 5)}


def test_complete_enumeration_and_exact_agreement(model):
    for (s, g), n in COUNTS.items():
        r = run(model, s, g)
        assert r['path_count'] == n and not r['truncated'] and r['status'] == 'reachable'
        assert r['target_risk'] == pytest.approx(r['exact_target_risk'])   # max risk == min-MTAO path


def test_known_shortest_paths(model):
    r = run(model, 'S2', 'G2')
    assert r['paths'][0]['edge_ids'] == ['EX:H10>H13:CVE-2020-1472:445']
    assert r['paths'][0]['MTAO'] == pytest.approx(A.T_REF)
    assert r['target_risk'] == pytest.approx(5 * (1 - math.exp(-24 / 8)))
    assert run(model, 'S2', 'G3')['paths'][0]['edge_ids'] == ['MC:H10>H26:MC2:22', 'TR:T1', 'TR:T3']
    assert 'TR:T8' in run(model, 'S1', 'G3')['paths'][0]['edge_ids']        # T8 usable (Task 1 report)
    assert run(model, 'S1', 'G1')['exact_min_MTAO'] == pytest.approx(8 + 14 + A.step_hours('AV:L/AC:H/PR:L/UI:N/S:U'))


def test_exclusions_follow_effects_and_requirements(model):
    cves = {e.get('cve') for e in model['edges']}
    assert not cves & {'CVE-2018-15473', 'CVE-2021-43798', 'CVE-2011-2523', 'CVE-2021-44228'}
    assert not any(e.get('misconfig') == 'MC1' for e in model['edges'])      # no firewall path to H12:80
    why = {x['cve']: x['reason'] for x in model['excluded_effects']}
    assert set(why) == {'CVE-2018-15473', 'CVE-2021-43798', 'CVE-2011-2523', 'CVE-2021-44228'}
    assert 'user_enum' in why['CVE-2018-15473'] and 'file_read' in why['CVE-2021-43798']      # effect, not the I:N flag
    assert '6200' in why['CVE-2011-2523'] and 'outbound' in why['CVE-2021-44228']            # checked against A2


def test_privilege_follows_the_cve_effect_not_the_service_account(model):
    kb = json.loads((ROOT / 'data/cve_effects_kb.json').read_text())['cves']
    for e in model['edges']:
        if e['kind'] == 'exploit':
            assert e['target'].endswith(':' + kb[e['cve']]['privilege'])
    t = {e['id']: e['target'] for e in model['edges']}
    assert t['EX:H04>H07:CVE-2017-0144:445'] == 'H07:root'      # SMB RCE gives SYSTEM although the declared account is a user
    assert t['EX:H10>H17:CVE-2017-5638:8080'] == 'H17:user'


def test_conditional_edges_match_stefanos_conditions(model):
    cond = {(e['cve'], e['dst_host']) for e in model['edges'] if e['status'] == 'conditional'}
    assert cond == {('CVE-2021-41773', 'H01'), ('CVE-2021-26855', 'H03'), ('CVE-2019-11510', 'H04')}
    assert all(e['condition'] for e in model['edges'] if e['status'] == 'conditional')
    assert 'CVE-2021-27065' in next(e['condition'] for e in model['edges'] if e.get('cve') == 'CVE-2021-26855')
    # every other CVE step is supported, as in threat_table.json (P-E1/P-E2)
    assert all(e['status'] == 'supported' for e in model['edges'] if e['status'] != 'conditional')


def test_supported_only_policy(model):
    assert run(model, 'S1', 'G2', exclude_conditional=True)['status'] == 'unreachable'
    assert run(model, 'S1', 'G1', exclude_conditional=True)['status'] == 'unreachable'
    r = run(model, 'S2', 'G2', exclude_conditional=True)
    assert r['path_count'] == 3 and r['target_risk'] == pytest.approx(run(model, 'S2', 'G2')['target_risk'])
    assert A.conditional_edge_ids(model) and len(A.conditional_edge_ids(model)) == 21


def test_trust_policy_variants(model):
    assert model['parameters']['dormant_trusts'] == ['T4']                  # only T4 has no network channel
    full = A.build_model(trust='declared')
    assert sum(e['kind'] == 'trust' for e in full['edges']) == sum(e['kind'] == 'trust' for e in model['edges']) + 1


def test_cve_without_cvss31_uses_sourced_v2_data(model):
    ev = json.loads((ROOT / 'data/cve_2012_2122_nvd_v2.json').read_text())
    assert ev['cvss_v2']['vector'].startswith('AV:N/AC:H/Au:N')
    e = [x for x in model['edges'] if x.get('cve') == 'CVE-2012-2122']
    assert e and all(x['time_basis'] == 'nvd_v2_derived' and x['hours'] == pytest.approx(14.0) and x['status'] == 'supported' for x in e)
    assert all(x['time_basis'] == 'analyst_inferred_no_cvss' for x in A.build_model(fallback='median')['edges'] if x.get('cve') == 'CVE-2012-2122')


def test_monotonicity_and_mitigation_controls(model):
    base = run(model, 'S1', 'G1')
    assert run(model, 'S1', 'G1', horizon=720)['target_risk'] >= base['target_risk']
    assert run(model, 'S1', 'G1', time_factor=2)['target_risk'] < base['target_risk']
    cut = run(model, 'S2', 'G2', disabled=['EX:H10>H13:CVE-2020-1472:445'])
    assert cut['status'] == 'reachable' and cut['target_risk'] < run(model, 'S2', 'G2')['target_risk']
    assert run(model, 'S1', 'G1', disabled=['LP:H20:CVE-2016-5195'])['status'] == 'unreachable'
    with pytest.raises(ValueError):
        run(model, 'S1', 'G1', disabled=['nope'])


def test_mitigation_map_references_existing_edges(model):
    net = json.loads((ROOT / 'data/network.json').read_text())
    mm = A.mitigation_edge_map(model, net)
    ids = {e['id'] for e in model['edges']}
    assert set(mm) == {m['id'] for m in net['mitigations']}
    assert all(set(v['disabled_edge_ids']) <= ids for v in mm.values())
    assert mm['M14']['time_factor'] == 2.0 and mm['M18']['disabled_edge_ids'] == []
    assert 'LP:H20:CVE-2016-5195' in mm['M09']['disabled_edge_ids']


def test_outputs_match_recomputation(model):
    import csv
    rows = list(csv.DictReader((ROOT / 'output/acme_ag/baseline_risk.csv').open()))
    assert len(rows) == 12 and {r['policy'] for r in rows} == {'with_conditional'}
    for r in rows:
        x = run(model, r['scenario_id'], r['goal_id'], horizon=float(r['horizon_h']))
        assert int(r['path_count']) == x['path_count'] and float(r['target_risk']) == pytest.approx(x['target_risk'])
