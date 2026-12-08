import json
import copy
from pathlib import Path
import pytest
from script.defensive_review import review
from script.mitigation_demo import compare, experiment
from script.access_policy_demo import permits, apply_authorized_change
from script.AG import evaluate

ROOT=Path(__file__).resolve().parents[1]
@pytest.fixture
def demo():
    m=json.loads((ROOT/'data/demo_states.json').read_text())
    return m,m['scenarios'][0],m['goals'][0]


def test_evidence_totals():
    r=review()
    assert r['threat_status_counts']=={'supported':74,'conditional':33,'hypothetical':22}
    assert [(g['goal_id'],g['linked_total']) for g in r['goals']]==[('G1',25),('G2',20),('G3',16)]


def test_property_subset():
    r=review()
    assert [g['property_aligned_supported'] for g in r['goals']]==[5,2,3]
    assert all(g['property_aligned_total']<=g['linked_total'] for g in r['goals'])
    assert all(g['review_priority']=='high_review_priority' for g in r['goals'])


def test_unknown_risk_not_zero():
    rows=review()['scenario_goal_bounds']
    assert len(rows)==6 and len({(r['scenario_id'],r['goal_id']) for r in rows})==6
    assert all(r['target_risk'] is None and r['likelihood'] is None and r['path_count'] is None for r in rows)
    assert all(r['mathematical_risk_lower']==0 and r['mathematical_risk_upper']==5 for r in rows)


def test_720_horizon(demo):
    m,s,g=demo
    assert evaluate(m,s,g,horizon=720)['target_risk'] > evaluate(m,s,g,horizon=24)['target_risk']


def test_no_change(demo):
    m,s,g=demo
    r=compare(m,s,g)
    assert r['comparison_complete'] and r['risk_reduction']==0 and r['path_reduction']==0


def test_remove_and_preserve_input(demo):
    m,s,g=demo; original=copy.deepcopy(m)
    r=compare(m,s,g,disabled=['e4'])
    assert r['after']['status']=='unreachable' and r['after']['target_risk']==0 and r['path_reduction']==2
    assert m==original


def test_time_and_impact(demo):
    m,s,g=demo
    t=compare(m,s,g,time_factor=2,horizon=24)
    i=compare(m,s,g,residual_impact=2,horizon=24)
    assert t['risk_reduction']>0 and i['risk_reduction']>0
    assert t['path_reduction']==i['path_reduction']==0


def test_truncation_not_estimate(demo):
    m,s,g=demo
    r=compare(m,s,g,cutoff=1)
    assert not r['comparison_complete'] and r['risk_reduction'] is None and r['path_reduction'] is None


@pytest.mark.parametrize('bad',[{'disabled':['missing']},{'time_factor':0.5},{'residual_impact':6},{'horizon':0}])
def test_invalid_mitigation(demo,bad):
    m,s,g=demo
    with pytest.raises(ValueError): compare(m,s,g,**bad)


def test_experiment():
    rows=experiment()
    assert len(rows)==48 and all(r['complete'] for r in rows)
    assert all(r['risk_reduction']>=0 for r in rows)
    assert all(r['model']=='synthetic_demo' for r in rows)


def test_role_threshold():
    assert not permits({'doc':'reader'},{'doc':'editor'})
    assert permits({'doc':'owner'},{'doc':'editor'})
    assert not permits({}, {'doc':'reader'})


def test_authorization_and_retention():
    access={'doc':'owner','archive':'reader'}
    assert apply_authorized_change(access,{'doc':'editor'},{'archive':'editor'})=={'doc':'owner','archive':'editor'}
    assert access=={'doc':'owner','archive':'reader'}
    assert apply_authorized_change(access,{'doc':'reader'},{'doc':'reader'})==access
    with pytest.raises(ValueError): apply_authorized_change(access,{'other':'reader'},{'doc':'owner'})
