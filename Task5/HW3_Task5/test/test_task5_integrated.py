import sys
from pathlib import Path
import pytest
from itertools import combinations
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'script'))
from task5_integrated import Assessment, POLICIES, close
from mitigation_selection import greedy, exhaustive
from MITIGATE import budget_limits

@pytest.fixture(scope='module')
def a(): return Assessment(ROOT)

def test_baselines_reproduced(a):
    assert sum(x['path_count'] for x in a.baselines['with_conditional'].values())==546
    assert sum(x['path_count'] for x in a.baselines['supported_only'].values())==28
    assert a.objective(a.baselines['with_conditional'])==pytest.approx(16.816148323012044)
    assert a.objective(a.baselines['supported_only'])==pytest.approx(9.134673278089341)

@pytest.mark.parametrize('policy',POLICIES)
def test_no_change_and_detection_only(a,policy):
    assert a.fast((),policy)==a.fast(('M18',),policy)
    a.structural_verify(())
    a.structural_verify(('M18',))

@pytest.mark.parametrize('policy',POLICIES)
def test_time_scaling_only(a,policy):
    before=a.fast((),policy); after=a.fast(('M14',),policy)
    assert all(after[k][0]==before[k][0] and after[k][1]<=before[k][1] for k in before)
    assert sum(x[1] for x in after.values())<sum(x[1] for x in before.values())
    a.verify(('M14',),policy)

@pytest.mark.parametrize('policy',POLICIES)
def test_objective_vector_and_direct(a,policy):
    obj,_=a.objectives(policy)
    for subset in [(),('M01','M06','M07','M17'),('M06','M07','M17'),('M03','M13'),('M10','M11','M12'),('M14','M18'),tuple(a.ids)]:
        x=a.verify(subset,policy)
        assert close(float(obj[a.subset_mask(subset)]),a.objective(x))
        a.structural_verify(subset)

@pytest.mark.parametrize('policy,expected,cost', [('with_conditional',('M01','M06','M07','M17'),12500),('supported_only',('M06','M07','M17'),8500)])
def test_exact_budget_and_optimality(a,policy,expected,cost):
    obj,_=a.objectives(policy)
    for pct,budget in budget_limits(a.base).items():
        e=exhaustive(a.costs,budget,lambda s:float(obj[a.subset_mask(s)]))
        g=greedy(a.costs,budget,lambda s:sum(r for _,r in a.fast(s,policy).values()))
        assert e.selected==expected and e.cost==cost and e.cost<=budget
        assert e.objective==0 and e.objective<=g.objective
        assert e.evaluations=={30:39000,60:182771}[pct]


def test_reference_plan_robustness(a):
    for policy in POLICIES:
        for h in (24.,720.):
            assert all(x['path_count']==0 and x['target_risk']==0 for x in a.verify(('M01','M06','M07','M17'),policy,h).values())
    r=a.verify(('M06','M07','M17'),'with_conditional')
    assert sum(x['path_count'] for x in r.values())==7
    assert a.objective(r)==pytest.approx(3.715829783547775)


def test_source_and_catalogue(a):
    assert sum(a.costs.values())==246700 and len(a.costs)==18
    assert set(a.mapping)==set(a.costs)
    assert budget_limits(a.base)=={30:74010,60:148020}
    assert a.structural_verify(tuple(a.ids)).cost==246700
