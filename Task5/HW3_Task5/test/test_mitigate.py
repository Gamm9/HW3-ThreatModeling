"""Stage 1: configuration effects, not attack risk validation."""
import sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'script'))
import LOADER
from MITIGATE import apply_mitigations, budget_limits

@pytest.fixture(scope='module')
def base(): return LOADER.build_model()

def cv(model): return {(h['id'],v['cve']) for h in model.hosts.values() for v in h['vulnerabilities']}
def mc(model): return {v['id'] for h in model.hosts.values() for v in h['misconfigurations']}

def test_budgets(base): assert budget_limits(base)=={30:74010,60:148020}
def test_noop(base):
    r=apply_mitigations(base,[]); assert cv(r.model)==cv(base) and r.model.permissions==base.permissions and r.cost==0
@pytest.mark.parametrize('mid',['M01','M02','M03','M04','M05','M06','M07','M08','M09','M15'])
def test_patch(base,mid):
    r=apply_mitigations(base,[mid]); assert cv(base)-cv(r.model)=={tuple(t) for t in base.mitigations[mid]['targets']}
    assert len(r.model.hosts)==27 and r.model.permissions==base.permissions
    for h in r.model.hosts.values():
        assert {v['cve'] for v in h['vulnerabilities']}=={v for s in h['services'] for v in s['cves']}
@pytest.mark.parametrize('mid',['M10','M11','M13'])
def test_block(base,mid):
    r=apply_mitigations(base,[mid]); expected=LOADER._block_flow_matches(base,base.mitigations[mid]); assert set(base.permissions)-set(r.model.permissions)==expected
    assert set(r.model.permissions)<=set(base.permissions)
    assert cv(r.model)==cv(base)
def test_trust(base):
    r=apply_mitigations(base,['M12']); assert set(base.trusts)-set(r.model.trusts)=={'T6','T9','T4'}
@pytest.mark.parametrize('mid,target',[('M16','MC1'),('M17','MC2')])
def test_mc(base,mid,target):
    r=apply_mitigations(base,[mid]); assert mc(base)-mc(r.model)=={target} and cv(r.model)==cv(base)
    assert target not in {x for h in r.model.hosts.values() for s in h['services'] for x in s['misconfigurations']}
def test_time(base):
    r=apply_mitigations(base,['M14']); assert r.time_factor==2 and r.time_scope=='all-hosts' and r.model.permissions==base.permissions and cv(r.model)==cv(base)
def test_detection(base):
    r=apply_mitigations(base,['M18']); assert r.detection_only==('M18',) and r.time_factor==1 and r.model.permissions==base.permissions and cv(r.model)==cv(base)
def test_unknown(base):
    with pytest.raises(ValueError): apply_mitigations(base,['M99'])
def test_budget_reject(base):
    with pytest.raises(ValueError): apply_mitigations(base,['M18'],budget=1)
def test_subset_and_immutability(base):
    r=apply_mitigations(base,['M07','M10','M17','M07']); assert r.cost==15500
    assert len(cv(base))==24 and len(mc(base))==2 and len(base.permissions)==479 and len(base.trusts)==9
    assert r.model.raw==base.raw and r.model.goals==base.goals and r.model.scenarios==base.scenarios
    assert not r.model.allowed('H01','H20',3306)
