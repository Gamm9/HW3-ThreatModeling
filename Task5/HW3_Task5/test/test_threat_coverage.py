import json, sys
from collections import Counter
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'script'))
import LOADER, STRIDE
from MITIGATE import apply_mitigations
from threat_coverage import candidates, coverage_type, candidate_rows, verify_baseline, compare

@pytest.fixture(scope='module')
def inputs():
    m=LOADER.build_model(); raw=json.loads((Path(__file__).resolve().parents[1]/'output/threat_table.json').read_text()); b=verify_baseline(m,raw)
    return m,raw,b

def test_baseline(inputs):
    m,raw,b=inputs
    assert len(b)==129 and Counter(t['status'] for t in b.values())=={'supported':74,'conditional':33,'hypothetical':22}

def test_bad_baseline(inputs):
    m,raw,_=inputs
    with pytest.raises(ValueError): verify_baseline(m,{**raw,'model_version':'mismatch'})

@pytest.mark.parametrize('text,expected',[('', 'no_candidate'),('M11 (partial)','partial_only'),('M18 (detection only)','detection_only'),('M03; M18 (detection only)','unqualified_candidate'),('M11 (partial); M18 (detection only)','partial_only')])
def test_candidate_types(inputs,text,expected):
    assert coverage_type(candidates(text,inputs[0].mitigations))==expected

def test_invalid_annotation(inputs):
    with pytest.raises(ValueError): candidates('M99',inputs[0].mitigations)
    with pytest.raises(ValueError): candidates('M07; M07',inputs[0].mitigations)

def test_candidate_counts(inputs):
    m,_,b=inputs; rows=candidate_rows(b,m.mitigations)
    assert Counter(t['coverage_class'] for t in rows)=={'unqualified_candidate':67,'no_candidate':46,'partial_only':6,'detection_only':10}
    assert sum(t['weak_candidate_coverage'] and t['status']=='supported' for t in rows)==29
    assert all(t['proposed_control'] for t in rows if t['weak_candidate_coverage'])

@pytest.mark.parametrize('ids',[[],['M14'],['M18']])
def test_no_structural_change(inputs,ids):
    m,_,b=inputs; r=apply_mitigations(m,ids); a={t['threat_id']:t for t in STRIDE.run(r.model).threats}
    assert set(a)==set(b) and all(a[k]['status']==v['status'] and a[k]['evidence']==v['evidence'] for k,v in b.items())

def test_full_catalogue(inputs):
    m,_,b=inputs; r=apply_mitigations(m,list(m.mitigations)); a={t['threat_id']:t for t in STRIDE.run(r.model).threats}
    rows=compare(b,a,set(r.selected),m.mitigations)
    assert Counter(t['status'] for t in a.values())=={'supported':18,'conditional':33,'hypothetical':25}
    assert Counter(t['change'] for t in rows)=={'same_status':51,'not_reelicited':54,'status_changed':24,'new':1}
    assert 'TH-H20-S-F3' in a and 'TH-H20-S-F3' not in b
    assert sum(t['status']=='supported' and not t['scenario_premise'] for t in a.values())==17
    assert all(t['proposed_control'] for t in rows if t['after_status'])
    assert all(t['risk_status']=='not_estimated' for t in rows)
    assert r.cost==246700
    assert len(STRIDE.run(m).threats)==129
