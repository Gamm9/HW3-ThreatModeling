import json
import math
from pathlib import Path
import pytest
from script.AG import build_graph, evaluate, score, precondition, postcondition

@pytest.fixture
def model():
    return json.loads((Path(__file__).parents[1]/'data/demo_states.json').read_text())

def run(model, **kwargs):
    return evaluate(model,model['scenarios'][0],model['goals'][0],**kwargs)

def test_score():
    assert score(24,5)['risk']==pytest.approx(5*(1-math.exp(-1)))

def test_parallel(model):
    r=run(model); assert r['path_count']==2
    assert r['target_risk']==max(p['risk'] for p in r['paths'])
    assert len({tuple(p['edge_ids']) for p in r['paths']})==2

def test_removal(model):
    assert run(model,disabled=['e4'])['status']=='unreachable'
    assert run(model,disabled=['e4'])['target_risk']==0

def test_time(model):
    assert run(model,time_factor=2)['target_risk']<run(model)['target_risk']

def test_cutoff(model):
    assert run(model,cutoff=1)['status']=='unknown'
    assert run(model,max_paths=1)['truncated']

def test_condition(model):
    edge=model['edges'][0]
    assert precondition('A',edge) and postcondition('A',edge)=='C'
    with pytest.raises(ValueError): postcondition('B',edge)

def test_invalid(model):
    model['edges'][0]['hours']=-1
    with pytest.raises(ValueError): build_graph(model)

def test_scenario(model):
    assert evaluate(model,model['scenarios'][1],model['goals'][0])['path_count']==1

def test_cycle(model):
    model['edges'].append({'id':'cycle','source':'C','target':'A','hours':1})
    assert run(model)['path_count']==2
