"""Synthetic objective tests only; no ACME baseline."""
import sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'script'))
from mitigation_selection import greedy, exhaustive

@pytest.mark.parametrize('method',[greedy,exhaustive])
def test_budget_and_no_change(method):
    p=method({'A':4,'B':6},0,lambda ids:10); assert p.selected==() and p.cost==0 and p.objective==10
@pytest.mark.parametrize('method',[greedy,exhaustive])
def test_unknown(method):
    with pytest.raises(ValueError):method({'A':1},1,lambda ids: None)

def test_overlap_and_exact():
    costs={'A':4,'B':3,'C':3}; effects={'A':{1,2,3,4,5},'B':{1,2,6},'C':{3,4,7}}
    def objective(ids):return 10-len(set().union(*(effects[i] for i in ids)))
    g=greedy(costs,6,objective); e=exhaustive(costs,6,objective)
    assert g.selected==('A',) and e.selected==('B','C') and e.objective<g.objective

def test_no_duplicate_effect():
    def f(ids):return 10 if not ids else 5
    p=greedy({'A':1,'B':1},2,f); assert p.selected==('A',) and p.cost==1
    p=exhaustive({'A':1,'B':1},2,f); assert p.selected==('A',) and p.cost==1
