"""Task 5 selection algorithms; independent of the pending Task 4 evaluator.
The evaluator takes a tuple of mitigation IDs and returns a finite, nonnegative
objective value (lower is better). Unknown or truncated values must be rejected
by the adapter, not represented by zero. No ACME ranking is produced here.
"""
from dataclasses import dataclass
from itertools import combinations
from math import isfinite
from time import perf_counter

@dataclass(frozen=True)
class Plan:
    selected: tuple[str, ...]
    cost: int
    objective: float
    baseline: float
    evaluations: int
    elapsed_seconds: float
    selection_order: tuple[str, ...] = ()


def _setup(costs, budget, evaluate):
    if budget < 0 or any(c <= 0 for c in costs.values()):
        raise ValueError('Budget must be nonnegative and mitigation costs positive')
    cache = {}
    def score(ids):
        k = tuple(sorted(ids))
        if k not in cache:
            v = evaluate(k)
            if v is None or isinstance(v,bool) or not isfinite(v) or v < 0:
                raise ValueError('Missing or invalid objective: cannot optimize unestimated risk')
            cache[k] = float(v)
        return cache[k]
    return score, cache


def greedy(costs, budget, evaluate):
    """Largest positive marginal reduction/cost; ties by ID."""
    t = perf_counter(); score, cache = _setup(costs,budget,evaluate)
    selected = []; spent=0; base=current=score(())
    while True:
        choices=[]
        for mid in sorted(costs):
            if mid in selected or spent+costs[mid]>budget: continue
            new=score((*selected,mid)); gain=current-new
            if gain>0:
                choices.append((-gain/costs[mid], mid, new))
        if not choices: break
        _, mid, current=min(choices); selected.append(mid); spent+=costs[mid]
    return Plan(tuple(sorted(selected)),spent,current,base,len(cache),perf_counter()-t,tuple(selected))


def exhaustive(costs, budget, evaluate):
    """Exact for the supplied finite evaluator: score all affordable subsets.
    Runtime may be high with expensive evaluators; do not call it with unknown or
    truncated risk. No pruning based on presumed effectiveness is performed.
    Ties are resolved by lower cost then lexical IDs.
    """
    t=perf_counter(); score,cache=_setup(costs,budget,evaluate); ids=sorted(costs)
    base=score(()); best=(base,0,())
    for k in range(1,len(ids)+1):
        for subset in combinations(ids,k):
            cost=sum(costs[i] for i in subset)
            if cost<=budget:
                candidate=(score(subset),cost,subset)
                if candidate<best: best=candidate
    val,cost,selected=best
    return Plan(selected,cost,val,base,len(cache),perf_counter()-t)
