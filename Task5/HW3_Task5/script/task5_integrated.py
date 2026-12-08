#!/usr/bin/env python3
"""Task 5 defensive control selection for the supplied ACME v5.1 model.
No network access. Exact subset comparison uses complete path enumeration and
monotone edge deletion / global time scaling, independently verified against AG.
"""
from pathlib import Path
from collections import Counter, defaultdict
from itertools import product
import csv, json, math, hashlib, time, sys
import numpy as np
import LOADER, STRIDE, acme_ag as AG
from MITIGATE import apply_mitigations, budget_limits, summarize
from mitigation_selection import greedy, exhaustive
from threat_coverage import verify_baseline, compare, csv_out, candidate_rows
ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'output/task5_final'
POLICIES = ('with_conditional','supported_only')
HORIZON = 24.0

def load_json(p): return json.loads(p.read_text())
def save_json(p,x): p.write_text(json.dumps(x,indent=2)+'\n')
def require(b,msg):
    if not b: raise ValueError(msg)

def close(a,b): return math.isclose(a,b,abs_tol=1e-10,rel_tol=1e-10)

class Assessment:
    def __init__(self, root=ROOT):
        self.root=root; self.network=load_json(root/'data/network.json')
        self.base=LOADER.build_model(root/'data/network.json', root/'data/assumptions.json')
        self.graph=AG.build_model(root)
        folder=root/'output/acme_ag'
        require(self.graph==load_json(folder/'acme_model.json'),'Regenerated Task 4 model differs')
        self.mapping=AG.mitigation_edge_map(self.graph,self.network)
        require(self.mapping==load_json(folder/'mitigation_edge_map.json'),'Regenerated mapping differs')
        require((root/'data/cve_effects_kb.json').read_bytes()==(root/'data/knowledge/cve_kb.json').read_bytes(),'CVE effect knowledge base differs from Task 2')
        self.costs={m['id']:m['cost'] for m in self.network['mitigations']}
        self.ids=sorted(self.costs); self.bits={m:1<<i for i,m in enumerate(self.ids)}
        self.edge_masks=defaultdict(int)
        self.edges={e['id']:e for e in self.graph['edges']}
        for mid, m in self.mapping.items():
            require(m['cost']==self.costs[mid],'Cost mismatch')
            require(set(m['disabled_edge_ids'])<=self.edges.keys(),'Unknown mapped edge')
            for e in m['disabled_edge_ids']: self.edge_masks[e]|=self.bits[mid]
            require(m['time_factor']==(2 if mid=='M14' else 1),'Unexpected time factor')
        self.pairs=list(product(self.graph['scenarios'],self.graph['goals']))
        self.baselines={}; self.records={}
        for policy in POLICIES:
            self.baselines[policy]=self.direct((),policy)
            filename='baseline_risk_supported_only.csv' if policy=='supported_only' else 'baseline_risk.csv'
            with (folder/filename).open() as f:
                stored={(x['scenario_id'],x['goal_id']):x for x in csv.DictReader(f) if float(x['horizon_h'])==HORIZON}
            require(len(stored)==6,'Missing official baseline rows')
            for key, r in self.baselines[policy].items():
                x=stored[key]; require(int(x['path_count'])==r['path_count'] and close(float(x['target_risk']),r['target_risk']),'Baseline mismatch')
            self.records[policy]={k:[(self.path_mask(p['edge_ids']),p['MTAO'],p['impact']) for p in r['paths']] for k,r in self.baselines[policy].items()}
        require(sum(x['path_count'] for x in self.baselines[POLICIES[0]].values())==546,'Unexpected reference path count')
        require(sum(x['path_count'] for x in self.baselines[POLICIES[1]].values())==28,'Unexpected supported path count')
    def path_mask(self,edges):
        mask=0
        for e in edges: mask |= self.edge_masks[e]
        return mask
    def subset_mask(self,ids):
        mask=0
        for mid in ids: mask|=self.bits[mid]
        return mask
    def controls(self,ids):
        disabled=set(); factor=1
        for mid in ids:
            disabled.update(self.mapping[mid]['disabled_edge_ids']); factor*=self.mapping[mid]['time_factor']
        return disabled,factor
    def direct(self,ids,policy,horizon=HORIZON,extra_disabled=()):
        disabled,factor=self.controls(ids); disabled.update(extra_disabled)
        result={}
        for s,g in self.pairs:
            r=AG.evaluate(self.graph,s,g,disabled=disabled,time_factor=factor,horizon=horizon,exclude_conditional=policy=='supported_only')
            require(not r['truncated'] and r['status']!='unknown' and close(r['target_risk'],r['exact_target_risk']),'Incomplete or inconsistent evaluation')
            result[s['id'],g['id']]=r
        return result
    def fast(self,ids,policy,horizon=HORIZON):
        mask=self.subset_mask(ids); factor=2 if mask & self.bits['M14'] else 1
        result={}
        for k,records in self.records[policy].items():
            surviving=[(h,i) for m,h,i in records if not m&mask]
            result[k]=(len(surviving),max((AG.score(h*factor,i,horizon)['risk'] for h,i in surviving),default=0.0))
        return result
    def objectives(self,policy,horizon=HORIZON):
        # For each scenario/goal: risk max over all surviving paths. Group paths by
        # identical control mask and retain shortest duration. Evaluate every subset.
        t=time.perf_counter(); subsets=np.arange(1<<len(self.ids),dtype=np.int32)
        factor=np.where(subsets & self.bits['M14'],2.0,1.0); total=np.zeros(len(subsets))
        for key, records in self.records[policy].items():
            impact=next(g['impact'] for g in self.graph['goals'] if g['id']==key[1])
            best_by_mask={}
            for m,h,i in records: best_by_mask[m]=min(h,best_by_mask.get(m,math.inf))
            best=np.full(len(subsets),np.inf)
            for m,h in best_by_mask.items(): np.minimum(best,h,out=best,where=(subsets&m)==0)
            total += -np.expm1(-horizon/(best*factor))*impact
        return total,time.perf_counter()-t
    def objective(self,results): return sum(x['target_risk'] for x in results.values())
    def verify(self,ids,policy,horizon=HORIZON):
        fast=self.fast(ids,policy,horizon); direct=self.direct(ids,policy,horizon)
        for k,(n,r) in fast.items():
            require(n==direct[k]['path_count'] and close(r,direct[k]['target_risk']),'Fast vs direct mismatch')
        return direct
    def structural_verify(self,ids):
        # Check mapped edge deletion against LOADER overlay without changing its inputs.
        result=apply_mitigations(self.base,ids)
        disabled,factor=self.controls(ids)
        actual=set()
        for e in self.graph['edges']:
            kind=e['kind']; h=e.get('dst_host')
            if kind in ('exploit','local_escalation') and e['cve'] not in {v['cve'] for v in result.model.hosts[h]['vulnerabilities']}: actual.add(e['id'])
            if kind=='misconfiguration' and e['misconfig'] not in {v['id'] for v in result.model.hosts[h]['misconfigurations']}: actual.add(e['id'])
            if kind in ('exploit','misconfiguration') and (e['src_host'],h,e['port']) not in result.model.permissions: actual.add(e['id'])
            if kind=='trust':
                if e['trust_id'] not in result.model.trusts: actual.add(e['id'])
                else:
                    before=self.base.trusts[e['trust_id']]; after=result.model.trusts[e['trust_id']]
                    if before['direct_path'] and not after['direct_path']: actual.add(e['id'])
                    # Respect Rebecca's stated cross-source assumption for T7/T8;
                    # all originally usable channels disappearing disables the step.
                    if before['channel_reachable_from'] and not after['channel_reachable_from']: actual.add(e['id'])
        require(actual==disabled,f'Structural mismatch {ids}: {actual^disabled}')
        require(result.time_factor==factor,'Time scaling mismatch')
        return result

def run(root=ROOT,out=OUT):
    out.mkdir(parents=True,exist_ok=True); start=time.perf_counter(); a=Assessment(root)
    budgets=budget_limits(a.base); plan_rows=[]; comparison=[]; sensitivity=[]; singles=[]; critical=[]; verify_rows=[]; cov=[]
    baseline_threats=verify_baseline(a.base,load_json(root/'output/threat_table.json'))
    baseline_hash=hashlib.sha256((root/'data/network.json').read_bytes()).hexdigest()
    plans={}; costs=a.costs
    for policy in POLICIES:
        obj,prep=a.objectives(policy)
        eval_fn=lambda ids: float(obj[a.subset_mask(ids)])
        greedy_eval=lambda ids: sum(r for _,r in a.fast(ids,policy).values())
        require(close(eval_fn(()),a.objective(a.baselines[policy])),'Objective baseline mismatch')
        for budget_pct,budget in budgets.items():
            for method,algo in [('greedy',greedy),('exact',exhaustive)]:
                plan=algo(costs,budget,greedy_eval if method=='greedy' else eval_fn); ids=plan.selected
                direct=a.verify(ids,policy); require(close(plan.objective,a.objective(direct)),'Plan verification mismatch')
                applied=a.structural_verify(ids); require(applied.cost==plan.cost<=budget,'Budget mismatch')
                key=f'{policy}_{budget_pct}_{method}'; plans[key]=(ids,policy,budget)
                base=a.baselines[policy]; n0=sum(x['path_count'] for x in base.values()); n1=sum(x['path_count'] for x in direct.values())
                plan_rows.append(dict(plan=key,policy=policy,budget_pct=budget_pct,method=method,selected=';'.join(ids),selection_order=';'.join(plan.selection_order),budget_eur=budget,spent_eur=plan.cost,unspent_eur=budget-plan.cost,baseline_risk=plan.baseline,residual_risk=plan.objective,risk_reduction=plan.baseline-plan.objective,paths_before=n0,paths_after=n1,subsets_evaluated=plan.evaluations,objective_precompute_seconds=prep if method=='exact' else 0.0,selection_seconds=plan.elapsed_seconds))
                for (s,g),r in direct.items():
                    b=base[s,g]; comparison.append(dict(plan=key,scenario=s,goal=g,baseline_risk=b['target_risk'],residual_risk=r['target_risk'],risk_reduction=b['target_risk']-r['target_risk'],paths_before=b['path_count'],paths_after=r['path_count'],status=r['status'],min_MTAO_before=b['exact_min_MTAO'],min_MTAO_after=r['exact_min_MTAO'],budget_eur=budget,spent_eur=plan.cost))
                for other in POLICIES:
                    for h in (24.,720.):
                        b=a.direct((),other,h); r=a.verify(ids,other,h)
                        sensitivity.append(dict(plan=key,evaluated_policy=other,horizon_h=h,baseline_risk=a.objective(b),residual_risk=a.objective(r),paths_before=sum(x['path_count'] for x in b.values()),paths_after=sum(x['path_count'] for x in r.values())))
                after={t['threat_id']:t for t in STRIDE.run(applied.model).threats}; diffs=compare(baseline_threats,after,set(ids),a.base.mitigations)
                folder=out/'plans'/key; folder.mkdir(parents=True,exist_ok=True)
                csv_out(folder/'threat_comparison.csv',diffs); csv_out(folder/'remaining_threats.csv',[r for r in diffs if r['after_status']]);
                save_json(folder/'structural_effects.json',summarize(a.base,applied))
                counts=Counter(t['status'] for t in after.values()); counts0=Counter(t['status'] for t in baseline_threats.values())
                cov.append(dict(plan=key,**{f'{s}_before':counts0[s] for s in ('supported','conditional','hypothetical')},**{f'{s}_after':counts[s] for s in ('supported','conditional','hypothetical')},supported_excluding_premise=sum(t['status']=='supported' and not t['scenario_premise'] for t in after.values()),remaining_supported_without_selected_unqualified=sum(r['after_status']=='supported' and r['selected_candidate_class']!='unqualified_candidate' for r in diffs),new_records=sum(r['change']=='new' for r in diffs)))
                verify_rows.append(dict(policy=policy,case=key,ids=';'.join(ids),result='PASS',method='direct AG enumeration, Dijkstra agreement, structural overlay and fast path masks'))
        # all single controls and selected overlap cases, independent direct validation
        for mid in a.ids:
            direct=a.verify((mid,),policy); a.structural_verify((mid,)); require(close(eval_fn((mid,)),a.objective(direct)),'Single control objective mismatch')
            b=a.baselines[policy]; singles.append(dict(policy=policy,mitigation=mid,cost_eur=costs[mid],risk_before=a.objective(b),risk_after=a.objective(direct),risk_reduction=a.objective(b)-a.objective(direct),paths_before=sum(x['path_count'] for x in b.values()),paths_after=sum(x['path_count'] for x in direct.values())))
            verify_rows.append(dict(policy=policy,case='single',ids=mid,result='PASS',method='direct AG and structural overlay'))
        for subset in [('M07','M09'),('M10','M11','M12'),('M14','M18'),tuple(a.ids)]:
            a.structural_verify(subset); r=a.verify(subset,policy); require(close(eval_fn(subset),a.objective(r)),'Combined objective mismatch'); verify_rows.append(dict(policy=policy,case='combination',ids=';'.join(subset),result='PASS',method='direct AG and structural overlay'))
        # Criticality analysis: count paths affected by removal, not operational exploitability.
        all_paths=[p for r in a.baselines[policy].values() for p in r['paths']]
        by_edge={e:{j for j,p in enumerate(all_paths) if e in p['edge_ids']} for e in a.edges if a.edges[e]['kind']!='implicit'}
        by_vuln=defaultdict(set)
        for e,ps in by_edge.items():
            ed=a.edges[e]
            if ed.get('cve'): by_vuln[ed['dst_host'],ed['cve']].update(ps)
        # Export ranked defensive criticality at host-CVE level, with edge rank aggregate only.
        for (host,cve),ps in sorted(by_vuln.items(),key=lambda kv:(-len(kv[1]),kv[0])):
            critical.append(dict(policy=policy,category='host_cve',host=host,vulnerability=cve,paths_broken=len(ps),paths_before=len(all_paths),fraction=len(ps)/len(all_paths)))
        largest=max(map(len,by_edge.values())); critical.append(dict(policy=policy,category='max_single_nonimplicit_edge',host='',vulnerability='',paths_broken=largest,paths_before=len(all_paths),fraction=largest/len(all_paths)))
        # Confirm path counts using actual deletion for all tied critical vulnerabilities.
        for (host,cve),ps in by_vuln.items():
            if len(ps)==max(map(len,by_vuln.values())):
                disabled=[eid for eid,e in a.edges.items() if e.get('dst_host')==host and e.get('cve')==cve]
                r=a.direct((),policy,extra_disabled=disabled); require(len(all_paths)-sum(x['path_count'] for x in r.values())==len(ps),'Critical removal mismatch')
    # Compare exact vs greedy and identical/no-op results. Baseline integrity check.
    for policy in POLICIES:
        for pct in budgets:
            rows=[r for r in plan_rows if r['policy']==policy and r['budget_pct']==pct]; require(rows[1]['residual_risk']<=rows[0]['residual_risk']+1e-10,'Exact worse than greedy')
    require(hashlib.sha256((root/'data/network.json').read_bytes()).hexdigest()==baseline_hash,'Original input mutated')
    for name,rows in [('mitigation_plans',plan_rows),('risk_comparison',comparison),('policy_horizon_sensitivity',sensitivity),('single_control_effects',singles),('critical_vulnerability',critical),('integration_checks',verify_rows),('residual_summary',cov)]: csv_out(out/f'{name}.csv',rows)
    cv=load_json(root/'output/cve_enriched.json'); scored={k:v['cvss_score'] for k,v in cv.items() if v.get('cvss_score') is not None}; highest=max(scored.values())
    save_json(out/'run_metadata.json',dict(network_sha256=baseline_hash,graph_sha256=hashlib.sha256((root/'output/acme_ag/acme_model.json').read_bytes()).hexdigest(),mitigation_map_sha256=hashlib.sha256((root/'output/acme_ag/mitigation_edge_map.json').read_bytes()).hexdigest(),threat_table_sha256=hashlib.sha256((root/'output/threat_table.json').read_bytes()).hexdigest(),horizon_hours=HORIZON,T_REF_hours=8,impact=5,objective='sum of six scenario-goal maximum path risks, equal weights',budgets=budgets,highest_cvss_score=highest,highest_cvss_cves=sorted(k for k,v in scored.items() if v==highest),python=sys.version.split()[0],numpy=np.__version__,networkx=AG.nx.__version__,integration_cases=len(verify_rows),elapsed_seconds=time.perf_counter()-start))
    for row in plan_rows: print(row['plan'],row['selected'],row['spent_eur'],row['residual_risk'],row['paths_after'],row['subsets_evaluated'])
    print('Integration cases:',len(verify_rows))

if __name__=='__main__': run()
