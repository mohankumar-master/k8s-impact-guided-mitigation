import json, statistics as st, random, collections, math
S = [json.loads(l) for l in open('results/m2/sim.jsonl')]; L = [json.loads(l) for l in open('results/m2/live.jsonl')]; ST = ['Pod deletion', 'Migration', 'Namespace lockdown', 'Fixed playbook', 'Harden everything', 'TRIM']; o = {}
o['sim'] = {}
for g, f in (('all', lambda r: 1), ('workload', lambda r: r['kind'] == 'workload'), ('identity', lambda r: r['kind'] == 'identity')):
    Q = [r for r in S if f(r)]; o['sim'][g] = {'n': len(Q), 'before': st.mean(r['before'] for r in Q), 'high': st.mean(r['high'] for r in Q), 'tenants': st.mean(r['tenants'] for r in Q), 's': {s: {**{k: st.mean(r['s'][s][k] for r in Q) for k in ('after', 'high', 'tenants', 'broken', 'ops')}, 'zero': st.mean(r['s'][s]['after'] == 0 for r in Q), 'zero_nobreak': st.mean(r['s'][s]['after'] == 0 and r['s'][s]['broken'] == 0 for r in Q)} for s in ST}}
E_ = [r for r in S if 'exact' in r]; o['plan'] = {'exact_n': len(E_), 'same_after': sum(r['exact']['after'] == r['plan']['after'] for r in E_), 'same_cost': sum(r['exact']['cost'] == r['plan']['cost'] and r['exact']['after'] == r['plan']['after'] for r in E_), 'ms_med': st.median(r['plan']['ms'] for r in S), 'ms_p95': sorted(r['plan']['ms'] for r in S)[int(.95 * len(S))], 'ms_max': max(r['plan']['ms'] for r in S), 'cand_max': max(r['plan']['candidates'] for r in S), 'actions': st.mean(r['plan']['n'] for r in S if r['kind'] == 'workload'), 'actions_id': st.mean(r['plan']['n'] for r in S if r['kind'] == 'identity'), 'nact': dict(collections.Counter(r['plan']['n'] for r in S if r['kind'] == 'workload')), 'w1': sum(r['plan']['w']['1'] == 0 for r in S), 'w10': sum(r['plan']['w']['10'] == 0 for r in S), 'zero': sum(r['plan']['after'] == 0 for r in S)}
nm = collections.Counter(n.split()[0] for r in S for n in r['plan']['names'][:-1]); o['plan']['kinds'] = dict(nm)
cur = [r for r in S if r['kind'] == 'workload' and r['before']]; o['curve'] = [st.mean((([r['before']] + r['curve']) + [r['curve'][-1] if r['curve'] else r['before']] * 9)[i] / r['before'] for r in cur) for i in range(7)]
cur = [r for r in S if r['kind'] == 'identity' and r['before']]; o['curve_id'] = [st.mean((([r['before']] + r['curve']) + [r['curve'][-1] if r['curve'] else r['before']] * 20)[i] / r['before'] for r in cur) for i in range(13)]
full = [c for c, n in collections.Counter(r['cfg'] for r in L).items() if n == 7]; L = [r for r in L if r['cfg'] in full]; o['live_n'] = len(full); o['live_runs'] = len(L); o['live'] = {}
def ci(v):
    g = random.Random(3); m = sorted(st.mean(g.choices(v, k=len(v))) for _ in range(3000)); return [m[75], m[2924]]
base = {r['cfg']: r for r in L if r['strategy'] == 'No action'}
for g, f in (('all', lambda r: 1), ('workload', lambda r: r['kind'] == 'workload'), ('identity', lambda r: r['kind'] == 'identity')):
    o['live'][g] = {}
    for s in ['No action'] + ST:
        Q = [r for r in L if r['strategy'] == s and f(r)]
        if not Q: continue
        o['live'][g][s] = {'n': len(Q), **{k: st.mean(r[k] for r in Q) for k in ('before', 'after', 'high_before', 'high_after', 'lost_own', 'lost_others', 'lost_ops', 'changes')}, 'after_ci': ci([r['after'] for r in Q]), 'lost_ci': ci([r['lost_own'] for r in Q]), 'dead': st.mean(len(r['broken']) for r in Q), 'dead_runs': sum(bool(r['broken']) for r in Q), 'release_broken': sum(any('release' in x for x in r['broken_list']) for r in Q), 't_ready': st.median(r['t_ready'] for r in Q), 't_act': st.median(r['t_act'] for r in Q), 't_plan': st.median(r['t_plan'] for r in Q), 'token': sum(r['token_valid'] for r in Q), 'stale': sum(r['stale_credentials'] for r in Q), 'touched': sum(len(r['touched']) for r in Q), 'tenants_before': st.mean(len(r['tenants_before']) for r in Q), 'tenants_after': st.mean(len([t for t in r['tenants_after'] if t not in ('platform', 'kube-system')]) for r in Q), 'zero': sum(r['after'] == 0 for r in Q)}
o['agree'] = {'model_ref': sum(r['after'] == r['model_after'] for r in L), 'pred': sum(r['after'] == r['predicted'] for r in L), 'n': len(L), 'diff': [(r['cfg'], r['strategy'], r['after'], r['predicted']) for r in L if r['after'] != r['predicted']][:12]}
def sign(a, b):   # exact two-sided sign test on paired incidents
    w = sum(x < y for x, y in zip(a, b)); l = sum(x > y for x, y in zip(a, b)); n = w + l; return [w, l, min(1, 2 * sum(math.comb(n, i) for i in range(min(w, l) + 1)) / 2 ** n) if n else 1]
g = lambda s, k: [next(r[k] for r in L if r['cfg'] == c and r['strategy'] == s) for c in full]
o['sign'] = {s: {k: sign(g('TRIM', k), g(s, k)) for k in ('after', 'lost_own', 'lost_others', 'changes')} for s in ST[:-1]} if full else {}
json.dump(o, open('results/m2/stats.json', 'w'), indent=1)
if __name__ == '__main__':
    print({k: o[k] for k in ('plan', 'curve', 'curve_id', 'live_n', 'agree')}); [print(s, {k: (round(x, 3) if isinstance(x, float) else x) for k, x in v.items()}) for s, v in o['live']['all'].items()]; print(json.dumps(o['sign']))
