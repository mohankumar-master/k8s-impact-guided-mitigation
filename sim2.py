"""All 800 incidents by static evaluation: snapshots are built from the same objects, with the placement recorded in campaign 1."""
import json, random, sys, statistics as st, gzip, copy, itertools
from tenlab.mitigate import *
class Fake(Snapshot):
    def __init__(s, cfg, place, roles):
        o = objects(cfg); s.g = {k: [x for x in o if x['kind'] == k] for k in PL}
        s.g['ClusterRole'] += [r for r in roles if r['metadata']['name'] != 'lab-secret-reader']
        s.sas = sorted((x['metadata']['namespace'], x['metadata']['name']) for x in s.g['ServiceAccount']); s.sec = {(x['metadata']['namespace'], x['metadata']['name']): x['data']['v'] for x in s.g['Secret']}
        s.cm = sorted((x['metadata']['namespace'], x['metadata']['name']) for x in s.g['ConfigMap']); s.w = {}
        for x in s.g['Deployment']:
            m = x['metadata']; t = x['spec']['template']; sp = t['spec']; k = (m['namespace'], m['name'])
            s.w[k] = {'pod': m['name'], 'ip': '', 'node': place['/'.join(k)], 'sa': sp['serviceAccountName'], 'labels': t['metadata']['labels'], 'token': sp['automountServiceAccountToken'], 'limits': 'limits' in sp['containers'][0]['resources'], 'ports': [int(p) for p in sp['containers'][0]['env'][0]['value'].split(',')]}
        s.nsl = {n: {'kubernetes.io/metadata.name': n} for n in NSS}
if __name__ == '__main__':
    roles = [r for r in Api().items('ClusterRole') if r['metadata']['name'] in ('edit', 'view')]; json.dump(roles, open('results/m2/clusterroles.json', 'w'))
    place = {c['cfg']: c['placement'] for c in map(json.loads, open('results/m1/checks.jsonl'))}; out = open('results/m2/sim.jsonl', 'w')
    for name, cfg in configs().items():
        sn = Fake(cfg, place[name], roles); base = {str(b) for b in broken(sn, [])}; assert not base, base
        for kind, o in origins(sn):
            need = needed(kind, o, sn); r0, A0 = residual(Model(sn), kind, o, need); rd = sorted(k[1:] for k in A0 if k[0] == 'read-secret' and k[1] in TEN) + [k[1:] for k in need if k[0] == 'read-secret']; T = random.Random(name + str(o)).sample(sorted(rd), min(2, len(rd)))
            rec = {'cfg': name, 'kind': kind, 'origin': o, 'before': r0, 'high': sum(k[0] in HIGH for k in A0), 'tenants': len([x for x in tenants(A0, o[0]) if x in TEN]), 'touched': len(T), 's': {}}
            p = plan(sn, kind, o, T); q = {w: plan(sn, kind, o, T, weights={**{c: w for c in HIGH}, 'read-config': 1, 'reach': 1, 'degrade': 1})['after'] for w in (1, 10)}
            e = plan(sn, kind, o, T, method='exact') if p['candidates'] <= 8 else None
            rec['plan'] = {k: p[k] for k in ('before', 'after', 'floor', 'candidates', 'evaluations', 'ms')} | {'n': len(p['actions']) - 1, 'cost': sum(a['cost'] for a in p['actions'][:-1]), 'names': [a['name'] for a in p['actions']], 'w': q}
            if e: rec['exact'] = {'n': len(e['actions']) - 1, 'cost': sum(a['cost'] for a in e['actions'][:-1]), 'after': e['after'], 'ms': e['ms'], 'evaluations': e['evaluations']}
            rec['curve'] = []; S = []
            for a in p['actions'][:-1]:
                S.append(a); z = State(sn); [z.act(x['ops']) for x in S]; rec['curve'].append(residual(Model(z.sn), kind, o, need)[0])
            for s in STRATS:
                A = p['actions'] if s == 'TRIM' else strat(s, sn, kind, o, T); z = State(sn); [z.act(x['ops']) for x in A]; r, B = residual(Model(z.sn), kind, o, need)
                rec['s'][s] = {'after': r, 'high': sum(k[0] in HIGH for k in B), 'tenants': len([x for x in tenants(B, o[0]) if x in TEN]), 'broken': len(broken(sn, A)), 'ops': sum(len(x['ops']) for x in A)}
            out.write(json.dumps(rec) + '\n')
        print(name, flush=True)
