"""TRIM: impact-guided mitigation.
An incident names the identified workload or identity and the secrets that the audit log shows were read by it.
Every candidate action is a list of ordinary Kubernetes object changes, so the same action is evaluated on a copy of the snapshot and then applied to the cluster."""
import copy, itertools, json, time
from .impact import *
HIGH = ('control', 'identity', 'read-secret')
CI = [rr('apps', ['deployments'], ['get', 'list', 'watch', 'patch']), rr('', ['pods', 'services'], ['get', 'list']), rr('', ['configmaps'], ['get', 'list'])]
def contract_rules(ns, sa, sn):
    """Least rights that keep the recorded normal requests of an identity (union over the workloads that share it)."""
    if sa == 'deployer': return CI
    out = []
    for w, v in sorted(sn.w.items()):
        if w[0] == ns and v['sa'] == sa:
            for p in api_calls(*w): r, n = p.split('/')[-2:]; out.append(rr('', [r], ['get'], [n]))
    return out
def needed(kind, o, sn):
    """Assets the identified subject needs for normal work: never counted as residual impact."""
    N = {('identity', *o)} if kind == 'identity' else {('control', *o), ('identity', o[0], sn.w[o]['sa'])}
    if kind == 'workload': N |= {('read-secret' if p.split('/')[-2] == 'secrets' else 'read-config', o[0], p.split('/')[-1]) for p in api_calls(*o)}
    return N
class State:
    """Snapshot that can take object changes."""
    def __init__(s, sn): s.sn = copy.copy(sn); s.sn.g = {k: (list(v) if v else v) for k, v in sn.g.items()}; s.sn.w = {k: dict(v) for k, v in sn.w.items()}; s.sn.sec = dict(sn.sec); s.sn.sas = list(sn.sas)
    def act(s, ops):
        g = s.sn.g
        for op, o in ops:
            k = o['kind']; m = o['metadata']
            if op == 'rotate': s.sn.sec[(m['namespace'], m['name'])] = 'new:' + m['namespace'] + m['name']; continue
            if op == 'patchdep':
                w = s.sn.w[(m['namespace'], m['name'])]; sp = o['spec']['template']['spec']
                if 'automountServiceAccountToken' in sp: w['token'] = sp['automountServiceAccountToken']
                if 'containers' in sp: w['limits'] = True
                if 'serviceAccountName' in sp: w['sa'] = sp['serviceAccountName']
                continue
            if op in ('restart', 'revoke', 'cordon', 'scale0', 'quarantine', 'migrate'):
                if op == 'scale0': s.sn.w.pop((m['namespace'], m['name']), None)
                continue
            if k == 'ServiceAccount' and op == 'apply': s.sn.sas = sorted(set(s.sn.sas) | {(m['namespace'], m['name'])})
            g[k] = [x for x in g[k] if (x['metadata'].get('namespace'), x['metadata']['name']) != (m.get('namespace'), m['name'])] + ([o] if op == 'apply' else [])
        return s
def bindings_of(sn, sa):
    return [(k, b) for k in ('RoleBinding', 'ClusterRoleBinding') for b in sn.g[k] if any(x['kind'] == 'ServiceAccount' and (x.get('namespace', b['metadata'].get('namespace')), x['name']) == sa for x in b.get('subjects') or [])]
Act = lambda name, ops, cost: {'name': name, 'ops': ops, 'cost': cost}
def D(kind, ns, name): return {'kind': kind, 'metadata': {'namespace': ns, 'name': name} if ns else {'name': name}}
def narrow(sn, i):
    ns, sa = i; rules = contract_rules(ns, sa, sn); ops = []
    if rules: ops += [('apply', M('Role', R + '/v1', ns, 'trim-' + sa, rules=rules)), ('apply', bind(ns, 'trim-' + sa, ns, sa, 'Role', 'trim-' + sa))]
    ops += [('delete', D(k, b['metadata'].get('namespace'), b['metadata']['name'])) for k, b in bindings_of(sn, i) if not b['metadata']['name'].startswith('trim-')]
    return Act(f'narrow {ns}/{sa}', ops, 1)
def split(sn, w):
    """Own identity for a workload that shares one with others, holding only its own recorded requests."""
    if sum(v['sa'] == sn.w[w]['sa'] and k[0] == w[0] for k, v in sn.w.items()) < 2: return Act('', [], 0)
    ns, a = w; sa = 'trim-' + a; rules = [rr('', [p.split('/')[-2]], ['get'], [p.split('/')[-1]]) for p in api_calls(*w)]
    ops = [('apply', M('ServiceAccount', 'v1', ns, sa))] + ([('apply', M('Role', R + '/v1', ns, sa + '-own', rules=rules)), ('apply', bind(ns, sa + '-own', ns, sa, 'Role', sa + '-own'))] if rules else [])
    return Act('own identity %s/%s' % w, ops + [('patchdep', {'kind': 'Deployment', 'metadata': {'namespace': ns, 'name': a}, 'spec': {'template': {'spec': {'serviceAccountName': sa}}}})], 2)
def isolate(w): return Act('allow-only-dependencies %s/%s' % w, [('apply', contract_policy(*w, name='trim-' + w[1]))], 1)
def harden(sn, w):
    v = sn.w[w]; sp = {}
    if v['token'] and not api_calls(*w): sp['automountServiceAccountToken'] = False
    if not v['limits']: sp['containers'] = [{'name': 'c', 'resources': {'limits': {'cpu': '200m', 'memory': '48Mi'}}}]
    return Act('harden %s/%s' % w, [('patchdep', {'kind': 'Deployment', 'metadata': {'namespace': w[0], 'name': w[1]}, 'spec': {'template': {'spec': sp}}})] if sp else [], 2)
def twins(sn, secs): return sorted({x for s in secs for x, f in sn.sec.items() if f == sn.sec[s]})
def refresh(kind, o, sn, touched):
    """Actions that end the running incident itself; they do not change what a second compromise could reach."""
    ops = [('rotate', D('Secret', *x)) for x in twins(sn, touched)]
    ops += [('revoke', D('ServiceAccount', *(o if kind == 'identity' else (o[0], sn.w[o]['sa']))))] if kind == 'identity' else [('restart', D('Deployment', *o))]
    return Act('replace and rotate', ops, 1)
W = {**{c: 3 for c in HIGH}, 'read-config': 1, 'reach': 1, 'degrade': 1}
def residual(ac, kind, o, need, weights=W):
    if kind == 'workload' and o not in ac.sn.w: return 0, {}
    own = {('identity', o[0], 'trim-' + o[1])}   # identity created for this workload by the plan itself
    A = {k: v for k, v in closure(ac, o, kind).items() if k not in need and k not in own}; return sum(weights[k[0]] for k in A), A
def candidates(sn, A, kind, o):
    ids = sorted({k[1:] for k in A if k[0] == 'identity'} | ({o} if kind == 'identity' else set())); ws = sorted({k[1:] for k in A if k[0] == 'control'} | ({o} if kind == 'workload' else set()))
    c = [narrow(sn, i) for i in ids if i[0] in TEN] + [isolate(w) for w in ws if w[0] in TEN] + [harden(sn, w) for w in ws if w[0] in TEN] + [split(sn, w) for w in ws if w[0] in TEN]
    sh = sorted({tuple(twins(sn, [k[1:]])) for k in A if k[0] == 'read-secret' and k[1] in TEN})
    c += [Act('separate credential ' + x[0][1], [('rotate', D('Secret', *y)) for y in x], 1) for x in sh if len({y[0] for y in x}) > 1]
    return [a for a in c if a['ops']]
def plan(sn, kind, o, touched=(), weights=W, method='greedy', budget=99):
    """Smallest set of contract-preserving changes that removes the avoidable impact."""
    t = time.perf_counter(); need = needed(kind, o, sn); m = Model(sn); r0, A = residual(m, kind, o, need, weights); full = closure(m, o, kind); C = candidates(sn, full, kind, o); ev = 0
    def score(S):
        nonlocal ev; ev += 1; st = State(sn)
        for a in S: st.act(a['ops'])
        return residual(Model(st.sn), kind, o, need, weights)[0]
    floor = score(C); S, r = [], r0
    if method == 'greedy':
        while r > 0 and len(S) < min(budget, len(C)):
            b = min(((score(S + [a]), a['cost'], a['name'], a) for a in C if a not in S), key=lambda x: x[:3])
            if b[0] >= r:   # no single action helps: take the pair that does
                P = min(((score(S + [a, c]), a['cost'] + c['cost'], a['name'], a, c) for a, c in itertools.combinations([x for x in C if x not in S], 2)), key=lambda x: x[:3], default=None)
                if P is None or P[0] >= r: break
                S += [P[3], P[4]]; r = P[0]
            else: S.append(b[3]); r = b[0]
        if r > floor: S, r = sorted(C, key=lambda a: (a['cost'], a['name'])), floor   # stuck: start from every candidate and remove
        for a in sorted(S, key=lambda a: -a['cost']):   # drop actions made redundant by later ones
            if score([x for x in S if x is not a]) <= r: S = [x for x in S if x is not a]
    else:
        best = min(((score(list(x)), sum(a['cost'] for a in x), len(x), [a['name'] for a in x]) for n in range(len(C) + 1) for x in itertools.combinations(C, n)))
        r = best[0]; S = [a for a in C if a['name'] in best[3]]
    return {'actions': S + [refresh(kind, o, sn, touched)], 'before': r0, 'after': r, 'floor': floor, 'candidates': len(C), 'evaluations': ev, 'ms': (time.perf_counter() - t) * 1000}
# ---- strategies used for comparison -------------------------------------------------------------
def strat(name, sn, kind, o, touched):
    ns = o[0]; sa = o if kind == 'identity' else (ns, sn.w[o]['sa'])
    if name == 'Pod deletion': return [Act('restart', [('restart', D('Deployment', *o))] if kind == 'workload' else [('restart', D('Deployment', ns, a)) for a in APPS], 1)]
    if name == 'Migration': return [Act('migrate', [('migrate', D('Deployment', *o))] if kind == 'workload' else [('migrate', D('Deployment', ns, a)) for a in APPS], 1)]
    if name == 'Namespace lockdown':
        return [Act('deny all', [('apply', M('NetworkPolicy', 'networking.k8s.io/v1', ns, 'trim-lockdown', spec={'podSelector': {}, 'policyTypes': ['Ingress', 'Egress']}))] + [('delete', D('NetworkPolicy', ns, p['metadata']['name'])) for p in sn.g['NetworkPolicy'] if p['metadata']['namespace'] == ns]
                    + [('delete', D('RoleBinding', ns, b['metadata']['name'])) for b in sn.g['RoleBinding'] if b['metadata']['namespace'] == ns], 1)]
    if name == 'Fixed playbook':   # quarantine network of the workload, remove every binding of its identity, replace the pod, cordon the node
        q = [('apply', M('NetworkPolicy', 'networking.k8s.io/v1', ns, 'trim-quarantine', spec={'podSelector': {'matchLabels': {'app': o[1]}}, 'policyTypes': ['Ingress', 'Egress']}))] + [('delete', D('NetworkPolicy', ns, 'np-' + o[1]))] * any(p['metadata']['namespace'] == ns and p['metadata']['name'] == 'np-' + o[1] for p in sn.g['NetworkPolicy']) if kind == 'workload' else []
        return [Act('playbook', q + [('delete', D(k, b['metadata'].get('namespace'), b['metadata']['name'])) for k, b in bindings_of(sn, sa)] + ([('migrate', D('Deployment', *o))] if kind == 'workload' else [('revoke', D('ServiceAccount', *o))]), 1)]
    if name == 'Harden everything':
        ids = [x for x in sn.sas if x[0] in TEN]; ws = [w for w in sn.w if w[0] in TEN]
        return [a for a in [narrow(sn, i) for i in ids] + [isolate(w) for w in ws] + [harden(sn, w) for w in ws] + [split(sn, w) for w in ws] if a['ops']] + [refresh(kind, o, sn, [x for x in sn.sec if x[0] in TEN])]
    if name == 'TRIM': return plan(sn, kind, o, touched)['actions']
STRATS = ['Pod deletion', 'Migration', 'Namespace lockdown', 'Fixed playbook', 'Harden everything', 'TRIM']
def broken(sn, acts):
    """Declared dependencies and recorded API requests that stop working after the actions (predicted)."""
    st = State(sn)
    for a in acts: st.act(a['ops'])
    m = Model(st.sn); bad = []
    for a, b, p in edges():
        if a not in st.sn.w or b not in st.sn.w or not m.reach(a, b, p): bad.append(('call', a, b, p))
    for t in TEN:
        if not all(m.can((t, 'deployer'), 'dep_patch', n) for n in [t]): bad.append(('release', t))
    for w, v in sn.w.items():
        for c in api_calls(*w):
            r = c.split('/'); q = {'pods': None, 'secrets': 'sec_get', 'configmaps': 'cm_get'}[r[-1] if r[-1] == 'pods' else r[-2]]
            if q is None: continue
            pol = [p for p in m.np.get(w[0], []) if 'Egress' in p['policyTypes'] and m._m(p.get('podSelector'), v['labels'])]
            if (pol and not any(x.get('to') and any('ipBlock' in y for y in x['to']) for p in pol for x in p.get('egress') or [])) or w not in st.sn.w or not m.can((w[0], v['sa']), q, w[0], r[-1]): bad.append(('api', w, c))
    return bad
