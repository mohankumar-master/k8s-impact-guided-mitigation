"""Tenant-aware impact analysis.
Snapshot : read-only copy of configuration (roles, bindings, policies, placement, credential fingerprints).
Model    : answers access questions from the snapshot only.
Reference: answers the same questions by asking the API server (SubjectAccessReview) and by opening TCP connections between the lab's own pods.
closure  : from an identified identity or workload to the set of assets it can affect, each with owner, class, plane and distance."""
import hashlib, json, subprocess, select, os, time
from collections import deque, Counter
from .lab import *
NSS = ['platform'] + TEN + ['kube-system']
Q = {'sec_list': ('list', '', 'secrets', ''), 'sec_get': ('get', '', 'secrets', ''), 'cm_list': ('list', '', 'configmaps', ''), 'cm_get': ('get', '', 'configmaps', ''),
     'pod_create': ('create', '', 'pods', ''), 'pod_exec': ('create', '', 'pods', 'exec'), 'pod_delete': ('delete', '', 'pods', ''), 'dep_create': ('create', 'apps', 'deployments', ''), 'dep_patch': ('patch', 'apps', 'deployments', ''), 'dep_update': ('update', 'apps', 'deployments', ''), 'dep_delete': ('delete', 'apps', 'deployments', ''),
     'token': ('create', '', 'serviceaccounts', 'token'), 'imp': ('impersonate', '', 'serviceaccounts', '')}
class Snapshot:
    def __init__(s, api):
        t = time.time(); f = {k: api.ex.submit(api.items, k) for k in PL}; g = {k: v.result() for k, v in f.items()}; s.g = g
        s.sas = sorted((x['metadata']['namespace'], x['metadata']['name']) for x in g['ServiceAccount'] if x['metadata']['namespace'] in NSS[:-1] and x['metadata']['name'] != 'default')
        fp = lambda x: hashlib.sha256(json.dumps(x.get('data') or {}, sort_keys=True).encode()).hexdigest()[:12]
        s.sec = {(x['metadata']['namespace'], x['metadata']['name']): fp(x) for x in g['Secret'] if x['metadata']['namespace'] in NSS}   # only fingerprints are kept
        s.cm = sorted((x['metadata']['namespace'], x['metadata']['name']) for x in g['ConfigMap'] if x['metadata']['namespace'] in NSS and x['metadata']['name'] != 'kube-root-ca.crt')
        g['Secret'] = None; s.w = {}
        for x in g['Pod']:
            m = x['metadata']; sp = x['spec']
            if m['namespace'] in NSS[:-1] and not m.get('deletionTimestamp') and x['status'].get('phase') == 'Running':
                s.w[(m['namespace'], m['labels']['app'])] = {'pod': m['name'], 'ip': x['status']['podIP'], 'node': sp['nodeName'], 'sa': sp['serviceAccountName'], 'labels': m['labels'], 'token': sp.get('automountServiceAccountToken', True), 'limits': all('limits' in c['resources'] for c in sp['containers']),
                     'ports': [int(p) for p in next(e['value'] for e in sp['containers'][0]['env'] if e['name'] == 'PORTS').split(',')]}
        s.nsl = {x['metadata']['name']: x['metadata'].get('labels', {}) for x in g['Namespace']}; s.ms = (time.time() - t) * 1000
class Model:
    """Static evaluation of RBAC and NetworkPolicy."""
    def __init__(s, sn, rbac=True, net=True):
        s.sn = sn; s.useR, s.useN = rbac, net; g = sn.g; s.n = 0
        role = {('Role', x['metadata']['namespace'], x['metadata']['name']): x.get('rules') or [] for x in g['Role']}; role.update({('ClusterRole', None, x['metadata']['name']): x.get('rules') or [] for x in g['ClusterRole']})
        s.by = {}
        for b in g['RoleBinding'] + g['ClusterRoleBinding']:
            ns = b['metadata'].get('namespace'); rf = b['roleRef']; ru = role.get((rf['kind'], ns if rf['kind'] == 'Role' else None, rf['name']), [])
            for x in b.get('subjects') or []:
                k = ('SA', x.get('namespace', ns), x['name']) if x['kind'] == 'ServiceAccount' else (x['kind'], x['name'])
                s.by.setdefault(k, []).append((ns, ru, b['metadata']['name']))
        s.np = {}
        for p in g['NetworkPolicy']: s.np.setdefault(p['metadata']['namespace'], []).append(p['spec'])
        s.memo = {}
    def grants(s, sa):
        return [x for k in (('SA',) + sa, ('User', 'system:serviceaccount:%s:%s' % sa), ('Group', 'system:serviceaccounts'), ('Group', 'system:serviceaccounts:' + sa[0]), ('Group', 'system:authenticated')) for x in s.by.get(k, [])]
    def can(s, sa, q, ns, name=''):
        if not s.useR: return False
        k = (sa, q, ns, name)
        if k not in s.memo:
            v, g, r, sub = Q[q]; full = r + ('/' + sub if sub else '')
            s.memo[k] = any((bn is None or bn == ns) and any((v in x['verbs'] or '*' in x['verbs']) and (g in x.get('apiGroups', []) or '*' in x.get('apiGroups', [])) and (full in x.get('resources', []) or '*' in x.get('resources', []) or (sub and '*/' + sub in x.get('resources', [])))
                        and (not x.get('resourceNames') or name in x['resourceNames']) for x in ru) for bn, ru, _ in s.grants(sa))
        return s.memo[k]
    def _m(s, sel, lab):
        sel = sel or {}; ok = all(lab.get(k) == v for k, v in (sel.get('matchLabels') or {}).items())
        for e in sel.get('matchExpressions') or []:
            v = lab.get(e['key']); o = e['operator']; ok &= {'In': v in e.get('values', []), 'NotIn': v not in e.get('values', []), 'Exists': v is not None, 'DoesNotExist': v is None}[o]
        return ok
    def side(s, me, ot, port, d):
        W = s.sn.w; pol = [p for p in s.np.get(me[0], []) if d in p['policyTypes'] and s._m(p.get('podSelector'), W[me]['labels'])]
        if not pol: return True
        for p in pol:
            for r in p.get(d.lower()) or []:
                if r.get('ports') and not any(x.get('port') == port and x.get('protocol', 'TCP') == 'TCP' for x in r['ports']): continue
                pe = r.get('from' if d == 'Ingress' else 'to')
                if not pe: return True
                for x in pe:
                    if 'ipBlock' in x: continue
                    nsok = s._m(x['namespaceSelector'], s.sn.nsl[ot[0]]) if 'namespaceSelector' in x else ot[0] == me[0]
                    if nsok and s._m(x.get('podSelector'), W[ot]['labels']): return True
        return False
    def reach(s, a, b, port): return s.useN and s.side(a, b, port, 'Egress') and s.side(b, a, port, 'Ingress')
class Reference(Model):
    """Every answer comes from the running cluster."""
    def __init__(s, api, sn, session): s.sn, s.api = sn, api; s.memo = {}; s.nets = {}; s.useR = s.useN = True; s._load(session)
    def ask(s, k):
        sa, q, ns, name = k; v, g, r, sub = Q[q]
        b = {'apiVersion': 'authorization.k8s.io/v1', 'kind': 'SubjectAccessReview', 'spec': {'user': 'system:serviceaccount:%s:%s' % sa, 'groups': ['system:serviceaccounts', 'system:serviceaccounts:' + sa[0], 'system:authenticated'], 'resourceAttributes': {'namespace': ns, 'verb': v, 'group': g, 'resource': r, 'subresource': sub, 'name': name}}}
        return s.api('POST', '/apis/authorization.k8s.io/v1/subjectaccessreviews', b).json()['status']['allowed']
    def questions(s):
        ks = [(sa, q, ns, '') for sa in s.sn.sas for q in Q for ns in NSS]
        return ks + [(sa, 'sec_get', n, x) for sa in s.sn.sas for n, x in s.sn.sec] + [(sa, 'cm_get', n, x) for sa in s.sn.sas for n, x in s.sn.cm]
    def _load(s, session):
        t = time.time(); ks = s.questions(); s.memo = dict(zip(ks, s.api.ex.map(s.ask, ks))); s.t_sar = time.time() - t
        t = time.time(); W = s.sn.w; s.nets = session.matrix(W); s.t_net = time.time() - t
    def can(s, sa, q, ns, name=''): return s.memo[(sa, q, ns, name)]
    def reach(s, a, b, port): return s.nets[(a, b, port)]
class Session:
    """TCP reachability between the lab's own pods; each question is asked through kubectl exec inside the source pod."""
    def matrix(s, W, srcs=None, t=700, tries=3):
        out = {}; ps = {}
        for a in srcs or W:
            qs = [(a, b, p) for b in W if b != a for p in W[b]['ports']]
            pr = subprocess.Popen(['kubectl', '--kubeconfig', KC, 'exec', '-i', '-n', a[0], W[a]['pod'], '--', '/app', 'check'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            pr.stdin.write(json.dumps({'t': t, 'p': [{'i': i, 'a': f"{W[q[1]]['ip']}:{q[2]}"} for i, q in enumerate(qs)]}) + '\n'); pr.stdin.close(); ps[a] = (qs, pr)
        bad = []
        for a, (qs, pr) in ps.items():
            l = pr.stdout.readline(); pr.wait()
            if not l: bad.append(a); continue
            r = json.loads(l); out.update({q: bool(r[str(i)]) for i, q in enumerate(qs)})
        if bad:
            if not tries: raise RuntimeError(bad)
            time.sleep(1); out.update(s.matrix(W, bad, t, tries - 1))
        return out
DECL = {(a, b, p) for a, b, p in edges()}
def closure(ac, origin, kind='workload', plane=('api', 'net', 'node', 'cred'), hops=99):
    """Breadth-first fixed point. Asset = (class, namespace, name). Value = (distance, plane, via)."""
    sn = ac.sn; A = {}; dq = deque()
    def add(cls, ns, name, d, pl, via):
        k = (cls, ns, name)
        if k not in A and d <= hops:
            A[k] = (d, pl, via)
            if cls in ('identity', 'control'): dq.append(k)
            if cls == 'read-secret' and 'cred' in plane:
                for (n2, x2), f in sn.sec.items():
                    if (n2, x2) != (ns, name) and f == sn.sec[(ns, name)]: add('read-secret', n2, x2, d, 'cred', k)
    add('identity' if kind == 'identity' else 'control', *origin, 0, 'origin', None)
    while dq:
        k = dq.popleft(); cls, ns0, nm = k; d = A[k][0] + 1
        if cls == 'control':
            w = sn.w[(ns0, nm)]
            if 'api' in plane and w['token']: add('identity', ns0, w['sa'], d - 1 if d == 1 else d, 'api', k)
            if 'net' in plane:
                for b in sn.w:
                    if b != (ns0, nm):
                        for p in sn.w[b]['ports']:
                            if ((ns0, nm), b, p) not in DECL and ac.reach((ns0, nm), b, p): add('reach', b[0], f'{b[1]}:{p}', d, 'net', k)
            if 'node' in plane and not w['limits']:
                for b, v in sn.w.items():
                    if b != (ns0, nm) and v['node'] == w['node']: add('degrade', b[0], b[1], d, 'node', k)
        else:
            i = (ns0, nm)
            for ns in NSS:
                c = lambda q, name='': ac.can(i, q, ns, name)
                build = c('pod_create') or c('dep_create') or c('dep_patch') or c('dep_update')
                for x in [x for x in sn.sec if x[0] == ns]:
                    if build or c('sec_list') or c('sec_get', x[1]): add('read-secret', *x, d, 'api', k)
                for x in [x for x in sn.cm if x[0] == ns]:
                    if build or c('cm_list') or c('cm_get', x[1]): add('read-config', *x, d, 'api', k)
                if build or c('token') or c('imp'):
                    for x in sn.sas:
                        if x[0] == ns: add('identity', *x, d, 'api', k)
                if c('pod_exec') or c('dep_patch') or c('dep_update'):
                    for x in sn.w:
                        if x[0] == ns: add('control', *x, d, 'api', k)
                if c('dep_delete') or c('pod_delete'):
                    for x in sn.w:
                        if x[0] == ns: add('degrade', *x, d, 'api', k)
    return A
def tenants(A, own): return {k[1] for k in A if k[1] != own}
METHODS = {'Namespace scope': None, 'Direct permissions': dict(plane=('api',), hops=1), 'Network reachability': dict(plane=('net',)), 'Permission closure': dict(plane=('api',)), 'TenScope': dict()}
def namespace_scope(sn, o):
    n = o[0]; return {('control', *x): 0 for x in sn.w if x[0] == n} | {('identity', *x): 0 for x in sn.sas if x[0] == n} | {('read-secret', *x): 0 for x in sn.sec if x[0] == n} | {('read-config', *x): 0 for x in sn.cm if x[0] == n} | \
        {('reach', n, f'{x[1]}:{p}'): 0 for x, v in sn.w.items() if x[0] == n and x != o for p in v['ports'] if (o, x, p) not in DECL} | {('degrade', *x): 0 for x in sn.w if x[0] == n and x != o}
def origins(sn): return [('workload', w) for w in sorted(sn.w) if w[0] in TEN] + [('identity', (t, 'deployer')) for t in TEN]
