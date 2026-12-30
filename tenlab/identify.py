"""Breach identification from Kubernetes audit events (Metadata level).
Contract: what each identity normally asks the API server for, learned from a clean period.
Evidence: a request outside the contract counts by how rare it is among all identities (peers); evidence of distinct requests is summed per identity over a window."""
import collections, datetime, math, re
import numpy as np
SA = 'system:serviceaccount:'
def norm(e):
    if e.get('user') is None or 'username' not in e['user']: return None
    o = e.get('objectRef') or {}; u = e['user']['username']; own = u.split(':')[2] if u.startswith(SA) else None; ns = o.get('namespace')
    t = e.get('requestReceivedTimestamp'); t = datetime.datetime.fromisoformat(t.replace('Z', '+00:00')).timestamp()
    res = o.get('resource'); code = (e.get('responseStatus') or {}).get('code', 200)
    sc = 'path' if res is None else 'cluster' if not ns else 'own' if ns == own else 'other'
    return {'t': t, 'u': u, 'verb': e['verb'], 'res': res or 'nonresource', 'sub': o.get('subresource') or '', 'scope': sc, 'ns': ns, 'name': o.get('name'), 'denied': code == 403, 'code': code, 'label': e.get('label'), 'id': e.get('auditID')}
def tok(x): return (x['verb'], x['res'], x['sub'], x['scope'], x['denied'])
TENANT = lambda u: u.startswith(SA) and not u.startswith(SA + 'kube-system:')
class TenScopeID:
    """names=True adds the object name for reads of secrets and configuration (first read of an object never read before)."""
    def __init__(s, window=300, names=True, rarity=True, accumulate=True, k=2): s.k = k; s.W, s.names, s.rar, s.acc = window, names, rarity, accumulate
    def fit(s, X):
        s.c = collections.defaultdict(set); s.objs = collections.defaultdict(set); s.users = collections.defaultdict(set)
        for x in X:
            s.c[x['u']].add(tok(x)); s.users[tok(x)].add(x['u'])
            if x['name']: s.objs[x['u']].add((x['res'], x['ns'], x['name']))
        s.N = len([u for u in s.c if u.startswith(SA)]) or 1
        # threshold: more than k requests of the rarest kind can contribute (k = 2, fixed on the pilot recording)
        s.tau = s.k * math.log(s.N + 2) + 1e-9 if s.acc else 1e-9; return s
    def ev(s, x):
        k = tok(x)
        if k not in s.c.get(x['u'], ()):
            n = len([u for u in s.users.get(k, ()) if u.startswith(SA)]); w = math.log((s.N + 2) / (n + 1)) if s.rar else math.log(s.N + 2)
            return k, w
        if s.names and x['res'] in ('secrets', 'configmaps') and x['name'] and (x['res'], x['ns'], x['name']) not in s.objs[x['u']]: return k + (x['ns'], x['name']), 0.5 * math.log(s.N + 2)
        return None, 0
    def run(s, X):
        """Returns one flag per event: part of an open case at the time it is read (online), and the opening time per identity."""
        buf = collections.defaultdict(dict); openu = {}; f = []
        for x in X:
            if not TENANT(x['u']): f.append(False); continue
            k, w = s.ev(x); b = buf[x['u']]
            if k: b.setdefault(k, (x['t'], w)); 
            for q in [q for q, v in b.items() if x['t'] - v[0] > s.W]: del b[q]
            sc = sum(v[1] for v in b.values())
            if k and sc > s.tau: openu.setdefault(x['u'], x['t'])
            f.append(bool(k) and x['u'] in openu)
        s.open = openu; return f
def sigma(X, which='all'):
    """The published rules of the dataset that can be evaluated on Metadata-level events."""
    f = []
    for x in X:
        sa = x['u'].startswith(SA); ks = x['u'].startswith(SA + 'kube-system:'); eso = x['u'].startswith(SA + 'external-secrets:')
        r = {'enum': sa and x['verb'] == 'create' and x['res'] == 'selfsubjectrulesreviews', 'token': sa and not ks and x['verb'] == 'create' and x['res'] == 'serviceaccounts' and x['sub'] == 'token',
             'forbidden': x['code'] == 403, 'exec': sa and not ks and x['res'] == 'pods' and x['sub'] in ('exec', 'attach'), 'secret': sa and not ks and not eso and x['res'] == 'secrets' and x['verb'] in ('get', 'list', 'watch')}
        f.append(any(v for k, v in r.items() if which == 'all' or k in ('enum', 'token', 'forbidden')))
    return f
def feats(X, voc):
    M = np.zeros((len(X), len(voc) + 1)); 
    for i, x in enumerate(X):
        for k in (('v', x['verb']), ('r', x['res']), ('s', x['sub']), ('c', x['scope']), ('d', x['denied']), ('u', x['u'])):
            M[i, voc.get(k, len(voc))] += 1
    return M
def vocab(X):
    v = {}
    for x in X:
        for k in (('v', x['verb']), ('r', x['res']), ('s', x['sub']), ('c', x['scope']), ('d', x['denied']), ('u', x['u'])): v.setdefault(k, len(v))
    return v
def mlmodels(tr, te, seed=0):
    from sklearn.ensemble import IsolationForest
    from sklearn.neighbors import LocalOutlierFactor
    from sklearn.svm import OneClassSVM
    tr = [x for x in tr if TENANT(x['u'])]; idx = [i for i, x in enumerate(te) if TENANT(x['u'])]; v = vocab(tr); A = feats(tr, v); B = feats([te[i] for i in idx], v); out = {}
    for n, m in (('Isolation Forest', IsolationForest(n_estimators=300, contamination=0.01, random_state=seed)), ('Local outlier factor', LocalOutlierFactor(n_neighbors=20, novelty=True, contamination=0.01)), ('One-class SVM', OneClassSVM(nu=0.01, gamma='scale'))):
        p = m.fit(A).predict(B); f = [False] * len(te)
        for i, q in zip(idx, p): f[i] = q == -1
        out[n] = f
    return out
def metrics(X, f, pos='attacker'):
    y = [x['label'] == pos for x in X]; tp = sum(a and b for a, b in zip(y, f)); fp = sum((not a) and b for a, b in zip(y, f)); fn = sum(a and not b for a, b in zip(y, f))
    p = tp / (tp + fp) if tp + fp else 0; r = tp / (tp + fn) if tp + fn else 0; at = [i for i, a in enumerate(y) if a]; first = next((k for k, i in enumerate(at) if f[i]), None)
    return dict(tp=tp, fp=fp, fn=fn, precision=p, recall=r, f1=2 * p * r / (p + r) if p + r else 0, first=None if first is None else first + 1, delay=None if first is None else X[at[first]]['t'] - X[at[0]]['t'], fp_ident=len({x['u'] for x, a, b in zip(X, y, f) if b and not a}))
