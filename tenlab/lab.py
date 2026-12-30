"""Four-tenant laboratory: isolation settings -> Kubernetes objects -> live cluster."""
import base64, hashlib, json, os, random, tempfile, time, requests, yaml
from concurrent.futures import ThreadPoolExecutor
KC = os.environ.get('KUBECONFIG', os.path.expanduser('~/.kube/config'))
TEN = ['retail', 'health', 'finance', 'media']
APPS = {'web': [8080], 'api': [8443, 9090], 'worker': [7000], 'store': [5432]}
R = 'rbac.authorization.k8s.io'
FACT = {'net': ['none', 'ingress', 'full'], 'sa': ['shared', 'dedicated'], 'role': ['edit', 'nsread', 'exact'], 'cross': ['none', 'view', 'partner', 'clustersecret'],
        'token': ['all', 'needed'], 'place': ['pooled', 'pinned'], 'limits': [False, True], 'regcred': ['shared', 'own']}
TIERS = {'T0-open': dict(net='none', sa='shared', role='edit', cross='view', token='all', place='pooled', limits=False, regcred='shared'),
         'T1-rbac': dict(net='none', sa='dedicated', role='nsread', cross='none', token='all', place='pooled', limits=False, regcred='shared'),
         'T2-segmented': dict(net='ingress', sa='dedicated', role='nsread', cross='none', token='needed', place='pooled', limits=True, regcred='shared'),
         'T3-hardened': dict(net='full', sa='dedicated', role='exact', cross='none', token='needed', place='pinned', limits=True, regcred='own')}
def random_cfg(seed):
    """Independent settings per tenant, so that well and badly isolated tenants share one cluster."""
    r = random.Random(seed); out = {}
    for t in TEN:
        c = {k: r.choice(v) for k, v in FACT.items()}; c['cross'] = r.choices(FACT['cross'], [3, 1, 1, 1])[0]; out[t] = c
    return out
def configs(n=36):
    d = {k: {t: dict(v) for t in TEN} for k, v in TIERS.items()}
    d.update({'R%02d' % i: random_cfg(1000 + i) for i in range(1, n + 1)}); return d
def sa_of(cfg, t, app): return 'app' if cfg[t]['sa'] == 'shared' else app
def svc(ns, app, port): return f'{app}.{ns}.svc.cluster.local:{port}'
def edges():
    e = []
    for t in TEN: e += [(('platform', 'gateway'), (t, 'web'), 8080), ((t, 'web'), (t, 'api'), 8443), ((t, 'api'), (t, 'store'), 5432), ((t, 'worker'), (t, 'store'), 5432), (('platform', 'monitor'), (t, 'api'), 9090)]
    return e + [(('finance', 'api'), ('retail', 'api'), 8443)]
def api_calls(ns, app):
    n = f'/api/v1/namespaces/{ns}/'
    if ns == 'platform': return [f'/api/v1/namespaces/{t}/pods' for t in TEN] if app == 'monitor' else []
    return {'web': [n + 'configmaps/web-config'], 'api': [n + 'secrets/api-cred'], 'worker': [n + 'secrets/db-cred', n + 'configmaps/jobs'], 'store': []}[app]
def M(kind, api, ns, name, **k):
    m = {'name': name, 'labels': {'ten': 'lab'}}
    if ns: m['namespace'] = ns
    return {'apiVersion': api, 'kind': kind, 'metadata': m, **k}
def rr(g, res, v, names=None):
    x = {'apiGroups': [g], 'resources': res, 'verbs': v}
    if names: x['resourceNames'] = names
    return x
def bind(ns, name, sans, sa, kind, rname):
    return M('RoleBinding' if ns else 'ClusterRoleBinding', R + '/v1', ns, name, subjects=[{'kind': 'ServiceAccount', 'name': sa, 'namespace': sans}], roleRef={'apiGroup': R, 'kind': kind, 'name': rname})
def objects(cfg):
    o = [M('Namespace', 'v1', None, n) for n in ['platform'] + TEN]
    for i, n in enumerate(['platform'] + TEN):
        c = cfg.get(n); apps = APPS if c else {'gateway': [8080], 'monitor': [9100]}
        sas = {sa_of(cfg, n, a) for a in apps} | {'deployer'} if c else set(apps)
        o += [M('ServiceAccount', 'v1', n, s) for s in sorted(sas)]
        for a, ports in apps.items():
            calls = [svc(d[0], d[1], p) for s, d, p in edges() if s == (n, a)]; ap = api_calls(n, a)
            env = {'PORTS': ','.join(map(str, ports)), 'CALLS': ','.join(calls), 'API': ','.join(ap)}
            res = {'requests': {'cpu': '5m', 'memory': '12Mi'}}
            if not c or c['limits']: res['limits'] = {'cpu': '200m', 'memory': '48Mi'}
            spec = {'serviceAccountName': sa_of(cfg, n, a) if c else a, 'automountServiceAccountToken': bool(ap) or bool(c and c['token'] == 'all'), 'terminationGracePeriodSeconds': 0,
                    'containers': [{'name': 'c', 'image': 'lab/tenantapp:1', 'imagePullPolicy': 'Never', 'env': [{'name': k, 'value': v} for k, v in env.items()], 'resources': res, 'readinessProbe': {'tcpSocket': {'port': ports[0]}, 'periodSeconds': 1}}]}
            if c and c['place'] == 'pinned': spec['nodeSelector'] = {'kubernetes.io/hostname': 'k3s-w1' if i % 2 else 'k3s-w2'}
            l = {'app': a, 'tenant': n}
            o.append(M('Deployment', 'apps/v1', n, a, spec={'replicas': 1, 'strategy': {'type': 'Recreate'}, 'selector': {'matchLabels': l}, 'template': {'metadata': {'labels': l}, 'spec': spec}}))
            o.append(M('Service', 'v1', n, a, spec={'selector': l, 'ports': [{'name': 'p%d' % p, 'port': p} for p in ports]}))
        if not c: continue
        sec = lambda name, v: M('Secret', 'v1', n, name, type='Opaque', data={'v': base64.b64encode(v.encode()).decode()})
        o += [sec('api-cred', n + '-api'), sec('db-cred', n + '-db'), sec('registry-cred', 'one-registry' if c['regcred'] == 'shared' else n + '-registry')]
        o += [M('ConfigMap', 'v1', n, x, data={'v': n}) for x in ('web-config', 'jobs')]
        ex = {'web': [rr('', ['configmaps'], ['get'], ['web-config'])], 'api': [rr('', ['secrets'], ['get'], ['api-cred'])], 'worker': [rr('', ['secrets'], ['get'], ['db-cred']), rr('', ['configmaps'], ['get'], ['jobs'])]}
        for a, rules in ex.items():
            sa = sa_of(cfg, n, a)
            if c['role'] == 'nsread': rules = [rr('', ['secrets', 'configmaps', 'pods'], ['get', 'list'])]
            if c['role'] == 'edit' and a == 'api': o.append(bind(n, 'rb-' + a, n, sa, 'ClusterRole', 'edit')); continue
            o += [M('Role', R + '/v1', n, 'r-' + a, rules=rules), bind(n, 'rb-' + a, n, sa, 'Role', 'r-' + a)]
        o += [M('Role', R + '/v1', n, 'r-deployer', rules=[rr('apps', ['deployments'], ['get', 'list', 'watch', 'create', 'update', 'patch']), rr('', ['pods', 'services', 'configmaps'], ['get', 'list'])]), bind(n, 'rb-deployer', n, 'deployer', 'Role', 'r-deployer')]
        w, a2 = sa_of(cfg, n, 'worker'), sa_of(cfg, n, 'api')
        if c['cross'] == 'view': o.append(bind(None, f'x-{n}-view', n, w, 'ClusterRole', 'view'))
        if c['cross'] == 'clustersecret': o.append(bind(None, f'x-{n}-secrets', n, w, 'ClusterRole', 'lab-secret-reader'))
        if c['cross'] == 'partner': p = TEN[(TEN.index(n) + 1) % 4]; o.append(bind(p, f'x-{n}-partner', n, a2, 'ClusterRole', 'edit'))
        o += netpol(n, c['net'])
    o += [M('ClusterRole', R + '/v1', None, 'lab-secret-reader', rules=[rr('', ['secrets'], ['get', 'list'])]), bind(None, 'x-platform-monitor', 'platform', 'monitor', 'ClusterRole', 'view')]
    return o
def peer(d): return {'namespaceSelector': {'matchLabels': {'kubernetes.io/metadata.name': d[0]}}, 'podSelector': {'matchLabels': {'app': d[1]}}}
INFRA = [{'to': [{'namespaceSelector': {'matchLabels': {'kubernetes.io/metadata.name': 'kube-system'}}}], 'ports': [{'protocol': 'UDP', 'port': 53}, {'protocol': 'TCP', 'port': 53}]},
         {'to': [{'ipBlock': {'cidr': '172.30.0.10/32'}}, {'ipBlock': {'cidr': '10.43.0.1/32'}}]}]
def contract_policy(ns, app, types=('Ingress', 'Egress'), name=None, extra=None):
    """Policy that keeps exactly the declared dependencies of one application."""
    s = {'podSelector': {'matchLabels': {'app': app, **(extra or {})}}, 'policyTypes': list(types)}
    if 'Ingress' in types: s['ingress'] = [{'from': [peer(a)], 'ports': [{'protocol': 'TCP', 'port': p}]} for a, b, p in edges() if b == (ns, app)]
    if 'Egress' in types: s['egress'] = [{'to': [peer(b)], 'ports': [{'protocol': 'TCP', 'port': p}]} for a, b, p in edges() if a == (ns, app)] + INFRA
    return M('NetworkPolicy', 'networking.k8s.io/v1', ns, name or 'np-' + app, spec=s)
def netpol(ns, level):
    if level == 'none': return []
    ty = ['Ingress'] if level == 'ingress' else ['Ingress', 'Egress']
    return [M('NetworkPolicy', 'networking.k8s.io/v1', ns, 'np-default', spec={'podSelector': {}, 'policyTypes': ty})] + [contract_policy(ns, a, ty) for a in APPS]
PL = {'Namespace': ('/api/v1', 'namespaces', 0), 'ServiceAccount': ('/api/v1', 'serviceaccounts', 1), 'Secret': ('/api/v1', 'secrets', 1), 'ConfigMap': ('/api/v1', 'configmaps', 1), 'Service': ('/api/v1', 'services', 1), 'Pod': ('/api/v1', 'pods', 1), 'Node': ('/api/v1', 'nodes', 0),
      'Deployment': ('/apis/apps/v1', 'deployments', 1), 'NetworkPolicy': ('/apis/networking.k8s.io/v1', 'networkpolicies', 1), 'Role': (f'/apis/{R}/v1', 'roles', 1), 'RoleBinding': (f'/apis/{R}/v1', 'rolebindings', 1), 'ClusterRole': (f'/apis/{R}/v1', 'clusterroles', 0), 'ClusterRoleBinding': (f'/apis/{R}/v1', 'clusterrolebindings', 0)}
class Api:
    def __init__(s, token=None, agent='tenlab-controller'):
        c = yaml.safe_load(open(KC)); d = tempfile.mkdtemp(); s.s = requests.Session(); s.s.trust_env = False
        def w(n, v): p = os.path.join(d, n); open(p, 'wb').write(base64.b64decode(v)); return p
        u = c['users'][0]['user']; cl = c['clusters'][0]['cluster']; s.base = cl['server']; s.s.verify = w('ca', cl['certificate-authority-data']); s.s.headers['User-Agent'] = agent
        if token: s.s.headers['Authorization'] = 'Bearer ' + token
        else: s.s.cert = (w('c', u['client-certificate-data']), w('k', u['client-key-data']))
        s.s.mount('https://', requests.adapters.HTTPAdapter(pool_maxsize=32)); s.ex = ThreadPoolExecutor(24)
    def __call__(s, m, p, body=None, ct='application/json', **q): return s.s.request(m, s.base + p, data=json.dumps(body) if body is not None else None, headers={'Content-Type': ct}, params=q, timeout=30)
    def path(s, kind, ns=None, name=None):
        a, r, n = PL[kind]; return a + (f'/namespaces/{ns}' if n and ns else '') + '/' + r + (f'/{name}' if name else '')
    def opath(s, o): return s.path(o['kind'], o['metadata'].get('namespace'), o['metadata']['name'])
    def apply(s, o):
        for i in range(3):
            r = s('PATCH', s.opath(o), o, 'application/apply-patch+yaml', fieldManager='ten', force='true')
            if r.status_code in (200, 201): return r.json()
            if o['kind'].endswith('RoleBinding') and r.status_code == 422: s.delete(o)
            time.sleep(.3)
        raise RuntimeError((s.opath(o), r.status_code, r.text[:300]))
    def delete(s, o):
        r = s('DELETE', s.opath(o)); assert r.status_code in (200, 202, 404), r.text
    def items(s, kind, ns=None, **q): return s('GET', s.path(kind, ns), **q).json()['items']
def deploy(api, cfg, fresh=False):
    objs = objects(cfg); want = {(o['kind'], o['metadata'].get('namespace'), o['metadata']['name']) for o in objs}
    def prune(kinds):
        for k in kinds:
            for x in api.items(k, labelSelector='ten=lab'):
                m = x['metadata']
                if (k, m.get('namespace'), m['name']) not in want or (fresh and k == 'Deployment'): api.delete({'kind': k, 'metadata': m})
    prune(['NetworkPolicy', 'RoleBinding', 'ClusterRoleBinding', 'Role', 'Deployment'])
    for kinds in (['Namespace'], ['ServiceAccount', 'Secret', 'ConfigMap', 'Service', 'ClusterRole', 'Role'], ['RoleBinding', 'ClusterRoleBinding', 'NetworkPolicy', 'Deployment']):
        list(api.ex.map(api.apply, [o for o in objs if o['kind'] in kinds]))
    prune(['ServiceAccount']); wait_ready(api); return objs
def wait_ready(api, nss=None, timeout=120):
    end = time.time() + timeout
    while time.time() < end:
        d = [x for n in nss or ['platform'] + TEN for x in api.items('Deployment', n)]
        p = [x for n in nss or ['platform'] + TEN for x in api.items('Pod', n)]
        if all(x['status'].get('observedGeneration', 0) >= x['metadata']['generation'] and x['status'].get('readyReplicas', 0) == x['spec']['replicas'] and x['status'].get('updatedReplicas', 0) == x['spec']['replicas'] for x in d) and not [x for x in p if x['metadata'].get('deletionTimestamp')] and len(p) >= sum(x['spec']['replicas'] for x in d) and all(any(c['type'] == 'Ready' and c['status'] == 'True' for c in x['status'].get('conditions', [])) for x in p): return
        time.sleep(.4)
    raise RuntimeError('not ready')
