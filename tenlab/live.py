"""Applies mitigation actions to the running cluster and measures what tenants notice."""
import base64, collections, json, os, secrets, threading, time
from .mitigate import *
class LogTap:
    """Follows the per-second dependency counters of every lab application."""
    def __init__(s, api): s.api = api; s.rows = {}; s.seen = set(); s.stop = False; s.scan()
    def scan(s):
        for n in ['platform'] + TEN:
            for p in s.api.items('Pod', n):
                k = (n, p['metadata']['name'])
                if k not in s.seen and p['status'].get('phase') == 'Running': s.seen.add(k); threading.Thread(target=s.follow, args=(k, p['metadata']['labels']['app']), daemon=True).start()
    def follow(s, k, app):
        try:
            with s.api.s.get(s.api.base + f'/api/v1/namespaces/{k[0]}/pods/{k[1]}/log', params={'follow': 'true', 'sinceSeconds': 6}, stream=True, timeout=(5, 20)) as r:
                for l in r.iter_lines():
                    if s.stop: return
                    try: j = json.loads(l); s.rows[(k, j['t'])] = (k[0], app, j['c'])
                    except ValueError: pass
        except Exception: pass
def deps():
    d = [((a, svc(b[0], b[1], p)), b[0], 5.0) for a, b, p in edges()]
    return d + [((w, 'api:' + c), w[0], 0.5) for w in [(t, a) for t in TEN for a in APPS] + [('platform', 'monitor')] for c in api_calls(*w)]
def service(tap, t0, win, own, tail=8):
    """Share of expected dependency operations that did not succeed, for the affected tenant and for all others; dependencies still failing at the end."""
    ok = collections.Counter(); end = collections.Counter()
    for (k, t), (ns, app, c) in list(tap.rows.items()):
        x = t / 1000 - t0
        if 0 <= x < win:
            for d, v in c.items():
                ok[((ns, app), d)] += v['Ok']
                if x >= win - tail: end[((ns, app), d)] += v['Ok']
    r = {'own': [0, 0], 'others': [0, 0]}; dead = []
    for k, ow, rate in deps():
        g = r['own' if own in (ow, k[0][0]) else 'others']; e = rate * win; g[0] += e; g[1] += min(ok[k], e)
        if end[k] == 0: dead.append([*k[0], k[1]])
    return {'lost_own': 1 - r['own'][1] / r['own'][0], 'lost_others': 1 - r['others'][1] / r['others'][0], 'lost_ops': r['own'][0] - r['own'][1] + r['others'][0] - r['others'][1], 'broken': dead}
def issue(api, kind, o, sn):
    ns, sa = o if kind == 'identity' else (o[0], sn.w[o]['sa']); sp = {'expirationSeconds': 3600}
    if kind == 'workload': sp['boundObjectRef'] = {'kind': 'Pod', 'apiVersion': 'v1', 'name': sn.w[o]['pod']}
    r = api('POST', f'/api/v1/namespaces/{ns}/serviceaccounts/{sa}/token', {'apiVersion': 'authentication.k8s.io/v1', 'kind': 'TokenRequest', 'spec': sp}); assert r.status_code == 201, r.text
    return r.json()['status']['token']
def valid(api, tk): return bool(api('POST', '/apis/authentication.k8s.io/v1/tokenreviews', {'apiVersion': 'authentication.k8s.io/v1', 'kind': 'TokenReview', 'spec': {'token': tk}}).json()['status'].get('authenticated'))
def execute(api, sn, acts):
    n = 0; ops = [x for a in acts for x in a['ops']]; patched = {(o['metadata']['namespace'], o['metadata']['name']) for op, o in ops if op == 'patchdep'}
    order = {'apply': 0, 'delete': 1, 'rotate': 2, 'revoke': 3, 'patchdep': 4, 'migrate': 4, 'restart': 5}
    merged, rest = {}, []   # several changes of one Deployment become one rollout
    for op, o in ops:
        if op != 'patchdep': rest.append((op, o)); continue
        k = (o['metadata']['namespace'], o['metadata']['name'])
        if k in merged: merged[k]['spec']['template']['spec'].update(o['spec']['template']['spec'])
        else: merged[k] = copy.deepcopy(o)
    for op, o in sorted(rest + [('patchdep', o) for o in merged.values()], key=lambda x: order[x[0]]):
        m = o['metadata']; ns, name = m.get('namespace'), m['name']; w = (ns, name)
        if op == 'apply': api.apply(o)
        elif op == 'delete': api.delete(o)
        elif op == 'rotate': r = api('PATCH', api.path('Secret', ns, name), {'data': {'v': base64.b64encode(secrets.token_hex(12).encode()).decode()}}, 'application/merge-patch+json'); assert r.ok, r.text
        elif op == 'revoke': api.delete(o); time.sleep(.2); api.apply(M('ServiceAccount', 'v1', ns, name))
        elif op == 'patchdep': r = api('PATCH', api.path('Deployment', ns, name), {'spec': o['spec']}, 'application/strategic-merge-patch+json'); assert r.ok, r.text
        elif op == 'migrate': r = api('PATCH', api.path('Deployment', ns, name), {'spec': {'template': {'spec': {'nodeSelector': {'kubernetes.io/hostname': 'k3s-w2' if sn.w[w]['node'] == 'k3s-w1' else 'k3s-w1'}}}}}, 'application/strategic-merge-patch+json'); assert r.ok, r.text
        elif op == 'restart':
            if w in patched: continue
            api.delete({'kind': 'Pod', 'metadata': {'namespace': ns, 'name': sn.w[w]['pod']}})
            for _ in range(200):   # the old pod is gone and its replacement exists before readiness is judged
                q = [x['metadata']['name'] for x in api.items('Pod', ns, labelSelector='app=' + name)]
                if q and sn.w[w]['pod'] not in q: break
                time.sleep(.05)
        n += 1
    return n
