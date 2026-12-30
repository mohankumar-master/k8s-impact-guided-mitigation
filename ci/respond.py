"""Mitigation pipeline. usage: respond.py incident.json WORKDIR STAGE   (plan | apply | verify | rollback)"""
import json, sys, os, time, pickle
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import tenlab.lab as L, tenlab.mitigate as MM
from tenlab.live import *
inc = json.load(open(sys.argv[1])); wd = sys.argv[2]; st = sys.argv[3]; api = Api(agent='trim-pipeline'); o = tuple(inc['origin']); kind = inc['kind']; T = [tuple(x) for x in inc['touched']]; F = lambda n: os.path.join(wd, n); t0 = time.time()
if inc.get('omit'):   # an incomplete contract: one real dependency is unknown to the planner
    full = L.edges(); om = inc['omit']; known = [e for e in full if [*e[0], *e[1], e[2]] != om]; L.edges = lambda: known
def out(**k): json.dump({**k, 'stage_s': time.time() - t0}, open(F(st + '.json'), 'w'), indent=1); print(st, json.dumps(k)[:600])
clean = lambda x: {'apiVersion': x.get('apiVersion'), 'kind': x['kind'], 'metadata': {k: v for k, v in x['metadata'].items() if k in ('name', 'namespace', 'labels')}, **{k: v for k, v in x.items() if k in ('spec', 'rules', 'subjects', 'roleRef')}}
if st == 'plan':
    sn = Snapshot(api); P = MM.plan(sn, kind, o, T); sn.g['Pod'] = None; pickle.dump((sn, P), open(F('plan.pkl'), 'wb')); out(before=P['before'], after=P['after'], actions=[a['name'] for a in P['actions']])
elif st == 'apply':
    sn, P = pickle.load(open(F('plan.pkl'), 'rb')); bk = []
    for a in P['actions']:
        for op, x in a['ops']:
            if op in ('delete', 'patchdep', 'apply'):
                r = api('GET', api.opath(x)); j = r.json() if r.status_code == 200 else None
                if j is not None: j.setdefault('kind', x['kind']); bk.append(('restore', clean(j)))
                else: bk.append(('remove', {'kind': x['kind'], 'metadata': x['metadata']}))
    json.dump(bk, open(F('backup.json'), 'w')); n = execute(api, sn, P['actions']); wait_ready(api, [o[0]]); out(changes=n)
elif st == 'verify':
    tap = LogTap(api); time.sleep(4); s0 = time.time(); time.sleep(8.5); tap.scan(); srv = service(tap, s0, 8, o[0], tail=8); sn = Snapshot(api); old, P = pickle.load(open(F('plan.pkl'), 'rb')); r1, A = residual(Reference(api, sn, Session()), kind, o, MM.needed(kind, o, old))
    ok = not srv['broken'] and r1 <= P['after']; out(ok=ok, broken=srv['broken'], residual=r1); sys.exit(0 if ok else 1)
elif st == 'rollback':
    bk = json.load(open(F('backup.json')))
    for op, x in bk:
        if op == 'remove': api.delete(x)
    for op, x in bk:
        if op == 'restore':
            r = api('GET', api.opath(x))
            if x['kind'] == 'Deployment':
                cur = r.json(); cur['spec'] = x['spec']; q = api('PUT', api.opath(x), cur); assert q.ok, q.text
            else: api.apply(x)
    wait_ready(api, [o[0]]); time.sleep(1); tap = LogTap(api); time.sleep(3); s0 = time.time(); time.sleep(8.5); tap.scan(); srv = service(tap, s0, 8, o[0], tail=8); out(broken=srv['broken'])
