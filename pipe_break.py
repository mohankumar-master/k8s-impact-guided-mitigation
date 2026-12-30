"""Second pipeline test: the affected tenant has no network policy, so a dependency missing from the contract is really cut by the plan."""
import json, random, sys, time
sys.path.insert(0, 'ci'); import jenkins_api as jk
from tenlab.live import *
ROOT = os.path.abspath('.'); jk.crumb(); R = f'python3 {ROOT}/ci/respond.py incident.json .'
jk.job('trim-mitigation', [('INCIDENT', '')], [f'rm -f *.json *.pkl; cp $INCIDENT incident.json; {R} plan', f'{R} apply', f'if {R} verify; then echo RESULT kept; else {R} rollback; echo RESULT rolled-back; exit 1; fi'], '*.json')
api = Api(); C = configs(); out = open('results/m2/pipeline_break.jsonl', 'w'); r = random.Random(5); E = edges()
for i in range(12, 24):
    n = 'R%02d' % (13 + i % 12); t = TEN[i % 4]; a = ['web', 'api', 'worker'][i % 3]; o = (t, a); C[n][t]['net'] = 'none'; deploy(api, C[n], fresh=True); api.ex.map(api.apply, [x for x in objects(C[n]) if x['kind'] == 'Secret']); time.sleep(3); sn = Snapshot(api)
    om = None
    if i >= 12: e = r.choice([e for e in E if o in e[:2]]); om = [*e[0], *e[1], e[2]]
    need = [k[1:] for k in needed('workload', o, sn) if k[0] == 'read-secret']; f = f'/tmp/inc{i}.json'; json.dump({'origin': o, 'kind': 'workload', 'touched': need, 'omit': om}, open(f, 'w'))
    b0 = residual(Model(sn), 'workload', o, needed('workload', o, sn))[0]; info, con, k = jk.build('trim-mitigation', INCIDENT=f); g = lambda x: (lambda q: q.json() if q.ok else None)(jk.H.get(f'{jk.J}/job/trim-mitigation/{k}/artifact/{x}.json'))
    s2 = Snapshot(api); after = residual(Model(s2), 'workload', o, needed('workload', o, sn))[0]
    rec = dict(i=i, cfg=n, origin=o, omit=om, before=b0, after=after, build=info, plan=g('plan'), apply=g('apply'), verify=g('verify'), rollback=g('rollback'), console_tail=con[-300:] if info['result'] != 'SUCCESS' else ''); out.write(json.dumps(rec) + '\n'); out.flush(); print(i, n, o, om, info['result'], b0, after, (rec['verify'] or {}).get('broken'), (rec['rollback'] or {}).get('broken'), info['duration_s'], flush=True)
