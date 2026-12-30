"""Live mitigation campaign. The incident record (identified subject, secrets read) is an input; nothing hostile is run on the cluster."""
import json, random, sys, time
from tenlab.live import *
api = Api(); C = configs(); fo = 'results/m2/live.jsonl'; WIN = 20
done = {(r['cfg'], r['strategy']) for r in map(json.loads, open(fo))} if os.path.exists(fo) else set(); out = open(fo, 'a')
APP5 = ['api', 'worker', 'web', 'store', 'deployer']
for i in range(1, 25):
    cfgn = 'R%02d' % i; t = TEN[(i * 3) % 4]; a = APP5[i % 5]; kind = 'identity' if a == 'deployer' else 'workload'; o = (t, a); L = ['No action'] + STRATS; random.Random(i).shuffle(L)
    for s in L:
        if (cfgn, s) in done: continue
        try:
            deploy(api, C[cfgn], fresh=True)
            for n in TEN:   # secrets may have been rotated by the previous run
                for x in objects(C[cfgn]):
                    if x['kind'] == 'Secret' and x['metadata']['namespace'] == n: api.apply(x)
            time.sleep(2.5); sn = Snapshot(api); m = Model(sn); need = needed(kind, o, sn); r0, A0 = residual(m, kind, o, need)
            rd = sorted(k[1:] for k in A0 if k[0] == 'read-secret' and k[1] in TEN); rd += [k[1:] for k in need if k[0] == 'read-secret']; touched = random.Random(i).sample(sorted(rd), min(2, len(rd)))
            old = {x: sn.sec[x] for x in touched}; tk = issue(api, kind, o, sn); tap = LogTap(api); time.sleep(3)
            t0 = time.time(); p = None; acts = [] if s == 'No action' else strat(s, sn, kind, o, touched); tp = time.time(); nops = execute(api, sn, acts); ta = time.time()
            if acts: wait_ready(api, [t] if s != 'Harden everything' else None)
            tr = time.time(); 
            while time.time() - t0 < WIN + 1.5: tap.scan(); time.sleep(.25)
            srv = service(tap, t0, WIN, t); tap.stop = True; wait_ready(api); s2 = Snapshot(api); ref = Reference(api, s2, Session()); r1, A1 = residual(ref, kind, o, need); rm, _ = residual(Model(s2), kind, o, need)
            fps = set(s2.sec.values()); st_ = State(sn); [st_.act(x['ops']) for x in acts]; pr = residual(Model(st_.sn), kind, o, need)[0]
            own_need = [c for c in broken(s2, [])]
            rec = dict(cfg=cfgn, origin=o, kind=kind, strategy=s, touched=touched, before=r0, after=r1, predicted=pr, model_after=rm, high_before=sum(k[0] in HIGH for k in A0), high_after=sum(k[0] in HIGH for k in A1), tenants_before=sorted(tenants(A0, t)), tenants_after=sorted(tenants(A1, t)),
                       actions=[x['name'] for x in acts], changes=nops, t_plan=tp - t0, t_act=ta - t0, t_ready=tr - t0, token_valid=valid(api, tk), stale_credentials=sum(v in fps for v in old.values()), broken_pred=len(own_need), broken_list=[str(x) for x in own_need], **srv)
            out.write(json.dumps(rec) + '\n'); out.flush(); print(cfgn, o, s, r0, r1, pr, round(rec['t_ready'], 1), round(srv['lost_own'], 3), round(srv['lost_others'], 3), len(srv['broken']), len(own_need), rec['token_valid'], rec['stale_credentials'], nops, flush=True)
        except Exception as e: print('ERR', cfgn, s, repr(e)[:300], flush=True); time.sleep(3)
