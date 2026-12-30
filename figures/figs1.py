import json, matplotlib; matplotlib.use('Agg'); import matplotlib.pyplot as plt, collections, gzip, statistics as st, os
from matplotlib.patches import FancyBboxPatch
R = '../results/m1/'; S = json.load(open(R + 'stats.json')) if os.path.exists(R + 'stats.json') else None; C = ['#2a78d6', '#1baf7a', '#eda100', '#008300', '#4a3aa7', '#e34948']
plt.rcParams.update({'font.family': 'Liberation Sans', 'font.size': 8.5, 'axes.spines.top': False, 'axes.spines.right': False, 'axes.edgecolor': '#8a8984', 'axes.labelcolor': '#0b0b0b', 'xtick.color': '#52514e', 'ytick.color': '#52514e', 'axes.grid.axis': 'y', 'grid.color': '#e4e3de', 'grid.linewidth': .7, 'axes.axisbelow': True, 'legend.frameon': False, 'savefig.dpi': 400, 'savefig.bbox': 'tight'})
sv = lambda n: (plt.savefig(f'{n}.png'), plt.close())
def box(a, x, y, w, h, t, sub='', fc='#ffffff', ec='#52514e', fs=8.5):
    a.add_patch(FancyBboxPatch((x, y), w, h, boxstyle='round,pad=0,rounding_size=.08', fc=fc, ec=ec, lw=1)); a.text(x + w / 2, y + h - .17 if sub else y + h / 2, t, ha='center', va='top' if sub else 'center', weight='bold', fontsize=fs)
    if sub: a.text(x + w / 2, y + h - .47, sub, ha='center', va='top', fontsize=fs - 1.9, color='#33322f', linespacing=1.3)
def arr(a, p, q, t='', dy=.08, c='#52514e', **k):
    a.annotate('', q, p, arrowprops=dict(arrowstyle='-|>', color=c, lw=1.1, shrinkA=0, shrinkB=0, **k))
    if t: a.text((p[0] + q[0]) / 2, (p[1] + q[1]) / 2 + dy, t, ha='center', va='bottom', fontsize=7, color='#33322f')
if __name__ == '__main__':
    f, a = plt.subplots(figsize=(7.1, 3.5)); a.axis('off'); a.set_xlim(0, 10); a.set_ylim(0, 5)
    a.add_patch(FancyBboxPatch((.05, .1), 1.95, 4.75, boxstyle='round,pad=0,rounding_size=.08', fc='#f4f3ef', ec='#b9b8b2')); a.text(1.02, 4.66, 'Shared cluster', ha='center', va='top', weight='bold')
    for i, (t, s_) in enumerate((('Audit log', 'who asked for what'), ('Access rules', 'roles, bindings, tokens'), ('Network policies', 'and pod labels'), ('Placement', 'nodes and limits'), ('Credentials', 'fingerprints only'))): box(a, .2, 3.55 - i * .82, 1.65, .7, t, s_, fs=7.8)
    box(a, 2.75, 3.1, 2.2, 1.5, '1  Identification', 'request contract per identity\nrarity across tenants\nevidence summed over time', '#e6effa', C[0])
    box(a, 2.75, .75, 2.2, 1.75, '2  Snapshot model', 'four planes in one graph:\naccess, network,\nplacement, credentials', '#e4f5ee', C[1])
    box(a, 5.7, 1.75, 2.0, 1.9, '3  Impact closure', 'from the identified subject\nto every affected asset,\nwith owner, class,\nplane and distance', '#fbf1da', C[2])
    box(a, 8.3, 3.1, 1.6, 1.5, 'Impact report', 'affected tenants\naffected assets\nreason per asset', fs=8)
    box(a, 8.3, .75, 1.6, 1.75, 'Release gate', 'Jenkins compares\nimpact before and\nafter a change', fs=8)
    arr(a, (1.88, 3.9), (2.75, 3.9)); arr(a, (2.02, 1.6), (2.75, 1.6)); arr(a, (4.95, 3.85), (6.7, 3.65), 'who', .1, connectionstyle='angle,angleA=0,angleB=90,rad=4'); arr(a, (4.95, 1.6), (6.7, 1.75), '', connectionstyle='angle,angleA=0,angleB=90,rad=4') if 0 else arr(a, (4.95, 2.1), (5.7, 2.1), 'model')
    arr(a, (7.7, 3.35), (8.3, 3.6)); arr(a, (7.7, 2.1), (8.3, 1.8)); sv('m1_arch')
    # tiers, stacked by class
    rec = [json.loads(l) for l in gzip.open(R + 'impact.jsonl.gz')]; CL = [('control', 'Workload control'), ('identity', 'Identity'), ('read-secret', 'Secret'), ('read-config', 'Configuration'), ('reach', 'Service reach'), ('degrade', 'Availability')]
    T = ['T0-open', 'T1-rbac', 'T2-segmented', 'T3-hardened']; f, ax = plt.subplots(1, 2, figsize=(7.1, 2.9), gridspec_kw={'width_ratios': [1.35, 1]}); a = ax[0]; bot = [0] * 4
    for (c, n), col in zip(CL, C):
        v = [st.mean(sum(x[0] == c for x in r['reference']) - (c == ('identity' if r['kind'] == 'identity' else 'control')) for r in rec if r['cfg'] == t) for t in T]; a.bar(range(4), v, .58, bottom=bot, color=col, label=n, edgecolor='white', lw=1); bot = [x + y for x, y in zip(bot, v)]
    for i, b in enumerate(bot): a.text(i, b + 1, f'{b:.1f}', ha='center', weight='bold', fontsize=8.5)
    a.set_xticks(range(4), ['Open', 'Roles\nonly', 'Segmented', 'Hardened']); a.set_ylabel('Affected assets per incident (mean)'); a.grid(axis='y'); a.legend(fontsize=7.3, loc='upper right', handlelength=1); a.set_title('(a) Affected assets by isolation level', fontsize=8.8, loc='left'); a.set_ylim(0, 72)
    b = ax[1]; v = [S['tiers'][t]['tenants'] for t in T]; b.bar(range(4), v, .58, color=C[0]); b.set_xticks(range(4), ['Open', 'Roles\nonly', 'Segmented', 'Hardened']); b.set_ylim(0, 3.4); b.set_yticks([0, 1, 2, 3]); b.set_ylabel('Other tenants affected (of 3)'); b.grid(axis='y'); b.set_title('(b) Affected tenants', fontsize=8.8, loc='left')
    for i, x in enumerate(v): b.text(i, x + .06, f'{x:.1f}', ha='center', weight='bold')
    plt.tight_layout(); sv('m1_tiers')
    # method comparison
    M = list(S['methods']['random']); f, ax = plt.subplots(1, 3, figsize=(7.1, 2.45), sharey=True); lab = ['Namespace scope', 'Direct permissions', 'Network reachability', 'Permission closure', 'TenScope']
    for a, k, t, mx, fm in ((ax[0], 'f1', '(a) F1 of affected assets', 1.18, '{:.2f}'), (ax[1], 'high_recall', '(b) Recall, high-severity assets', 1.18, '{:.2f}'), (ax[2], 'miss', '(c) Affected tenants missed (%)', 118, '{:.0f}')):
        q = S['methods']['random']; v = [100 * q[m]['missed'] / q[m]['affected'] if k == 'miss' else q[m][k] for m in M]; a.barh(range(5), v, .6, color=['#a9a8a2'] * 4 + [C[0]]); a.invert_yaxis() if a is ax[0] else 0; a.set_title(t, fontsize=8.5, loc='left'); a.set_xlim(0, mx); a.grid(axis='x'); a.grid(axis='y', visible=False)
        for i, x in enumerate(v): a.text(x + mx * .015, i, fm.format(x), va='center', fontsize=8)
        if k == 'f1':
            for i, m in enumerate(M[:4]): lo, hi = q[m]['f1_ci']; a.plot([lo, hi], [i, i], color='#0b0b0b', lw=1.1); a.texts[i].set_x(hi + .03)
    ax[0].set_yticks(range(5), lab); plt.tight_layout(w_pad=.8); sv('m1_methods')
    # setting effects
    E = S['effect']; order = [('cross', ['none', 'view', 'clustersecret', 'partner'], ['no cross-tenant role', 'cluster-wide view', 'cluster-wide secret read', 'edit role at a partner']), ('role', ['exact', 'nsread', 'edit'], ['exact role', 'namespace read role', 'edit role']), ('limits', ['True', 'False'], ['limits set', 'no limits']), ('net', ['full', 'ingress', 'none'], ['both directions', 'ingress only', 'no policy']), ('sa', ['dedicated', 'shared'], ['own identity', 'shared identity']), ('token', ['needed', 'all'], ['token when needed', 'token everywhere'])]
    f, ax = plt.subplots(1, 2, figsize=(7.1, 3.7), sharey=True); y = 0; yt = []; yl = []
    for k, vs, ls in order:
        for v, l in zip(vs, ls):
            for a, m, col in ((ax[0], 'high', C[0]), (ax[1], 'tenants', C[1])): a.barh(y, E[k][v][m], .7, color=col); a.text(E[k][v][m] + (.2 if m == 'high' else .035), y, f"{E[k][v][m]:.1f}" if m == 'high' else f"{E[k][v][m]:.2f}", va='center', fontsize=7.5)
            yt.append(y); yl.append(l); y += 1
        y += .55
    ax[0].set_yticks(yt, yl); ax[0].invert_yaxis(); ax[0].set_title('(a) High-severity assets', fontsize=8.8, loc='left'); ax[1].set_title('(b) Other tenants affected (of 3)', fontsize=8.8, loc='left'); ax[0].set_xlim(0, 16.5); ax[1].set_xlim(0, 3)
    for a in ax: a.grid(axis='x'); a.grid(axis='y', visible=False)
    plt.tight_layout(); sv('m1_settings')

    IP = json.load(open(R + 'ident_public.json'))['390']; IL = json.load(open(R + 'ident_live.json')); M = [('Published rules (all)', 'Published rules'), ('Isolation Forest', 'Isolation Forest'), ('Local outlier factor', 'Local outlier factor'), ('One-class SVM', 'One-class SVM'), ('First-seen request', 'First-seen request'), ('TenScope', 'TenScope')]; col = ['#a9a8a2'] * 5 + [C[0]]
    f, ax = plt.subplots(1, 3, figsize=(7.1, 2.5), sharey=True)
    for a, v, t, mx, fm in ((ax[0], [IP[k]['f1'] for k, _ in M], '(a) F1, public audit log', 1.2, '{:.2f}'), (ax[1], [IL['false'][k]['ident'] for k, _ in M], '(b) False cases (of 16 identities)', 16.5, '{:.0f}'), (ax[2], [100 * IL['splice'][k]['detected'] / IL['splice'][k]['n'] for k, _ in M], '(c) Insertions detected (%)', 122, '{:.0f}')):
        a.barh(range(6), v, .56, color=col); a.set_xlim(0, mx); a.set_title(t, fontsize=8.6, loc='left'); a.grid(axis='x'); a.grid(axis='y', visible=False)
        for i, x in enumerate(v):
            b = IP.get(M[i][0] + '*', {}).get('f1') if a is ax[0] else None
            if b: a.barh(i, b, .56, fill=False, ec='#52514e', lw=.9)
            a.text(max(x, b or 0) + mx * .02, i, fm.format(x) + (f' ({b:.2f})' if b else ''), va='center', fontsize=7.6)
    ax[0].set_xlim(0, 1.45); ax[0].set_xticks([0, .5, 1]); ax[0].set_yticks(range(6), [m for _, m in M]); ax[0].invert_yaxis(); plt.tight_layout(w_pad=.7); sv('m1_ident')
