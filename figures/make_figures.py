from figs1 import *
R2 = '../results/m2/'; Z = json.load(open(R2 + 'stats.json')); ST = ['Pod deletion', 'Migration', 'Namespace lockdown', 'Fixed playbook', 'Harden everything', 'TRIM']; GR = '#a9a8a2'
if __name__ == '__main__':
    f, a = plt.subplots(figsize=(7.1, 3.3)); a.axis('off'); a.set_xlim(0, 10); a.set_ylim(0, 4.6); W = 1.72; x = [.05, 2.12, 4.19, 6.26, 8.23]
    T = [('Incident', 'identified workload\nor identity;\nsecrets already read', '#ffffff', '#52514e'), ('Impact', 'closure over access,\nnetwork, placement,\nand credentials', '#e4f5ee', C[1]), ('Plan', 'smallest set of changes\nthat removes avoidable\nimpact and keeps\nthe contract', '#e6effa', C[0]), ('Apply', 'Kubernetes objects\nonly; previous state\nis saved', '#fbf1da', C[2]), ('Verify', 'access reviews,\nconnections, and\nservice counters', '#f0eefb', C[4])]
    for i, (t, s_, fc, ec) in enumerate(T): box(a, x[i], 2.35, W if i < 4 else 1.72, 1.75, t, s_, fc, ec, 8.6)
    for i in range(4): arr(a, (x[i] + W, 3.2), (x[i + 1], 3.2))
    box(a, 4.19, .25, 1.72, 1.2, 'Contract', 'declared calls and\nrecorded requests', fs=8.4); arr(a, (5.05, 1.45), (5.05, 2.35))
    box(a, 6.26, .25, 1.72, 1.2, 'Rollback', 'saved objects are\nrestored', '#fdecec', C[5], 8.4); a.plot([9.09, 9.09], [2.35, .85], color='#52514e', lw=1.1); arr(a, (9.09, .85), (7.98, .85)); a.text(8.54, .62, 'service broken', fontsize=7, ha='center'); 
    a.add_patch(FancyBboxPatch((1.98, 2.12), 8.0, 2.3, boxstyle='round,pad=0,rounding_size=.08', fc='none', ec='#8a8984', lw=.9, ls=(0, (4, 3)))); a.text(9.9, 4.36, 'Jenkins pipeline', fontsize=7.6, ha='right', va='top', color='#33322f'); sv('m2_arch')
    L = Z['live']['all']; f, ax = plt.subplots(1, 2, figsize=(7.1, 3.0), gridspec_kw={'width_ratios': [1.25, 1]}); a = ax[0]; mk = dict(zip(ST, 'osD^vP'))
    off = {'Pod deletion': (7, 8), 'Migration': (7, -13), 'Namespace lockdown': (4, 24), 'Fixed playbook': (6, -13), 'Harden everything': (5, 9), 'TRIM': (4, 9)}
    for s in ST: v = L[s]; a.errorbar(100 * v['lost_own'], v['after'], xerr=[[100 * (v['lost_own'] - v['lost_ci'][0])], [100 * (v['lost_ci'][1] - v['lost_own'])]], yerr=[[v['after'] - v['after_ci'][0]], [v['after_ci'][1] - v['after']]], fmt=mk[s], color=C[0] if s == 'TRIM' else '#6d6c67', ms=8 if s == 'TRIM' else 6, lw=.8, capsize=0, alpha=1); a.annotate(s, (100 * v['lost_own'], v['after']), xytext=off[s], textcoords='offset points', fontsize=7.8, weight='bold' if s == 'TRIM' else None, ha='right' if s == 'Namespace lockdown' else 'left')
    a.set_xlim(-3, 104); a.set_ylim(-2, None); a.set_xlabel('Lost operations of the affected tenant (%)'); a.set_ylabel('Avoidable impact left (weighted)'); a.grid(axis='both'); a.set_title('(a) Protection against disruption', fontsize=8.8, loc='left')
    b = ax[1]; v = [100 * L[s]['lost_others'] for s in ST]; b.barh(range(6), v, .6, color=[GR] * 5 + [C[0]]); b.set_yticks(range(6), ST); b.invert_yaxis(); b.grid(axis='x'); b.grid(axis='y', visible=False); b.set_xlabel('Lost operations of other tenants (%)'); b.set_title('(b) Disruption of the neighbours', fontsize=8.8, loc='left'); b.set_xlim(0, max(v) * 1.2)
    for i, q in enumerate(v): b.text(q + max(v) * .02, i, f'{q:.1f}', va='center', fontsize=8)
    plt.tight_layout(); sv('m2_tradeoff')
    W_, I = Z['sim']['workload']['s'], Z['sim']['identity']['s']; f, ax = plt.subplots(1, 3, figsize=(7.1, 2.6), sharey=True)
    for a, k, t, fm in ((ax[0], 'after', '(a) Avoidable impact left', '{:.1f}'), (ax[1], 'tenants', '(b) Other tenants exposed', '{:.2f}'), (ax[2], 'broken', '(c) Dependencies broken', '{:.1f}')):
        mx = max(max(W_[s][k], I[s][k]) for s in ST)
        for i, s in enumerate(ST):
            for d, q, c in ((-.19, W_, C[0]), (.19, I, C[1])): a.barh(i + d, q[s][k], .35, color=c, label=('Workload incidents' if q is W_ else 'Release identity incidents') if i == 0 else None); a.text(q[s][k] + mx * .02, i + d, fm.format(q[s][k]), va='center', fontsize=7)
        a.set_title(t, fontsize=8.6, loc='left'); a.set_xlim(0, mx * 1.22); a.grid(axis='x'); a.grid(axis='y', visible=False)
    ax[0].set_yticks(range(6), ST); ax[0].invert_yaxis(); f.legend(*ax[0].get_legend_handles_labels(), loc='lower center', ncol=2, fontsize=7.8, bbox_to_anchor=(.55, -.04)); plt.tight_layout(rect=(0, .04, 1, 1), w_pad=.6); sv('m2_sim')
    f, a = plt.subplots(figsize=(4.6, 2.6)); c1, c2 = Z['curve'], Z['curve_id']; a.plot(range(len(c2)), [100 * v for v in c2], color=C[1], lw=2, marker='s', ms=4.5); a.plot(range(len(c1)), [100 * v for v in c1], color=C[0], lw=2, marker='o', ms=5); a.text(1.3, 27, 'Workload incidents', color='#0b0b0b', fontsize=8.2); a.text(5.2, 74, 'Release identity incidents', fontsize=8.2); a.set_ylim(0, 105); a.set_xlabel('Changes applied, in the order chosen by TRIM'); a.set_ylabel('Avoidable impact left (%)'); a.grid(axis='y'); a.set_xticks(range(0, 13, 2)); sv('m2_curve')
