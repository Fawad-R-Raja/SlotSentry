"""
Draws every data figure of the paper from results/*.csv into figures/.

Author:      Dr. Fawad Riasat Raja
Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia
"""
import os
import sys
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.patches import Patch, Rectangle

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import slotsentry_sim as S              # noqa: E402
import run_experiments as E        # noqa: E402

RES = os.path.join(HERE, 'results')


def _csv(name):
    """Path of results/<name>.csv, or of its gzipped copy as shipped."""
    p = os.path.join(RES, name + '.csv')
    return p if os.path.exists(p) else p + '.gz'
OUT = os.path.join(HERE, 'figures')
BLUE, CYAN, TEAL, ORANGE, RED, MAGENTA, GREY = '#0077BB', '#33BBEE', '#009988', '#EE7733', '#CC3311', '#EE3377', '#BBBBBB'
BLUE_LIGHT = '#7FB8DD'                    # lighter blue so black text on it keeps a high contrast
ROUNDS_PER_HOUR = 3600e6 / (S.channel_utilisation(
    [[s['L'] for s in r['slots']] for r in S.medl('normal')])[1] / 3)


def style():
    matplotlib.rcParams.update({
        'font.family': 'serif', 'font.serif': ['STIXGeneral', 'DejaVu Serif'], 'mathtext.fontset': 'stix',
        'font.size': 8, 'axes.labelsize': 8, 'axes.titlesize': 8, 'legend.fontsize': 7,
        'xtick.labelsize': 7.5, 'ytick.labelsize': 7.5, 'axes.spines.top': True, 'axes.spines.right': True,
        'axes.linewidth': 0.7, 'xtick.direction': 'out', 'ytick.direction': 'out', 'legend.frameon': True, 'legend.fancybox': False, 'legend.edgecolor': '0.25', 'legend.framealpha': 1.0,
        'patch.linewidth': 0.6,
        'savefig.bbox': 'tight', 'savefig.pad_inches': 0.02, 'pdf.fonttype': 42, 'ps.fonttype': 42})


def letter(ax, s, dx=-0.17):
    ax.text(dx, 1.02, s, transform=ax.transAxes, fontweight='bold', fontsize=9, va='bottom', ha='left')


# ---------------------------------------------------------------------------------------------- Fig. covert
def fig_covert_shift():
    p = S.Params()
    R = np.linspace(0, 320e3, 400)
    fig, ax = plt.subplots(figsize=(3.5, 2.75))
    ax.axhspan(-0.45, 0, color=RED, alpha=0.10, lw=0)
    ax.plot(R / 1e3, p.pi_NG - 2 * p.rho * R, color=BLUE, lw=1.6,
            label=r'$\delta=\pi_{NG}-2\rho R_{int}$ ($\pi_{NG}=1$ µs, $\rho=2$ ppm)')
    ax.axhline(0, color='0.55', lw=0.6)
    pos = {1: (95, 0.80), 2: (40, 1.07), 3: (55, 0.95)}
    for j, rnd in enumerate(S.medl('normal'), start=1):
        L = rnd['length']; dv = p.pi_NG - 2 * p.rho * L
        ax.plot(L / 1e3, dv, 'o', color=ORANGE, mec='black', mew=0.5, ms=5, zorder=3,
                label='case-study rounds (variable slots)' if j == 1 else None)
        lab = f'round {j} ({L / 1e3:.1f} ms)' + (r': largest, $\delta_{\max}=0.98$ µs' if j == 2 else '')
        ax.annotate(lab, xy=(L / 1e3, dv), xytext=pos[j], fontsize=7, va='center',
                    arrowprops=dict(arrowstyle='-', lw=0.5, color='0.4', shrinkA=0, shrinkB=3))
    R_eq = 300256.0; dv = p.pi_NG - 2 * p.rho * R_eq
    ax.plot(R_eq / 1e3, dv, 'o', mfc='white', mec=RED, mew=1.2, ms=5, zorder=3,
            label='same cluster with equal slots')
    ax.annotate('equal-slot round (300.3 ms)', xy=(R_eq / 1e3, dv), xytext=(150, -0.30), fontsize=7, va='center',
                color=RED, arrowprops=dict(arrowstyle='-', lw=0.5, color=RED, shrinkA=0, shrinkB=3))
    ax.text(8, -0.08, r'$\delta<0$: drift alone exceeds $\pi_{NG}$', fontsize=7, color=RED, va='top')
    ax.legend(loc='upper right', fontsize=6.3, handlelength=1.4, labelspacing=0.3, borderpad=0.4)
    ax.set_xlabel(r'Resynchronisation interval $R_{int}$ (ms)'); ax.set_ylabel(r'Covert shift per round $\delta$ (µs)')
    ax.set_xlim(-8, 330); ax.set_ylim(-0.45, 1.78)
    return fig


# ---------------------------------------------------------------------------------------------- Fig. A4
class _Trace(S.Sim):
    def __init__(self, *a, **k):
        super().__init__(*a, **k); self.log = []; self._choice = None

    def _optimal_choice(self, gap, margin=0.15):
        c, d = super()._optimal_choice(gap, margin); self._choice = (c, d); return c, d

    def _adaptive_choice(self, cs):
        c = super()._adaptive_choice(cs); self._choice = (c, None); return c

    def step_round(self):
        atk = self.A['attacker']; r = self.r; c0 = self.L['collisions']; self._choice = None; D0 = self.D
        super().step_round()
        self.log.append(dict(round=r - self.A['start'], D=D0, ev=[x[1] for x in self.ev[atk] if x[0] == r],
                             coll=self.L['collisions'] > c0, choice=self._choice))


def _timeline(typ, seed, env):
    s = _Trace(S.env_params(env), dict(type=typ, attacker='SFN2', start=E.START, assume='v2'), seed)
    for _ in range(E.START + 10):
        s.step_round()
    th = S.Params().Pi + S.Params().eps
    out = []
    for l in s.log:
        if not 0 <= l['round'] <= 7:
            continue
        D, ch = l['D'], l['choice']
        if typ == 'A4':
            act, d = 'tx', D
        elif typ == 'A4s':
            act, d = ('silent', None) if 'D8' in l['ev'] else ('tx', D)
        elif typ == 'A4m':
            act, d = {'ontime': ('tx', 0.0), 'shifted': ('tx', D), 'silent': ('silent', None)}[ch[0]]
        else:
            act, d = ('silent', None) if ch[0] == 'silent' else ('tx', ch[1])
        cat = 'collision' if l['coll'] else ('silent' if act == 'silent' else ('outside' if d > th else 'hidden'))
        out.append((l['round'], cat, d))
    return out, s.L['alarm_round'] - E.START


def fig_a4_detection(env=E.ENV):
    e1 = pd.read_csv(_csv('e1_detection'))
    v2 = e1[e1.detector == 'v2']
    pick = {}
    for typ in ('A4', 'A4s', 'A4m', 'A4x'):
        d = v2[(v2.attack == typ) & (v2.attacker == 'SFN2')]
        c = d[(d.rounds_to_alarm == d.rounds_to_alarm.median()) & (d.rounds_to_collision == d.rounds_to_collision.median())]
        if typ == 'A4x':
            c = d[d.rounds_to_collision <= d.rounds_to_alarm]
            c = c[c.rounds_to_collision == c.rounds_to_collision.median()]
        pick[typ] = int(c.seed.iloc[0])
    rows = [('A4', 'A4, transmitting'), ('A4s', 'A4s, silent'), ('A4m', 'A4m, mixed'), ('A4x', 'A4x, optimal')]
    fill = {'hidden': '#DDDDDD', 'outside': BLUE_LIGHT, 'silent': 'white', 'collision': RED}  # all cell text is black
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.16, 2.45), gridspec_kw=dict(wspace=0.30, width_ratios=[1.12, 1]))
    for i, (typ, name) in enumerate(rows):
        y = len(rows) - 1 - i
        st, al = _timeline(typ, pick[typ], env)
        ax1.add_patch(Rectangle((al + 0.5, y - 0.45), 8 - (al + 0.5), 0.9, color=TEAL, alpha=0.13, lw=0, zorder=0))
        for r, cat, d in st:
            a = 0.3 if r > al else 1.0
            ax1.add_patch(Rectangle((r - 0.42, y - 0.36), 0.84, 0.72, facecolor=fill[cat], alpha=a,
                                    edgecolor=ORANGE if cat == 'silent' else 'none', lw=1.3, zorder=2))
            if d is not None and cat != 'collision':
                ax1.text(r, y, f'{d:.1f}', ha='center', va='center', fontsize=6.5, zorder=3, alpha=max(a, 0.55),
                         color='black')
            if cat == 'collision':
                ax1.text(r, y, '×', ha='center', va='center', fontsize=9, color='black' if a == 1.0 else RED, zorder=3)
        ax1.plot([al + 0.5] * 2, [y - 0.48, y + 0.48], color=TEAL, lw=1.8, zorder=4)
    ax1.set_yticks(range(len(rows))); ax1.set_yticklabels([n for _, n in rows][::-1])
    ax1.set_xlim(-0.6, 7.6); ax1.set_ylim(-0.6, len(rows) - 0.4); ax1.set_xticks(range(8))
    ax1.set_xlabel('Round after attack start'); ax1.tick_params(axis='y', length=0)
    ax1.legend(handles=[Patch(facecolor='#DDDDDD', label='hidden (inside D1 band)'), Patch(facecolor=BLUE_LIGHT, label='outside D1 band'),
                        Patch(facecolor='white', edgecolor=ORANGE, label='silent slot'), Patch(facecolor=RED, label='collision'),
                        Line2D([], [], color=TEAL, lw=1.8, label='alarm'),
                        Patch(facecolor=TEAL, alpha=0.13, label='removed by the fence')],
               loc='upper center', bbox_to_anchor=(0.5, -0.27), ncol=3, fontsize=6.5, handlelength=1.4, columnspacing=0.9)
    rr = np.arange(0, 12)
    styles = {'A4': '-', 'A4s': (0, (4, 2)), 'A4x': (0, (1, 1.2))}
    for att, ls in styles.items():
        d = v2[v2.attack == att]
        for col, c in (('rounds_to_alarm', TEAL), ('rounds_to_collision', RED)):
            v = np.nan_to_num(d[col].values, nan=1e9)
            ax2.step(rr, [np.mean(v <= k) for k in rr], where='post', color=c, lw=1.5, ls=ls)
    ax2.set_xlabel('Round after attack start'); ax2.set_ylabel('Fraction of runs')
    ax2.set_xlim(0, 11); ax2.set_ylim(-0.02, 1.04); ax2.set_xticks(range(0, 12, 2))
    h = [Line2D([], [], color=TEAL, lw=1.5), Line2D([], [], color=RED, lw=1.5)] + \
        [Line2D([], [], color='0.25', lw=1.5, ls=ls) for ls in styles.values()]
    ax2.legend(h, ['alarm', 'first collision', 'A4, transmitting', 'A4s, silent', 'A4x, optimal'], loc='lower right',
               bbox_to_anchor=(1.0, 0.02), fontsize=6.5, handlelength=2.4, labelspacing=0.3)
    letter(ax1, 'a', -0.30); letter(ax2, 'b')
    return fig


# ---------------------------------------------------------------------------------------------- Fig. gap
def fig_gap():
    d = pd.read_csv(os.path.join(RES, 'e2b_gap.csv'))
    P = d.groupby(['response', 'K_ev', 'ifg']).prevented.mean()
    gaps = sorted(d.ifg.unique())
    fig, ax = plt.subplots(figsize=(3.5, 2.35))
    for resp, col, ls, name, lat in (('fence', TEAL, '-', 'fence', 1), ('next_round', MAGENTA, (0, (4, 2)), 'switch only', 2)):
        for K, lw, al in ((1, 0.8, 0.5), (3, 0.8, 0.5), (2, 1.8, 1.0)):
            ax.plot(gaps, [P[(resp, K, g)] for g in gaps], color=col, ls=ls, lw=lw, alpha=al,
                    marker='o' if K == 2 else None, ms=3.5, label=f'{name}, $K_{{ev}}=2$' if K == 2 else None,
                    zorder=3 if K == 2 else 2)
        # K_ev = 3 label beside the thin curve where it rises (fence left of it, switch right of it)
        if resp == 'fence':
            ax.text(7.85, 0.50, '$K_{ev}=3$', color=col, fontsize=6, ha='right', va='center')
        else:
            ax.text(9.65, 0.45, '$K_{ev}=3$', color=col, fontsize=6, ha='left', va='center')
        g = E.gap_bound(S.Params(), K_ev=2, latency=lat)[0]
        ax.plot([g, g], [1.10, 1.17], color=col, lw=1.6, clip_on=False)
        ax.text(g, 1.19, f'{g:.1f}', color=col, ha='center', va='bottom', fontsize=6.5, clip_on=False)
    ax.axvline(4.0, color='0.5', lw=0.7, ls=(0, (1, 1.5)), zorder=1)
    ax.text(3.92, 0.93, 'case study', color='0.35', fontsize=6.5, ha='right')
    ax.set_xlabel('Inter-frame gap $g$ (µs)'); ax.set_ylabel('Fraction of A4x runs prevented')
    ax.set_xlim(2.6, 13.2); ax.set_ylim(-0.04, 1.07); ax.set_xticks(gaps)
    ax.legend(loc='lower right', bbox_to_anchor=(1.0, 0.02), fontsize=6.5, handlelength=2.4)
    return fig


# ---------------------------------------------------------------------------------------------- Fig. duration
def fig_duration():
    d = pd.read_csv(os.path.join(RES, 'e8_duration.csv'))
    d['dur'] = d.duration.replace({'persistent': 'pers.'})
    order = ['1', '2', '3', '4', '6', '10', 'pers.']
    d['dur'] = d['dur'].astype(str)
    x = np.arange(len(order))
    fig, ax = plt.subplots(figsize=(3.5, 2.35))
    series = [(('A1', 'bus'), BLUE, 'o', 'A1 injection, bus'), (('A2', 'bus'), MAGENTA, 's', 'A2 spoofing, bus'),
              (('A3', 'bus'), ORANGE, '^', 'A3 DoS, bus'), (('A5', 'bus'), CYAN, 'D', 'A5 length, bus')]
    for (att, topo), c, m, lab in series:
        g = d[(d.attack == att) & (d.topology == topo)].groupby('dur').detected.mean()
        ax.plot(x, [g.get(o, np.nan) for o in order], color=c, marker=m, ms=4, lw=1.5, label=lab)
    star = d[d.topology == 'star'].groupby('dur').detected.mean()
    ax.plot(x, [star.get(o, np.nan) for o in order], color=TEAL, ls=(0, (4, 2)), lw=1.5, marker='o', mfc='white',
            ms=4, label='A1–A3, star')
    ax.set_xticks(x); ax.set_xticklabels(order)
    ax.set_xlabel('Attack duration (rounds)'); ax.set_ylabel('Fraction of runs detected')
    ax.set_ylim(-0.04, 1.06)
    ax.legend(loc='lower right', fontsize=6.5, handlelength=2.2, labelspacing=0.3)
    return fig


# ---------------------------------------------------------------------------------------------- Fig. trade-off
def fig_tradeoff():
    """Detection against false alarms per hour for K_ev = 1, 2, 3 (collision threshold garble_k = 3; thresholds 2
    and 4 are in e9_tradeoff.csv: 2 detects the two-round collision attack A3 at a higher false-alarm rate). A setting with no false alarm is drawn
    at the rule-of-three 95% upper bound, as an open marker with an arrow pointing left."""
    d = pd.read_csv(os.path.join(RES, 'e9_tradeoff.csv'))
    d = d[d.garble_k == 3].copy()
    d['hours'] = d.benign_rounds / ROUNDS_PER_HOUR
    d['zero'] = d.false_alarms == 0
    d['x'] = np.where(d.zero, 3.0 / d.hours, d.false_alarms / d.hours)
    d['det'] = 100 * d.detected / d.attack_runs
    fig, ax = plt.subplots(figsize=(3.5, 2.45))
    envcol = {'realistic': BLUE, 'harsh': RED}
    for env, g in d.groupby('env', sort=False):
        g = g.sort_values('K_ev')
        c = envcol[env]
        ax.plot(g.x, g.det, '-', color=c, lw=1.6, zorder=2)
        for _, r in g.iterrows():
            ax.plot(r.x, r.det, 'o', ms=6.5, color=c, mfc='white' if r.zero else c, mew=1.5, zorder=3)
            if r.zero:
                ax.annotate('', xy=(r.x / 1.9, r.det), xytext=(r.x / 1.12, r.det),
                            arrowprops=dict(arrowstyle='-|>', lw=0.9, color=c, mutation_scale=7), zorder=3)
            dy = {('realistic', 1): 2.6, ('realistic', 2): 2.6, ('realistic', 3): 2.6,
                  ('harsh', 1): -4.3, ('harsh', 2): -4.3, ('harsh', 3): -4.3}[(env, r.K_ev)]
            dx = {('harsh', 2): 1.75, ('realistic', 3): 0.55, ('harsh', 3): 1.6}.get((env, r.K_ev), 1.0)   # keep labels clear of the lines
            ax.text(r.x * dx, r.det + dy, f'$K_{{ev}}$={int(r.K_ev)}', color=c, fontsize=6.5, ha='center')
    sel = d[d.K_ev == 2]
    ax.plot(sel.x, sel.det, 'o', ms=13, mfc='none', mec='black', mew=0.8, zorder=4)
    ax.set_xscale('log')
    ax.set_xlim(0.8, 1500)
    ax.set_ylim(50, 88)
    ax.set_xlabel('False alarms per hour of operation (log scale)')
    ax.set_ylabel('Attack runs detected (%)')
    h = [Line2D([], [], color=BLUE, marker='o', lw=1.6, ms=5, label='realistic environment'),
         Line2D([], [], color=RED, marker='o', lw=1.6, ms=5, label='harsh environment'),
         Line2D([], [], color='0.35', marker='o', ls='none', mfc='white', mew=1.3, ms=5,
                label='no false alarm: 95% upper bound'),
         Line2D([], [], color='black', marker='o', ls='none', mfc='none', ms=9, mew=0.8, label='setting used')]
    ax.legend(handles=h, loc='lower right', fontsize=6.5, labelspacing=0.35, handletextpad=0.4)
    return fig


# ---------------------------------------------------------------------------------------------- Theorem 3
def _poisson_ci(x):
    """95% interval for a Poisson count (Byar's approximation; rule of three for zero)."""
    z = 1.96
    lo = 0.0 if x == 0 else x * (1 - 1 / (9 * x) - z / (3 * np.sqrt(x))) ** 3
    hi = 3.0 if x == 0 else (x + 1) * (1 - 1 / (9 * (x + 1)) + z / (3 * np.sqrt(x + 1))) ** 3
    return lo, hi


def fa_theory_table():
    """Observed false intrusions per hour (first alarms over exposure) and Theorem 3's prediction from the
    measured per-node item rates, per impairment multiplier and K_ev (e11_fa_scaling)."""
    import theory as T
    d = pd.read_csv(_csv('e11_fa_scaling'))
    rows = []
    for m, gm in d.groupby('multiplier'):
        nodes = int(gm.nodes.iloc[0])
        a = gm.timing_items.sum() / (gm.rounds.sum() * nodes)
        if 'silence_episodes' in gm:
            # isolated silent rounds, and episodes of two or more consecutive ones (a predicted freeze)
            b = gm.isolated_silences.sum() / (gm.rounds.sum() * nodes)
            b_e = gm.silence_episodes.sum() / (gm.rounds.sum() * nodes)
        else:
            b, b_e = gm.silence_items.sum() / (gm.rounds.sum() * nodes), 0.0
        for K, g in gm.groupby('K_ev'):
            # Theorem 3 counts intrusions built from evidence (D1, D2, D5, D8); collision alarms (D4) that
            # interference raises are a separate kind (Theorem 4), counted apart
            if 'first_intrusion_rule' in g:
                ev = g.first_intrusion_rule.isin(['D1', 'D2', 'D5', 'D8'])
                d4 = int((g.first_intrusion_rule == 'D4').sum())
            else:
                ev, d4 = g.first_intrusion_round.notna(), 0
            alarms = int(ev.sum())
            expo = float(np.where(g.first_intrusion_round.notna(), g.first_intrusion_round + 1, g.rounds).sum())
            lo, hi = _poisson_ci(alarms)
            rows.append(dict(multiplier=m, K_ev=K, a=a, b=b, b_e=b_e, alarms=alarms, collision_alarms=d4,
                             exposure_rounds=expo,
                             observed_per_h=alarms / expo * ROUNDS_PER_HOUR, lo_per_h=lo / expo * ROUNDS_PER_HOUR,
                             hi_per_h=hi / expo * ROUNDS_PER_HOUR,
                             theory_per_h=T.fa_rate_per_hour(a, b, nodes, ROUNDS_PER_HOUR, W=10, K=K,
                                                             b_e=b_e, L_min=2)))
    return pd.DataFrame(rows)


def fig_fa_theory():
    t = fa_theory_table()
    fig, ax = plt.subplots(figsize=(3.5, 2.55))
    col = {1: RED, 2: BLUE, 3: TEAL}
    for K, g in t.groupby('K_ev'):
        g = g.sort_values('multiplier')
        ax.plot(g.multiplier, g.theory_per_h, '-', color=col[K], lw=1.5, label=f'Theorem 3, $K_{{ev}}$={K}')
        pos = g.alarms > 0
        ax.errorbar(g.multiplier[pos], g.observed_per_h[pos],
                    yerr=[g.observed_per_h[pos] - g.lo_per_h[pos], g.hi_per_h[pos] - g.observed_per_h[pos]],
                    fmt='o', ms=4.5, color=col[K], mfc=col[K], capsize=2, lw=0.9)
        zero = ~pos
        ax.plot(g.multiplier[zero], g.hi_per_h[zero], 'v', ms=5, color=col[K], mfc='white', mew=1.2)
    ax.set_xscale('log'); ax.set_yscale('log')
    ax.set_xlabel('Impairment rates (multiple of the realistic environment)')
    ax.set_ylabel('False intrusions per hour')
    h = [Line2D([], [], color=col[k], lw=1.5, label=f'$K_{{ev}}={k}$: theory') for k in (1, 2, 3)] + \
        [Line2D([], [], color='0.3', marker='o', ls='none', ms=4.5, label='simulation, 95% CI'),
         Line2D([], [], color='0.3', marker='v', ls='none', mfc='white', ms=5, label='none observed: upper bound')]
    ax.legend(handles=h, loc='lower right', fontsize=6.3, labelspacing=0.3, handletextpad=0.4)
    return fig


# ---------------------------------------------------------------------------------------------- scaling
def fig_scaling():
    """Cluster size: every attack is detected at every size; what changes is the optimal attacker's lead."""
    d = pd.read_csv(_csv('e12_scaling'))
    a = d[d.kind == 'attack']
    fig, ax = plt.subplots(figsize=(3.5, 2.35))
    det = a.groupby('nodes').detected.mean() * 100
    ax.plot(det.index, det.values, '-', color=TEAL, lw=2.2, marker='s', ms=4.5, label='detected, every attack')
    for typ, c, mk, lab in (('A4', BLUE, 'o', 'alarm before collision, A4, A4m, A8'),
                            ('A4x', RED, 'v', 'alarm before collision, A4x')):
        g = a[a.attack.isin(['A4', 'A4m', 'A8'] if typ == 'A4' else ['A4x'])].groupby('nodes')
        y = g.alarm_before_collision.mean() * 100
        ax.plot(y.index, y.values, '--' if typ == 'A4' else '-', color=c, lw=1.5, marker=mk, ms=4.5, label=lab)
    named = a.groupby('nodes').named.apply(lambda s_: (s_ == 'innocent').mean() * 100)
    ax.plot(named.index, named.values, ':', color=MAGENTA, lw=1.5, marker='x', ms=5, label='correct node named')
    ax.set_xticks([4, 8, 12, 16]); ax.set_xlabel('Nodes in the cluster'); ax.set_ylabel('Attack runs (%)')
    ax.set_ylim(-6, 112)
    ax.legend(loc='center right', fontsize=6.3, labelspacing=0.3, handletextpad=0.4, bbox_to_anchor=(1.0, 0.58))
    return fig


FIGS = {'fig_covert_shift': fig_covert_shift, 'fig_a4_detection': fig_a4_detection, 'fig_gap': fig_gap,
        'fig_duration': fig_duration, 'fig_tradeoff': fig_tradeoff, 'fig_fa_theory': fig_fa_theory,
        'fig_scaling': fig_scaling}

if __name__ == '__main__':
    os.makedirs(OUT, exist_ok=True)
    style()
    for name, fn in FIGS.items():
        f = fn()
        f.savefig(os.path.join(OUT, name + '.pdf'))
        plt.close(f)
        print('wrote', name + '.pdf')
