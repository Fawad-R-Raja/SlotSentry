"""
Checks the timing (V1-V3) with the Z3 SMT solver and takes K (V4) from worst_case_k.py;
writes results/z3_verification.csv.

Author:      Dr. Fawad et al.
Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia
"""
import os
import sys
import pandas as pd
import z3

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import slotsentry_sim as S  # noqa: E402

P0 = S.Params()
ALPHA, BETA = P0.GS, P0.GB            # guardian acceptance window around the (shifted) nominal start
PI, EPS = P0.Pi, P0.eps
DMAX = max(P0.pi_NG - 2 * P0.rho * r['length'] for r in S.medl('normal'))
FT_E, GS_A = 2.0, 2.0 - P0.GS        
H = 28
import worst_case_k  # noqa: E402


def q(x):
    return z3.RealVal(repr(round(float(x), 9)))


# ------------------------------------------------------------------------------------------------ V1
def v1_switch_overlap(g):
   
    s = z3.Solver()
    st_p, L_p, c_p, c_q = z3.Reals('st_p L_p c_p c_q')
    s.add(st_p >= 0, L_p > 0)
    st_q = st_p + L_p + q(g)                             # every MEDL ends a slot (and a round) with the gap g
    s.add(z3.And(c_p - c_q <= q(PI), c_q - c_p <= q(PI)))  # correct clocks within the precision
    end_p = st_p + L_p + q(FT_E) + c_p                   # latest end of p's frame (truncated by its guardian)
    open_q = st_q + q(GS_A) + c_q                        # q's guardian opens GS after q's slot start
    s.add(end_p > open_q)                                # overlap with q's window
    return s.check()


# ------------------------------------------------------------------------------------------------ V2, V3
def attack_model(g, K, latency, W=10):

    s = z3.Solver()
    d = [z3.Real(f'd{r}') for r in range(H)]           # covert shift gained in round r
    x = [z3.Real(f'x{r}') for r in range(H)]           # attacker's real start offset in round r
    sil = [z3.Bool(f'silent{r}') for r in range(H)]
    D = []
    acc = q(0)
    for r in range(H):
        s.add(d[r] >= 0, d[r] <= q(DMAX))
        acc = acc + d[r]
        D.append(acc)
        s.add(x[r] >= D[r] - q(ALPHA), x[r] <= D[r] + q(BETA))
    # evidence: a silent round, or a start outside the D1 band as the monitor sees it; the monitor's clock
    # and timestamp errors are chosen in the attacker's favour, so a start up to Pi + eps late can hide
    ev = [z3.Or(sil[r], x[r] > q(PI + EPS), x[r] < -q(PI + EPS)) for r in range(H)]
    # collision: the attacker transmits and reaches a victim that starts up to Pi early
    col = [z3.And(z3.Not(sil[r]), x[r] >= q(g - PI)) for r in range(H)]
    # alarm by the end of round r: K items of evidence in the last W rounds
    alarm = []
    for r in range(H):
        win = [z3.If(ev[i], 1, 0) for i in range(max(0, r - W + 1), r + 1)]
        alarm.append(z3.Sum(win) >= K)
    # the fence holds from round t + latency if an alarm was raised by the end of round t
    fenced = []
    for r in range(H):
        t = r - latency
        if latency == 0:
            fenced.append(z3.Or([alarm[i] for i in range(0, r + 1)]))      # alarm in or before round r
        else:
            fenced.append(z3.Or([alarm[i] for i in range(0, t + 1)]) if t >= 0 else z3.BoolVal(False))
    s.add(z3.Or([z3.And(col[r], z3.Not(fenced[r])) for r in range(H)]))
    return s


def bound(K, latency):
    if latency == 0 and K == 1:
        return 2 * PI + EPS
    return ALPHA + BETA + 2 * PI + EPS + (K + latency - 1) * DMAX


def threshold(K, latency, lo=2.0, hi=16.0, tol=1e-3):
    #Smallest gap g for which the attack model is unsat, by bisection on Z3 results.
    while hi - lo > tol:
        mid = (lo + hi) / 2
        if attack_model(mid, K, latency).check() == z3.sat:
            lo = mid
        else:
            hi = mid
    return hi


def main():
    rows = []
    gmin = FT_E + PI - GS_A
    for g in (gmin, gmin - 0.01, 4.0, 7.0):
        rows.append(dict(check='V1 no overlap at a switch (R3/R5), any slot lengths', g_us=round(g, 3),
                         K_ev=None, latency=None, expected='unsat' if g >= gmin else 'sat',
                         z3=str(v1_switch_overlap(g)), closed_form_us=round(gmin, 3), z3_threshold_us=None))
    K_thesis, witness = worst_case_k.worst('excused', K_ev=P0.K_ev, S=P0.S_silent, W=P0.W)
    K_ev_mode, _ = worst_case_k.worst('evidence', K_ev=P0.K_ev, S=P0.S_silent, W=P0.W)
    rows.append(dict(check='V4 K under the thesis membership (exhaustive search), expected silence excused',
                     g_us=None, K_ev=P0.K_ev, latency=None, expected='8', z3=str(K_thesis), closed_form_us=None,
                     z3_threshold_us=None))
    rows.append(dict(check='V4 K under the thesis membership (exhaustive search), expected silence as evidence',
                     g_us=None, K_ev=P0.K_ev, latency=None, expected='6', z3=str(K_ev_mode), closed_form_us=None,
                     z3_threshold_us=None))
    print('V4 witness (K = %d):' % K_thesis, witness)
    for K in (1, 2, 3, K_ev_mode, K_thesis):
        for name, lat in (('V2 alarm no later than the first collision', 0), ('V3 fence before the first collision', 1),
                          ('V3 mode switch alone (latency 2) before the first collision', 2)):
            b = bound(K, lat)
            thr = threshold(K, lat)
            for g, exp in ((b + 0.005, 'unsat'), (b, 'sat'), (b - 0.02, 'sat'),
                           (4.0, 'sat' if 4.0 <= b else 'unsat'), (7.0, 'sat' if 7.0 <= b else 'unsat'),
                           (10.0, 'sat' if 10.0 <= b else 'unsat'), (12.0, 'sat' if 12.0 <= b else 'unsat')):
                rows.append(dict(check=name, g_us=round(g, 3), K_ev=K, latency=lat, expected=exp,
                                 z3=str(attack_model(g, K, lat).check()), closed_form_us=round(b, 3),
                                 z3_threshold_us=round(thr, 2)))
    df = pd.DataFrame(rows)
    df['agrees'] = df.expected.astype(str) == df.z3.astype(str)
    out = os.path.join(HERE, 'results', 'z3_verification.csv')
    os.makedirs(os.path.dirname(out), exist_ok=True)
    df.to_csv(out, index=False)
    print(df.to_string(index=False))
    print('all checks agree with the closed forms' if df.agrees.all() else 'MISMATCH')
    # one concrete counterexample for the case-study gap, to show what an undetected strike looks like
    s = attack_model(4.0, 2, 1)
    if s.check() == z3.sat:
        m = s.model()
        print('\nCounterexample at g = 4 us, K_ev = 2, fence latency 1 (round: shift D, start x, silent):')
        acc = 0.0
        for r in range(H):
            dv = float(m.eval(z3.Real(f'd{r}')).as_fraction()); acc += dv
            xv = float(m.eval(z3.Real(f'x{r}')).as_fraction())
            sv = z3.is_true(m.eval(z3.Bool(f'silent{r}')))
            hit = (not sv) and xv >= 4.0 - PI
            print(f'  {r:2d}: D={acc:5.2f}  x={xv:5.2f}  {"silent" if sv else ("COLLISION" if hit else "")}')
            if hit:
                break
    return df


if __name__ == '__main__':
    main()
