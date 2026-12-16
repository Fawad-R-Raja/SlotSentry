"""
Compares the OMNeT++ results with those of the SlotSentry simulator and writes
results/crosscheck_comparison.csv.
Usage: python3 crosscheck_compare.py [<python results folder>] [<output csv>]

Author:      Dr. Fawad Riasat Raja
Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia
"""
import os
import sys

import numpy as np
import pandas as pd
from scipy.stats import chi2

HERE = os.path.dirname(os.path.abspath(__file__))
O = os.path.join(HERE, 'results')
P = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, '..', 'results')
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(O, 'crosscheck_comparison.csv')
START = 6
RPH = 106677.0          # rounds per hour of the case study (Python: paper_numbers.rounds_per_hour)
GAPS = (4.0, 7.0, 10.0, 12.0)


def wilson(k, n, z=1.96):
    if n == 0:
        return (np.nan, np.nan)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def classify(row):
    w = row.alarm_who
    if row.alarm_round < START or pd.isna(w) or w == '':
        return 'none'
    truth = row.attacker if row.attack in ('A4', 'A4s', 'A4m', 'A4x', 'A5') else 'branch:bx'
    return 'culprit' if w == truth else ('unattributed' if w == 'unattributed' else 'correct_node')


def main():
    att = pd.concat([pd.read_csv(os.path.join(O, f)) for f in ('omnet_attacks.csv', 'omnet_attacks2.csv')],
                    ignore_index=True)
    att['named'] = att.apply(classify, axis=1)
    att['detected'] = att.alarm_round >= START
    att['rta'] = np.where(att.detected, att.alarm_round - START, np.nan)
    att['abc'] = att.detected & ((att.first_collision < 0) | (att.alarm_round < att.first_collision))
    py = pd.read_csv(os.path.join(P, 'e1_detection.csv'))
    py = py[(py.detector == 'v2') & py.attack.isin(att.attack.unique())].copy()
    py['named'] = np.where(~py.detected, 'none',
                           py.named.map({'correct': 'culprit', 'unattributed': 'unattributed'}).fillna('correct_node'))
    py = py.rename(columns={'rounds_to_alarm': 'rta', 'alarm_before_collision': 'abc', 'rule': 'alarm_rule'})
    rows = []

    def add(sim, attack, topo, metric, k, n):
        lo, hi = wilson(k, n)
        rows.append(dict(simulator=sim, attack=attack, topology=topo, metric=metric, value=k / n if n else np.nan,
                         ci95_low=lo, ci95_high=hi, runs=n, note=''))

    for (a, t), g in att.groupby(['attack', 'topology']):
        q = py[(py.attack == a) & (py.topology == t)]
        for sim, df in (('OMNeT++', g), ('Python', q)):
            n = len(df)
            if n == 0:
                continue
            add(sim, a, t, 'detected', int(df.detected.sum()), n)
            add(sim, a, t, 'named culprit', int((df.named == 'culprit').sum()), n)
            add(sim, a, t, 'unattributed', int((df.named == 'unattributed').sum()), n)
            add(sim, a, t, 'correct node named', int((df.named == 'correct_node').sum()), n)
            add(sim, a, t, 'alarm before first collision', int(df.abc.sum()), n)
            rows.append(dict(simulator=sim, attack=a, topology=t, metric='median rounds to alarm',
                             value=float(df.rta.median()), ci95_low=np.nan, ci95_high=np.nan, runs=n, note=''))
            rows.append(dict(simulator=sim, attack=a, topology=t, metric='first rule (most common)', value=np.nan,
                             ci95_low=np.nan, ci95_high=np.nan, runs=n, note=df.alarm_rule.mode().iloc[0]))
    gap = pd.read_csv(os.path.join(O, 'omnet_gap.csv'))
    gap['detected'] = gap.alarm_round >= START
    gap['abc'] = gap.detected & ((gap.first_collision < 0) | (gap.alarm_round < gap.first_collision))
    e2b = pd.read_csv(os.path.join(P, 'e2b_gap.csv'))
    for ifg in GAPS:
        g = gap[gap.label == f'A4x-gap{ifg:g}']
        if len(g):
            add('OMNeT++', 'A4x', f'bus, gap {ifg:g} us', 'alarm before first collision', int(g.abc.sum()), len(g))
        q = e2b[(e2b.response == 'fence') & (e2b.K_ev == 2) & (e2b.ifg == ifg)]
        if len(q):
            add('Python', 'A4x', f'bus, gap {ifg:g} us', 'prevented by the fence', int(q.prevented.sum()), len(q))
    ben = pd.read_csv(os.path.join(O, 'omnet_benign.csv'))
    p0 = pd.read_csv(os.path.join(P, 'e0a_benign.csv'))
    p0 = p0[p0.detector == 'v2']

    def kindrate(df, kind, sim, env):
        k = int((df.alarm_kind == kind).sum())
        rounds = np.where(df.alarm_round >= 0, df.alarm_round + 1, df.rounds).sum()
        h = rounds / RPH
        lo = chi2.ppf(0.025, 2 * k) / 2 / h if k > 0 else 0.0
        hi = chi2.ppf(0.975, 2 * k + 2) / 2 / h
        rows.append(dict(simulator=sim, attack='none', topology='bus and star',
                         metric=f'first {kind} alarms per hour ({env})', value=k / h, ci95_low=lo, ci95_high=hi,
                         runs=len(df), note=f'{h:.2f} h'))

    for env in ('Realistic', 'Harsh'):
        d = ben[ben.label == 'benign-' + env]
        kindrate(d, 'intrusion', 'OMNeT++', env.lower())
        kindrate(d, 'fault', 'OMNeT++', env.lower())
        q = p0[p0.env == env.lower()].copy()
        q['alarm_kind'] = np.where(q.intrusion, 'intrusion', np.where(q.fault, 'fault', ''))
        q['alarm_round'] = np.where(q.alarm, q.first_alarm_round, -1)
        kindrate(q, 'intrusion', 'Python', env.lower())
        kindrate(q, 'fault', 'Python', env.lower())
        for sim, df, col in (('OMNeT++', d, 'max_precision_us'), ('Python', q, 'max_precision_us')):
            if col in df:
                rows.append(dict(simulator=sim, attack='none', topology='bus and star',
                                 metric=f'largest clock difference, us ({env.lower()})', value=float(df[col].max()),
                                 ci95_low=np.nan, ci95_high=np.nan, runs=len(df), note=''))
    out = pd.DataFrame(rows)
    out.to_csv(OUT, index=False)
    print(f'{len(out)} rows -> {OUT}')


if __name__ == '__main__':
    main()
