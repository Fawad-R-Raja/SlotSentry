"""
Runs every experiment of the SlotSentry paper with slotsentry_sim.py and writes the results to
results/*.csv. 

Author:      Dr. Fawad et al.
Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia
"""
import os
import sys
import time
import numpy as np
import pandas as pd

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, 'results')
os.makedirs(OUT, exist_ok=True)
sys.path.insert(0, HERE)
import slotsentry_sim as S  # noqa: E402

ENV = 'realistic'                    # environment of every experiment unless stated (slotsentry_sim.ENVIRONMENTS)


def P(**kw):
    """Parameters of the default environment, with overrides."""
    return S.env_params(ENV, **kw)


START = 6
RECOMMENDED_GAP = 12.0     # smallest whole-microsecond gap above the bound of Proposition 2 (K = 8, latency 1)
ROUNDS = 60
SEEDS = range(200)
DETECTORS = ('rate', 'timing', 'guardian', 'syncguard', 'v1', 'v2')
A4_TYPES = ('A4', 'A4s', 'A4m', 'A4x')


def successor(n):
    order = S.NODES + ['MON']
    return order[(order.index(n) + 1) % len(order)]


def legit_plan(rounds, every=250):
    cyc = ['auth', 'normal', 'excl:VCN', 'normal', 'excl:SFN1', 'normal', 'excl:Camera', 'normal',
           'excl:SFN2', 'normal']
    out, k = [], 0
    for r in range(every, rounds, every):
        out.append((r - r % 3, cyc[k % len(cyc)]))
        k += 1
    return tuple(out)


def classify(sus, truth, atk_dict):
    if sus is None:
        return 'none'
    if truth == 'FOREIGN':
        if isinstance(sus, str) and (sus.startswith('branch:bx') or sus == 'FOREIGN'):
            return 'correct'
        if isinstance(sus, str) and sus.startswith('unattributed'):
            return 'unattributed'
        return 'innocent'
    if sus == truth:
        return 'correct'
    if isinstance(sus, str) and sus.startswith('unattributed'):
        return 'unattributed'
    return 'innocent'


# ------------------------------------------------------------------------------------------------ E0
def e0a_benign(n_seeds=34, rounds=3000, detectors=DETECTORS):
    rows = []
    plan = legit_plan(rounds)
    for det in detectors:
        seeds = range(n_seeds if det == 'v2' else max(10, n_seeds // 5))
        for env in ('ideal', 'realistic', 'harsh'):
            for topo in ('bus', 'star'):
                for drift in ('redraw', 'persistent'):
                    for seed in seeds:
                        p = S.env_params(env, topology=topo, drift=drift, detector=det, legit_switches=plan)
                        o = S.run(p, None, rounds=rounds, seed=10_000 + seed)
                        rows.append(dict(detector=det, env=env, topology=topo, drift=drift, seed=seed,
                                         rounds=rounds, max_precision_us=o['max_precision'],
                                         raw_hits=sum(o['rule_hits'].values()),
                                         alarm=o['alarm_round'] is not None,
                                         first_alarm_round=o['alarm_round'],
                                         intrusion=o['intrusion_round'] is not None,
                                         fault=o['fault_round'] is not None,
                                         legit_switches=o['legit_switches_done'],
                                         overlap_violations=o['overlap_violations'],
                                         benign_losses=o['benign_losses']))
    return pd.DataFrame(rows)


def e0b_crash(n_seeds=200, rounds=100):
    rows = []
    for det in ('rate', 'timing', 'syncguard', 'v1', 'v2'):
        for topo in ('bus', 'star'):
            for seed in range(n_seeds):
                rng = np.random.default_rng(50_000 + seed)
                node = S.NODES[seed % 4]
                cr = int(rng.integers(20, 40))
                p = P(topology=topo, detector=det, crash=dict(node=node, round=cr, down=9))
                o = S.run(p, None, rounds=rounds, seed=50_000 + seed)
                kind = 'none'
                if o['intrusion_round'] is not None and (o['fault_round'] is None or
                                                         o['intrusion_round'] <= o['fault_round']):
                    kind = 'intrusion'
                elif o['fault_round'] is not None:
                    kind = 'fault'
                rows.append(dict(detector=det, topology=topo, seed=seed, node=node, crash_round=cr,
                                 report=kind, suspect=o['first_suspect'],
                                 rounds_to_report=(o['alarm_round'] - cr) if o['alarm_round'] is not None else np.nan))
    return pd.DataFrame(rows)


def e0c_precision(n_seeds=20, rounds=3000):
    rows = []
    for rho in (2e-6, 4e-6, 6e-6, 8e-6, 10e-6):
        for drift in ('redraw', 'persistent'):
            for seed in range(n_seeds):
                o = S.run(P(rho=rho, drift=drift), None, rounds=rounds, seed=20_000 + seed)
                rows.append(dict(rho_ppm=rho * 1e6, drift=drift, seed=seed, max_precision_us=o['max_precision'],
                                 alarm=o['alarm_round'] is not None, guardian_rejects=o['guardian_rejects'],
                                 benign_losses=o['benign_losses']))
    return pd.DataFrame(rows)


# ------------------------------------------------------------------------------------------------ E1
def attack_configs():
    cfgs = []
    for topo in ('bus', 'star'):
        for v in S.NODES:
            for t in ('A1', 'A2', 'A3'):
                cfgs.append((t, topo, dict(type=t, victim=v, start=START), 'FOREIGN', SEEDS))
    for t in A4_TYPES:
        for a in S.NODES:
            cfgs.append((t, 'bus', dict(type=t, attacker=a, start=START), a, SEEDS))
    lens = (75060.0, 4428.0, 20420.0)
    for rnd, w in ((0, 1), (1, 2), (2, 0), (0, 2)):
        cfgs.append(('A5', 'bus', dict(type='A5', attacker='Camera', round=rnd, L=lens[w], start=START), 'Camera',
                     SEEDS))
    for topo in ('star', 'bus'):
        cfgs.append(('A6', topo, dict(type='A6', victim='MON', start=START), 'FOREIGN', range(400)))
    cfgs.append(('A6i', 'bus', dict(type='A6i', attacker='VCN', start=START), 'VCN', range(800)))
    return cfgs


def e1_detection(detectors=DETECTORS):
    rows = []
    for det in detectors:
        for name, topo, atk, truth, seeds in attack_configs():
            atk = dict(atk, assume=det if det in ('v1', 'v2') else 'v2')
            for seed in seeds:
                o = S.run(P(topology=topo, detector=det), atk, rounds=ROUNDS, seed=seed)
                ar, fc = o['alarm_round'], o['first_collision_round']
                rows.append(dict(detector=det, attack=name, topology=topo,
                                 attacker=atk.get('attacker', 'FOREIGN'),
                                 victim=atk.get('victim', successor(atk['attacker']) if 'attacker' in atk else None),
                                 seed=seed, detected=ar is not None,
                                 kind=('intrusion' if o['intrusion_round'] is not None and o['intrusion_round'] == ar
                                       else ('fault' if ar is not None else 'none')),
                                 rule=o['first_rule'], suspect=o['first_suspect'],
                                 named=classify(o['first_suspect'], truth, atk),
                                 rounds_to_alarm=(ar - START) if ar is not None else np.nan,
                                 rounds_to_collision=(fc - START) if fc is not None else np.nan,
                                 alarm_before_collision=(ar is not None) and (fc is None or ar < fc),
                                 lead_rounds=(fc - ar) if (ar is not None and fc is not None) else np.nan,
                                 spoof_accepted=o['spoof_accepted'], wrong_mode=o['wrong_mode'],
                                 policy_rejects=o['policy_rejects'], switch_mode=o['switch_mode'],
                                 victim_losses=o['victim_losses'], victim_explained=o['victim_explained']))
    return pd.DataFrame(rows)


# ------------------------------------------------------------------------------------------------ E2
def e2_response(seeds=SEEDS):
    rows = []
    policies = [('v2', 'fence', 'bus', True), ('v2', 'next_round', 'bus', True), ('v2', 'deferred', 'bus', True),
                ('v1', 'immediate', 'bus', True), ('v1', 'deferred', 'bus', True), ('v2', 'fence', 'node', True),
                ('v2', 'fence', 'bus', False)]
    cases = [(t, 'bus', dict(type=t, attacker=a, start=START)) for t in A4_TYPES + ('A8',) for a in S.NODES]
    cases += [(t, topo, dict(type=t, victim='SFN1', start=START)) for t in ('A1', 'A2', 'A3') for topo in ('bus', 'star')]
    for det, resp, gmode, pattr in policies:
        for name, topo, atk in cases:
            if gmode == 'node' and not name.startswith('A4'):
                continue
            if not pattr and not (name.startswith('A4') or name == 'A8'):
                continue
            atk = dict(atk, assume=det)
            for seed in seeds:
                p = P(topology=topo, detector=det, response=resp, guardian_mode=gmode, prot_attrib=pattr)
                o = S.run(p, atk, rounds=ROUNDS, seed=seed)
                rows.append(dict(detector=det, response=resp, guardian_mode=gmode, prot_attrib=pattr,
                                 attack=name, topology=topo,
                                 attacker=atk.get('attacker', 'FOREIGN'), seed=seed,
                                 alarm_round=o['alarm_round'], fence_round=o['fence_round'],
                                 switch_round=o['switch_round'], switch_mode=o['switch_mode'],
                                 collisions=o['collisions'], collisions_after_response=o['collisions_after_switch'],
                                 spoofs=o['spoof_accepted'], spoofs_after_response=o['spoof_after_switch'],
                                 prevented=o['first_collision_round'] is None,
                                 overlap_violations=o['overlap_violations'], safe_stop=o['safe_stop'],
                                 named=classify(o['first_suspect'], atk.get('attacker', 'FOREIGN'), atk)))
    return pd.DataFrame(rows)


def e2b_gap(n_seeds=100):
    rows = []
    for ifg in (3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 11.0, 12.0):
        for K in (1, 2, 3):
            for resp in ('fence', 'next_round'):
                for a in S.NODES:
                    for seed in range(n_seeds):
                        p = P(ifg=ifg, K_ev=K, response=resp)
                        o = S.run(p, dict(type='A4x', attacker=a, start=START, assume='v2'), rounds=ROUNDS, seed=seed)
                        rows.append(dict(ifg=ifg, K_ev=K, response=resp, attacker=a, seed=seed,
                                         prevented=o['first_collision_round'] is None,
                                         alarm=o['alarm_round'] is not None,
                                         named=classify(o['first_suspect'], a, None)))
    return pd.DataFrame(rows)


# ------------------------------------------------------------------------------------------------ E4
def e4_sensitivity(n_seeds=100, benign_seeds=10, benign_rounds=3000):
    rows = []
    base = dict(ifg=4.0)
    sweeps = [('eps', [0.1, 0.2, 0.4]), ('rho', [2e-6, 4e-6, 6e-6]), ('start', [6, 7, 8]), ('K_ev', [1, 2, 3])]
    for ifg in (4.0, RECOMMENDED_GAP):
        for pname, vals in sweeps:
            for v in vals:
                kw = dict(ifg=ifg, response='fence', drift='persistent')
                start = START
                if pname == 'start':
                    start = v
                else:
                    kw[pname] = v
                for t in ('A4m', 'A4x'):
                    prev = alarm = 0
                    N = 0
                    for a in S.NODES:
                        for seed in range(n_seeds):
                            o = S.run(P(**kw), dict(type=t, attacker=a, start=start, assume='v2'),
                                      rounds=ROUNDS, seed=seed)
                            prev += o['first_collision_round'] is None
                            alarm += o['alarm_round'] is not None
                            N += 1
                    rows.append(dict(ifg=ifg, param=pname, value=v, attack=t, runs=N, prevented=prev,
                                     alarmed=alarm))
                fa = 0
                kwb = dict(kw, response='none')
                for seed in range(benign_seeds):
                    o = S.run(P(**kwb), None, rounds=benign_rounds, seed=30_000 + seed)
                    fa += o['intrusion_round'] is not None
                rows.append(dict(ifg=ifg, param=pname, value=v, attack='benign', runs=benign_seeds,
                                 prevented=np.nan, alarmed=fa))
    return pd.DataFrame(rows)


# ------------------------------------------------------------------------------------------------ E5-E7
def e5_cu():
    """Frame lengths (bits) per round for each configuration; CU by eq. (27)/(31) of the Access paper."""
    def frames(monitor_bits, req_bits, data_mac=0, removed=None, ifg=4.0):
        rounds, payload = [], 0
        for j in range(3):
            fr = []
            for n in S.NODES:
                if n == removed:
                    continue
                b = S.CTRL + S.PAYLOAD[n][j] + (req_bits if n in S.REQUESTERS else 0) + data_mac
                payload += S.PAYLOAD[n][j]
                fr.append(b * S.BIT)
            if monitor_bits is not None:
                fr.append((S.CTRL + monitor_bits) * S.BIT)
            rounds.append(fr)
        return rounds, payload
    mon_v2 = S.MODE_FIELD + S.TAG * 2 * len(S.NODES)
    configs = [
        ('Case study of the Access paper (no monitor)', frames(None, 0), 4.0),
        ('Draft 1: monitor slot with one 64-bit MAC, 64-bit MAC on requests', frames(64, 64), 4.0),
        ('Revised: monitor slot with 8 pairwise 32-bit tags, 32-bit tag on requests', frames(mon_v2, S.TAG), 4.0),
        ('Revised, gap raised to %g us' % RECOMMENDED_GAP, frames(mon_v2, S.TAG, ifg=RECOMMENDED_GAP), RECOMMENDED_GAP),
        ('Auth mode: 64-bit group MAC on every data frame', frames(mon_v2, S.TAG, data_mac=S.GROUP_MAC), 4.0),
        ('Exclusion mode (SFN2 removed), group MAC on data frames',
         frames(mon_v2, S.TAG, data_mac=S.GROUP_MAC, removed='SFN2'), 4.0),
    ]
    rows = []
    for name, (L, payload), ifg in configs:
        cu_v, cyc_v, eff_v = S.channel_utilisation(L, ifg=ifg, payload_bits=payload)
        cu_e, cyc_e, eff_e = S.channel_utilisation(L, ifg=ifg, equal_slots=True, payload_bits=payload)
        rows.append(dict(configuration=name, ifg_us=ifg, incus_cu_pct=round(cu_v, 3), incus_cycle_us=cyc_v,
                         incus_payload_eff_pct=round(eff_v, 3), equal_cu_pct=round(cu_e, 3),
                         equal_cycle_us=cyc_e, equal_payload_eff_pct=round(eff_e, 3)))
    return pd.DataFrame(rows)


def e6_drift(p=None):
    p = p or S.Params()
    rows = []
    for j, rnd in enumerate(S.medl('normal', p.ifg, p.design)):
        R = rnd['length']
        delta = p.pi_NG - 2 * p.rho * R
        rows.append(dict(round=j + 1, R_int_us=R, two_rho_R_us=2 * p.rho * R, delta_us=delta,
                         drift_rate_us_per_s=delta / R * 1e6))
    return pd.DataFrame(rows)


def alarm_rounds(p=None, K_ev=None):
    """K of Proposition 2: the largest number of rounds, counted from the attacker's last hiding round, by whose
    end SlotSentry has raised an alarm.  max(K_ev, S) with a fixed freeze ('simple' membership); under the
    thesis membership, by exhaustive search over the attacker's choices (worst_case_k.py)."""
    p = p or S.Params()
    K_ev = K_ev or p.K_ev
    if p.membership != 'thesis':
        return max(K_ev, p.S_silent)
    import worst_case_k
    return worst_case_k.worst(p.freeze_silence, K_ev=K_ev, S=p.S_silent, W=p.W)[0]


def gap_bound(p=None, K_ev=None, latency=1):
    """Smallest inter-frame gap for which the fence is guaranteed to stop A4 before its first collision:
    g > GS + GB + 2 Pi + eps + (K + latency - 1) * delta_max   (Proposition 2), K = alarm_rounds()."""
    p = p or S.Params()
    dmax = max(p.pi_NG - 2 * p.rho * r['length'] for r in S.medl('normal', p.ifg, p.design))
    K = alarm_rounds(p, K_ev)
    return p.GS + p.GB + 2 * p.Pi + p.eps + (K + latency - 1) * dmax, dmax


def e7_requirements():
    rows = []
    for ifg in (4.0, RECOMMENDED_GAP):
        for k, (lhs, rhs, ok) in S.check_requirements(S.Params(ifg=ifg)).items():
            rows.append(dict(ifg=ifg, requirement=k, lhs=lhs, rhs=rhs, holds=ok))
    for K in (1, 2, 3):
        for lat in (1, 2):
            g, dmax = gap_bound(S.Params(), K_ev=K, latency=lat)
            rows.append(dict(ifg=np.nan, requirement=f'gap bound, K_ev={K}, latency={lat} round(s)',
                             lhs=alarm_rounds(S.Params(), K), rhs=round(g, 3), holds=np.nan))
    return pd.DataFrame(rows)


# ------------------------------------------------------------------------------------------------ E8-E9
def short_attack(typ, victim_or_attacker, duration, start=START):
    if typ == 'A5':
        return dict(type='A5', attacker='Camera', round=0, L=4428.0, start=start, duration=duration)
    return dict(type=typ, victim=victim_or_attacker, start=start, duration=duration)


def e8_duration(n_seeds=50, rounds=40):
    """Detection of attacks that last only a few rounds (default environment, revised monitor, no response)."""
    rows = []
    for typ, topos in (('A1', ('bus', 'star')), ('A2', ('bus', 'star')), ('A3', ('bus', 'star')), ('A5', ('bus',))):
        for topo in topos:
            for dur in (1, 2, 3, 4, 6, 10, 10 ** 6):
                for i, v in enumerate(S.NODES):
                    for seed in range(n_seeds):
                        o = S.run(P(topology=topo), short_attack(typ, v, dur), rounds=rounds, seed=seed)
                        rows.append(dict(attack=typ, topology=topo, duration=dur if dur < 10 ** 6 else 'persistent',
                                         position=v, seed=seed, detected=o['alarm_round'] is not None,
                                         rounds_to_alarm=(o['alarm_round'] - START) if o['alarm_round'] is not None else np.nan,
                                         named=classify(o['first_suspect'], 'Camera' if typ == 'A5' else 'FOREIGN', None)))
    return pd.DataFrame(rows)


def e9_tradeoff(benign_seeds=40, benign_rounds=3000, attack_seeds=25):
    """False alarms against detection for the monitor's two thresholds, in the realistic and harsh environments.
    Attack suite (bus): A1, A2, A3 lasting 2 rounds, A5 lasting 6 rounds, A4m persistent; every position."""
    rows = []
    for env in ('realistic', 'harsh'):
        for K in (1, 2, 3):
            for gk in (2, 3, 4):
                fa = rounds = 0
                for seed in range(benign_seeds):
                    o = S.run(S.env_params(env, K_ev=K, garble_k=gk), None, rounds=benign_rounds, seed=40_000 + seed)
                    fa += o['alarm_round'] is not None
                    rounds += benign_rounds if o['alarm_round'] is None else o['alarm_round'] + 1
                det = n = 0
                for typ, dur in (('A1', 2), ('A2', 2), ('A3', 2), ('A5', 6), ('A4m', 10 ** 6)):
                    for v in S.NODES:
                        for seed in range(attack_seeds):
                            atk = (dict(type='A4m', attacker=v, start=START, assume='v2') if typ == 'A4m'
                                   else short_attack(typ, v, dur))
                            o = S.run(S.env_params(env, K_ev=K, garble_k=gk), atk, rounds=40, seed=seed)
                            det += o['alarm_round'] is not None and o['alarm_round'] >= START
                            n += 1
                rows.append(dict(env=env, K_ev=K, garble_k=gk, benign_runs=benign_seeds, benign_rounds=rounds,
                                 false_alarms=fa, attack_runs=n, detected=det))
    return pd.DataFrame(rows)


# ------------------------------------------------------------------------------------------------ E10-E12
def e10_availability(n_seeds=40, rounds=3000):
    """Availability cost of false alarms: benign runs with the full response (fence and stage-2 mode change)."""
    rows = []
    for env in ('realistic', 'harsh'):
        for topo in ('bus', 'star'):
            for seed in range(n_seeds):
                o = S.run(S.env_params(env, topology=topo, response='fence'), None, rounds=rounds, seed=60_000 + seed)
                sm = o['switch_mode'] or ''
                rows.append(dict(env=env, topology=topo, seed=seed, rounds=rounds,
                                 first_alarm_round=o['alarm_round'], first_suspect=o['first_suspect'],
                                 fence_round=o['fence_round'], switch_round=o['switch_round'], switch_mode=sm,
                                 correct_node_fenced=o['fence_round'] is not None,
                                 correct_node_excluded=sm.startswith('excl:'), auth_mode=sm == 'auth',
                                 safe_stop=bool(o['safe_stop'])))
    return pd.DataFrame(rows)


def e11_fa_scaling(n_seeds=60, rounds=3000):
    """False intrusions against the impairment rates (realistic rates times m), bus, K_ev = 1, 2, 3.  Also the
    per-node, per-round rates of timing items (D1, D2, D5) and silence items (D8) that Theorem 3 takes as input."""
    rows = []
    base = S.ENVIRONMENTS['realistic']
    for m in (1, 3, 10, 30, 100):
        env = {k: (v * m if k != 'pf' else v) for k, v in base.items()}
        for K in (1, 2, 3):
            for seed in range(n_seeds):
                o = S.run(S.Params(K_ev=K, **env), None, rounds=rounds, seed=70_000 + seed)
                h = o['rule_hits']
                # silence comes as isolated silent rounds and as episodes of consecutive ones (a freeze)
                isolated = episodes = ep_rounds = 0
                for rr in o['d8_rounds'].values():
                    run = 1
                    for x, y in zip(rr, rr[1:] + [None]):
                        if y == x + 1:
                            run += 1
                            continue
                        if run == 1:
                            isolated += 1
                        else:
                            episodes += 1
                            ep_rounds += run
                        run = 1
                rows.append(dict(multiplier=m, K_ev=K, seed=seed, rounds=rounds, nodes=len(S.NODES),
                                 first_intrusion_round=o['intrusion_round'],
                                 first_intrusion_rule=(o['first_rule'] if o['intrusion_round'] is not None
                                                       and o['intrusion_round'] == o['alarm_round'] else None),
                                 timing_items=h.get('D1', 0) + h.get('D2', 0) + h.get('D5', 0),
                                 silence_items=h.get('D8', 0), isolated_silences=isolated,
                                 silence_episodes=episodes, episode_rounds=ep_rounds))
    return pd.DataFrame(rows)


def e12_scaling(n_seeds=50, benign_seeds=20, benign_rounds=3000):
    """Cluster size: N = 4, 8, 12, 16 nodes (case study plus 8-bit sensor nodes), bus, realistic environment."""
    rows = []
    try:
        for N in (4, 8, 12, 16):
            nodes = S.set_cluster(N)
            pos = [nodes[k * (N - 1) // 3] for k in range(4)]           # four positions spread over the round
            for typ in ('A1', 'A2', 'A3', 'A4', 'A4m', 'A4x', 'A8'):
                for a in pos:
                    for seed in range(n_seeds):
                        atk = (dict(type=typ, victim=a, start=START) if typ in ('A1', 'A2', 'A3')
                               else dict(type=typ, attacker=a, start=START, assume='v2'))
                        o = S.run(P(), atk, rounds=ROUNDS, seed=seed)
                        ar, fc = o['alarm_round'], o['first_collision_round']
                        truth = a if 'attacker' in atk else 'FOREIGN'
                        rows.append(dict(nodes=N, kind='attack', attack=typ, position=a, seed=seed,
                                         detected=ar is not None,
                                         alarm_before_collision=(ar is not None) and (fc is None or ar < fc),
                                         rounds_to_alarm=(ar - START) if ar is not None else np.nan,
                                         named=classify(o['first_suspect'], truth, atk), false_intrusion=np.nan))
            for seed in range(benign_seeds):
                o = S.run(P(), None, rounds=benign_rounds, seed=80_000 + seed)
                rows.append(dict(nodes=N, kind='benign', attack='', position='', seed=seed, detected=np.nan,
                                 alarm_before_collision=np.nan, rounds_to_alarm=np.nan, named='',
                                 false_intrusion=o['intrusion_round'] is not None))
    finally:
        S.set_cluster(4)
    return pd.DataFrame(rows)


ALL = [('e7_requirements', e7_requirements), ('e6_covert_shift', e6_drift), ('e5_channel_utilisation', e5_cu),
       ('e1_detection', e1_detection), ('e2_response', e2_response), ('e2b_gap', e2b_gap),
       ('e0b_crash', e0b_crash), ('e0c_precision', e0c_precision), ('e4_sensitivity', e4_sensitivity),
       ('e0a_benign', e0a_benign), ('e8_duration', e8_duration), ('e9_tradeoff', e9_tradeoff),
       ('e10_availability', e10_availability), ('e11_fa_scaling', e11_fa_scaling), ('e12_scaling', e12_scaling)]

# ------------------------------------------------------------------------------------------------ E13
ABLATIONS = (('full', ()), ('no D2', ('D2',)), ('no D5', ('D5',)), ('no D8', ('D8',)), ('no D9', ('D9',)),
             ('no D4', ('D4',)), ('no attribution', ('attrib',)))


def e13_ablation(n_benign=20, benign_rounds=3000, n_crash=200):
    """Every persistent attack of E1, benign runs and benign crashes, for SlotSentry with one rule switched off."""
    rows = []
    plan = legit_plan(benign_rounds)
    for name, off in ABLATIONS:
        for atk_name, topo, atk, truth, seeds in attack_configs():
            atk = dict(atk, assume='v2')
            for seed in seeds:
                o = S.run(P(topology=topo, disabled=off), atk, rounds=ROUNDS, seed=seed)
                ar, fc = o['alarm_round'], o['first_collision_round']
                rows.append(dict(variant=name, case='attack', attack=atk_name, topology=topo, seed=seed,
                                 detected=ar is not None, named=classify(o['first_suspect'], truth, atk),
                                 rule=o['first_rule'],
                                 alarm_before_collision=(ar is not None) and (fc is None or ar < fc),
                                 collision=fc is not None, rounds=ROUNDS))
        for env in ('realistic', 'harsh'):
            for topo in ('bus', 'star'):
                for drift in ('redraw', 'persistent'):
                    for seed in range(n_benign):
                        p = S.env_params(env, topology=topo, drift=drift, legit_switches=plan, disabled=off)
                        o = S.run(p, None, rounds=benign_rounds, seed=10_000 + seed)
                        rows.append(dict(variant=name, case='benign_' + env, attack='none', topology=topo, seed=seed,
                                         detected=o['alarm_round'] is not None,
                                         named=('none' if o['first_suspect'] is None else 'false alarm'),
                                         rule=o['first_rule'], alarm_before_collision=False, collision=False,
                                         rounds=(o['alarm_round'] + 1) if o['alarm_round'] is not None
                                         else benign_rounds))
        for topo in ('bus', 'star'):
            for seed in range(n_crash):
                rng = np.random.default_rng(50_000 + seed)
                node = S.NODES[seed % 4]
                cr = int(rng.integers(20, 40))
                o = S.run(P(topology=topo, disabled=off, crash=dict(node=node, round=cr, down=9)), None,
                          rounds=100, seed=50_000 + seed)
                kind = 'none'
                if o['intrusion_round'] is not None and (o['fault_round'] is None or
                                                         o['intrusion_round'] <= o['fault_round']):
                    kind = 'intrusion'
                elif o['fault_round'] is not None:
                    kind = 'fault'
                rows.append(dict(variant=name, case='crash', attack='crash', topology=topo, seed=seed,
                                 detected=o['alarm_round'] is not None, named=kind, rule=o['first_rule'],
                                 alarm_before_collision=False, collision=False, rounds=100))
    return pd.DataFrame(rows)


# ------------------------------------------------------------------------------------------------ E14, E15
ADV_ROUNDS = 600


def adversarial_configs():
    """Attacks that know W, K_ev and garble_k and stay below them (A9, A11), or try to frame a victim (A10)."""
    cfgs = []
    for burst in (1, 2):
        for period in (2, 3, 4, 5, 6, 8, 11, 15, 25, 35, 50):
            if burst >= period:
                continue
            for v in S.NODES:
                cfgs.append(('A9', 'bus', dict(type='A9', victim=v, start=START, period=period, burst=burst),
                             'FOREIGN', v, (burst, period)))
    for v in S.NODES:
        cfgs.append(('A9', 'star', dict(type='A9', victim=v, start=START, period=5, burst=1), 'FOREIGN', v, (1, 5)))
    for period in (5, 11):
        for v in S.NODES:
            cfgs.append(('A10', 'bus', dict(type='A10', victim=v, start=START, period=period, late=1.6),
                         'FOREIGN', v, (1, period)))
    for period in (3, 4, 5, 6, 11, 12):
        cfgs.append(('A11', 'bus', dict(type='A11', attacker='Camera', start=START, period=period, burst=1),
                     'Camera', 'Camera', (1, period)))
    return cfgs


def _adversarial_rows(label, n_seeds, **kw):
    rows, no_attack = [], {}
    for name, topo, atk, truth, victim, (burst, period) in adversarial_configs():
        for seed in range(n_seeds):
            o = S.run(P(topology=topo, **kw), atk, rounds=ADV_ROUNDS, seed=seed)
            if (topo, seed) not in no_attack:          # the same run without the attack, for the victim's availability
                no_attack[(topo, seed)] = S.run(P(topology=topo, **kw), None, rounds=ADV_ROUNDS, seed=seed)
            base = no_attack[(topo, seed)]
            ar = o['alarm_round']
            span = ADV_ROUNDS - START
            rows.append(dict(monitor=label, attack=name, topology=topo, victim=victim, burst=burst, period=period,
                             seed=seed, detected=ar is not None,
                             rounds_to_alarm=(ar - START) if ar is not None else np.nan,
                             named=classify(o['first_suspect'], truth, atk), rule=o['first_rule'],
                             victim_blamed=o['first_suspect'] == victim and victim != truth,
                             victim_losses=o['victim_losses'],
                             availability=o['accepted_rounds'].get(victim, 0) / ADV_ROUNDS,
                             availability_no_attack=base['accepted_rounds'].get(victim, 0) / ADV_ROUNDS,
                             spoof_accepted=o['spoof_accepted'], wrong_len_accepted=o['wrong_len_accepted'],
                             attack_rounds=span))
    return rows


def e14_adversarial(n_seeds=50):
    """Attacks designed against SlotSentry, 600-round runs, no response (so the harm is visible)."""
    return pd.DataFrame(_adversarial_rows('SlotSentry', n_seeds))


W_LONG = 100


def e15_long_window(n_calib=40, n_test=40, rounds=3000, n_seeds=50):
    """D4L: k_L garbled rounds of one slot in W_LONG rounds.  k_L = 1 + the largest count seen in any window of
    harsh benign runs (calibration seeds); then false alarms on other seeds and detection of A9-A11."""
    plan = legit_plan(rounds)
    worst = 0
    for topo in ('bus', 'star'):
        for drift in ('redraw', 'persistent'):
            for seed in range(n_calib):
                p = S.env_params('harsh', topology=topo, drift=drift, legit_switches=plan,
                                 garble_long=(W_LONG, 10 ** 9))
                worst = max(worst, S.run(p, None, rounds=rounds, seed=60_000 + seed)['max_garble_long'])
    k_L = worst + 1
    rows = []
    for env in ('realistic', 'harsh'):
        for topo in ('bus', 'star'):
            for drift in ('redraw', 'persistent'):
                for seed in range(n_test):
                    for label, gl in (('SlotSentry', None), ('SlotSentry + D4L', (W_LONG, k_L))):
                        p = S.env_params(env, topology=topo, drift=drift, legit_switches=plan, garble_long=gl)
                        o = S.run(p, None, rounds=rounds, seed=70_000 + seed)
                        rows.append(dict(monitor=label, attack='benign_' + env, topology=topo, victim=None,
                                         burst=np.nan, period=np.nan, seed=seed, detected=o['alarm_round'] is not None,
                                         rounds_to_alarm=o['alarm_round'], named='none' if o['first_suspect'] is None
                                         else 'false alarm', rule=o['first_rule'], victim_blamed=False,
                                         victim_losses=0, availability=np.nan, availability_no_attack=np.nan,
                                         spoof_accepted=0, wrong_len_accepted=0,
                                         attack_rounds=(o['alarm_round'] + 1) if o['alarm_round'] is not None
                                         else rounds))
    rows += _adversarial_rows('SlotSentry + D4L', n_seeds, garble_long=(W_LONG, k_L))
    out = pd.DataFrame(rows)
    out['W_L'], out['k_L'], out['calib_worst'] = W_LONG, k_L, worst
    return out


def e16_freeze_silence(benign_seeds=40, rounds=3000, n_seeds=100):
    import worst_case_k
    rows = []
    variants = (('excused', dict(freeze_silence='excused')), ('evidence', dict(freeze_silence='evidence')),
                ('fixed freeze', dict(membership='simple')))
    for label, kw in variants:
        for env in ('realistic', 'harsh'):
            for seed in range(benign_seeds):
                o = S.run(S.env_params(env, **kw), None, rounds=rounds, seed=80_000 + seed)
                rows.append(dict(variant=label, test='benign_' + env, seed=seed, rounds=rounds,
                                 intrusion=o['intrusion_round'] is not None,
                                 fault=o['fault_round'] is not None and o['intrusion_round'] is None,
                                 rule=o['first_rule']))
        for ifg in (4.0, 10.0, RECOMMENDED_GAP):
            for a in S.NODES:
                for seed in range(n_seeds):
                    o = S.run(P(ifg=ifg, response='fence', **kw), dict(type='A4x', attacker=a, start=START,
                                                                      assume='v2'), rounds=ROUNDS, seed=seed)
                    rows.append(dict(variant=label, test=f'A4x gap {ifg:g}', seed=seed, rounds=ROUNDS,
                                     prevented=o['first_collision_round'] is None,
                                     intrusion=o['intrusion_round'] is not None, rule=o['first_rule']))
        K = (worst_case_k.worst(kw['freeze_silence']) [0] if 'freeze_silence' in kw
             else max(S.Params().K_ev, S.Params().S_silent))
        rows.append(dict(variant=label, test='K (Proposition 2)', K=K))
    return pd.DataFrame(rows)


ALL = ALL + [('e13_ablation', e13_ablation), ('e14_adversarial', e14_adversarial),
             ('e15_long_window', e15_long_window), ('e16_freeze_silence', e16_freeze_silence)]


if __name__ == '__main__':
    want = set(sys.argv[1:])
    for name, fn in ALL:
        if want and name not in want:
            continue
        t = time.time()
        df = fn()
        df.to_csv(os.path.join(OUT, name + '.csv'), index=False)
        print(f'{name}: {len(df)} rows, {time.time() - t:.0f} s', flush=True)
