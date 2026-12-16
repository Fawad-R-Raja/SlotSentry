"""
Slot-level simulator of an INCUS+ cluster: clocks and clock synchronisation, node-synchronised bus
guardians, the INCUS+ membership protocol, attacks and impairments, the SlotSentry monitor and five baseline
detectors.

Author:      Dr. Fawad et al.
Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia
"""
from dataclasses import dataclass, field
import numpy as np

NODES = ['Camera', 'SFN1', 'SFN2', 'VCN']
PAYLOAD = {'Camera': (75032, 4400, 20392), 'SFN1': (8, 8, 8), 'SFN2': (8, 8, 8), 'VCN': (0, 0, 0)}
CTRL, BIT = 28, 1.0                 # control bits per frame; microsecond per bit at 1 Mbit/s
TAG = 32                            # truncated pairwise MAC tag (bits)
GROUP_MAC = 64                      # group MAC on data frames in protected modes (outsider protection)
MODE_FIELD = 8
BRANCH = {'Camera': 'b1', 'SFN1': 'b2', 'SFN2': 'b2', 'VCN': 'b3', 'MON': 'b0', 'FOREIGN': 'bx'}
REQUESTERS = ('VCN',)               # nodes authorised to request a mode change
_CASE_STUDY = (list(NODES), dict(PAYLOAD), dict(BRANCH))


def set_cluster(n_nodes=4):
    global NODES, PAYLOAD, BRANCH
    nodes, payload, branch = _CASE_STUDY
    extra = ['S%d' % k for k in range(3, n_nodes - 1)]
    NODES = nodes[:3] + extra + nodes[3:]
    PAYLOAD = dict(payload, **{n: (8, 8, 8) for n in extra})
    BRANCH = dict(branch, **{n: 'b%d' % (k + 4) for k, n in enumerate(extra)})
    return NODES


@dataclass
class Params:
    rho: float = 2e-6
    Pi: float = 1.0
    eps: float = 0.2                # monitor timestamp-error allowance in D1
    eps_meas: float = None          # actual timestamp error (+/-); defaults to eps
    jitter: float = 0.1
    pf: float = 1e-4
    pi_NG: float = 1.0
    GS: float = 1.0
    GB: float = 0.9
    GE: float = 2.0
    RW: float = 2.0
    ifg: float = 4.0
    W: int = 10
    K: int = 3                      # hits in W rounds for 'v1', 'timing', 'rate'
    K_ev: int = 2                   # v2: evidence items in W rounds (at least one timing item)
    trend_m: int = 3
    loss_run: int = 3               # v1 only
    S_silent: int = 2               # v2: consecutive silent slots -> 'node silent'
    garble_k: int = 3               # v2: garbled frames of one slot in W rounds -> collision evidence
    d5_strict: bool = True          # v2: D5 counts only once the offset has left the precision band Pi
    reint: int = 3                  # 'simple' membership: rounds a correct node stays frozen after a failed slot
                                    # (also the spoofing period of A10)
    membership: str = 'thesis'      # the INCUS+ membership
                                   
    freeze_silence: str = 'excused'  # membership: silence the monitor predicts (a frozen or integrating
                                    # node) is neither evidence nor part of a 'node silent' fault ('excused'), or is
                                    # D8 evidence but no fault ('evidence'); 'evidence' shortens the gap bound
                                    # (K = 6 instead of 8) but lets a device that garbles a victim's slot collect
                                    # evidence against the victim
    topology: str = 'bus'
    detector: str = 'v2'
    design: str = 'v2'              # frame-format cost model: 'v1' (64-bit MAC in MON) or 'v2' (pairwise tags)
    response: str = 'none'          # 'none', 'fence' (v2), 'next_round', 'deferred', 'immediate' (draft 1)
    drift: str = 'redraw'
    guardian_mode: str = 'bus'
    legit_switches: tuple = ()      # ((round, mode), ...) benign announced mode changes
    # ---- environment impairments (0 = ideal)
    ts_outlier_p: float = 0.0       # P(monitor timestamp of a valid frame is off by up to ts_outlier_us)
    ts_outlier_us: float = 3.0
    mon_miss_p: float = 0.0         # P(monitor fails to receive a frame on both channels)
    emi_p: float = 0.0              # P(an electromagnetic burst in a round); it corrupts every frame it overlaps
    emi_len_us: tuple = (50.0, 500.0)
    transient_p: float = 0.0        # P(a correct node's transmission start jumps by 1.3-3 us for one round)
    crash: dict = None              # dict(node=..., round=..., down=...) benign crash and restart
    prot_attrib: bool = True        # v2: in protected modes every data frame carries a pairwise tag under k_iM,
                                    # so a frame in a 'frozen' owner's slot that verifies is the owner's own and
                                    # gets the ordinary timing checks instead of an unattributed D9 alarm
    sg_F: int = 1                   # SyncGuard: tolerated number of disagreeing reports
    disabled: tuple = ()            # v2 ablation: rules switched off ('D2', 'D5', 'D8', 'D9', 'D4', 'attrib')
    garble_long: tuple = None       # v2 extension: (W_L, k_L) long-window collision rule D4L; None = off

    def __post_init__(self):
        if self.eps_meas is None:
            self.eps_meas = self.eps


ENVIRONMENTS = {
    # assumed rates, not measured ones: frame noise pf, timestamp outliers, monitor misses, EMI bursts per round,
    # transient timing faults per node and round
    'ideal':      dict(pf=1e-4),
    'realistic':  dict(pf=1e-4, ts_outlier_p=1e-4, mon_miss_p=1e-4, emi_p=1e-4, transient_p=1e-5),
    'harsh':      dict(pf=1e-3, ts_outlier_p=1e-3, mon_miss_p=1e-3, emi_p=1e-3, transient_p=1e-4),
}


def env_params(env='realistic', **kw):
    d = dict(ENVIRONMENTS[env]); d.update(kw)
    return Params(**d)


def medl(mode='normal', ifg=4.0, design='v2'):
    """Schedule of one cluster cycle in `mode`: list of 3 rounds {'slots': [...], 'length': us}.
    mode: 'normal', 'auth' (MAC on every data frame) or 'excl:<node>' (node removed, MAC on data frames)."""
    removed = mode.split(':')[1] if mode.startswith('excl:') else None
    protected = mode != 'normal'
    rounds = []
    for j in range(3):
        slots, t = [], 0.0
        for n in NODES + ['MON']:
            if n == removed:
                continue
            if n == 'MON':
                bits = CTRL + (64 if design == 'v1' else MODE_FIELD + TAG * 2 * len(NODES))
            else:
                bits = CTRL + PAYLOAD[n][j]
                if design == 'v2' and n in REQUESTERS:
                    bits += TAG
                if design == 'v1' and n in REQUESTERS and mode == 'v1mac':
                    bits += 64
                if protected:
                    bits += GROUP_MAC
            slots.append({'owner': n, 'F': t, 'L': bits * BIT})
            t += bits * BIT + ifg
        rounds.append({'slots': slots, 'length': t})
    return rounds


def check_requirements(p=None, FtS=2.0, FtE=2.0):
  
    p = p or Params()
    GS_A, GB_A, GE_A = FtS - p.GS, FtS + p.GB, FtE + p.GE
    RwS_A, RwE_A = FtS - p.RW, 5.0          # receivers close their window 5 us after the scheduled end
    out = {
        'R1a: Ft_S >= GS + Pi': (FtS, GS_A + p.Pi),
        'R1b: GE >= Ft_E + Pi': (GE_A, FtE + p.Pi),
        'R2a: GS >= Rw_S + Pi': (GS_A, RwS_A + p.Pi),
        'R2b: Rw_E >= GE + Pi': (RwE_A, GE_A + p.Pi),
        'R3: ifg >= Ft_E + Pi - GS': (p.ifg, FtE + p.Pi - GS_A),
        'R4: Ft_S + Pi > GB': (FtS + p.Pi, GB_A),
    }
    res = {k: (a, b, a >= b if not k.startswith('R4') else a > b) for k, (a, b) in out.items()}
    # R5: every pair of modes, every round boundary: last slot of the old mode's round and first slot of
    # the new mode's round are separated by the inter-frame gap, because both rounds start at the same
    # boundary and every MEDL ends a round with `ifg`.  Check it numerically for every pair.
    modes = ['normal', 'auth'] + ['excl:' + n for n in NODES]
    worst = np.inf
    for a in modes:
        for b in modes:
            for j in range(3):
                ra = medl(a, p.ifg, p.design)[j]
                rb = medl(b, p.ifg, p.design)[(j + 1) % 3]
                last = ra['slots'][-1]
                gap = ra['length'] + rb['slots'][0]['F'] - (last['F'] + last['L'])
                worst = min(worst, gap)
    res['R5: min gap at a switch >= Ft_E + Pi - GS'] = (worst, FtE + p.Pi - GS_A, worst >= FtE + p.Pi - GS_A)
    return res


def overlaps(a, b):
    return a['start'] < b['start'] + b['L'] and b['start'] < a['start'] + a['L']


class Sim:
    def __init__(self, p: Params, attack=None, seed=0):
        self.p, self.A = p, (attack or {})
        self.rng = np.random.default_rng(seed)
        self.all = NODES + ['MON']
        self.off = {n: self.rng.uniform(-p.Pi / 4, p.Pi / 4) for n in self.all}
        self.goff = dict(self.off)
        self.prate = {n: self.rng.uniform(-p.rho, p.rho) for n in self.all}
        self.pgrate = {n: self.rng.uniform(-p.rho, p.rho) for n in self.all}
        self.mode = 'normal'
        self.pending = None                 # (round, mode)
        self.pending_fence = None           # (round, node or branch)
        self.fenced = set()                 # nodes whose guardian no longer opens; branches the coupler blocks
        self.t, self.r = 0.0, 0
        self.D = 0.0
        self.frozen = {n: 0 for n in NODES}
        self.mon_expect_frozen = {n: 0 for n in NODES}
        # membership: per-node controller state (start-up has completed, every node agrees)
        self._pending_notes = []
        # the monitor's shadow of every controller's membership state (membership), built only from what
        # it observes: frames, their validity at the monitor, and the CState each frame's CRC encodes
        self.sh = {n: dict(st='active', cs=[1] * len(NODES), agreed=1, failed=0, ack=-1, succ1=None,
                           frozen_at=None, integ=None, cause=None, last_ok=True, missed_after_ok=False, nothing=False)
                   for n in NODES}
        self.ns = {n: dict(st='active', cs=[1] * len(NODES), agreed=1, failed=0, ack=-1, succ1=None,
                           frozen_at=None, integ=None) for n in NODES}
        self.ev = {n: [] for n in self.all}          # (round, rule)
        self.silent_run = {n: 0 for n in self.all}
        self.garble = {n: [] for n in self.all}
        self.garble_l = {n: [] for n in self.all}     # long-window record for D4L
        self.anom = {n: [] for n in self.all}
        self.e_hist = {n: [] for n in self.all}
        self.lossrun = {n: 0 for n in self.all}
        self.pending_flag = set()
        self.flag_round = {}
        self.atk_silent_run = 0
        self.atk_hits = []
        self.req_this_cycle = set()
        self.rejected_this_cycle = {}
        self.medls = {}
        self.L = dict(intrusion_round=None, intrusion_rule=None, intrusion_suspect=None, intrusion_time=None,
                      fault_round=None, fault_suspect=None, alarm_round=None, alarm_time=None,
                      first_collision_round=None, collisions=0, collisions_after_switch=0,
                      spoof_accepted=0, spoof_after_switch=0, victim_losses=0, victim_blamed=0,
                      benign_losses=0, attacker_losses=0, rule_hits={}, switch_round=None, switch_time=None,
                      switch_mode=None, overlap_violations=0, max_precision=0.0, wrong_mode=0,
                      guardian_rejects=0, d1_offsets=[], victim_loss_events=[], legit_switches_done=0,
                      safe_stop=False, policy_rejects=0, D_trace=[], first_suspect=None, first_rule=None,
                      fence_round=None, accepted_rounds={}, wrong_len_accepted=0, max_garble_long=0,
                      freeze_events=[], integrate_events=[], d8_rounds={})

    def sched(self, mode):
        if mode not in self.medls:
            self.medls[mode] = medl(mode, self.p.ifg, self.p.design)
        return self.medls[mode]

    # ------------------------------------------------------------------ alarms
    def _rule(self, rule):
        L = self.L
        L['rule_hits'][rule] = L['rule_hits'].get(rule, 0) + 1

    def _window(self, lst):
        return [x for x in lst if x[0] > self.r - self.p.W]

    def _alarm(self, kind, rule, who):
        L = self.L
        if L['alarm_round'] is None:
            L['alarm_round'], L['alarm_time'] = self.r, self.round_end
            L['first_suspect'], L['first_rule'] = who, rule
        if kind == 'intrusion' and L['intrusion_round'] is None:
            L.update(intrusion_round=self.r, intrusion_rule=rule, intrusion_suspect=who,
                     intrusion_time=self.round_end)
        elif kind == 'fault' and L['fault_round'] is None:
            L.update(fault_round=self.r, fault_suspect=who)
        if self.p.response == 'fence':
            # stage 1: from the next round the suspect's guardian (or the coupler, for a branch) stops
            # opening; every other slot keeps its position, so no correct frame can be moved onto another.
            # stage 2: a mode change (exclusion or 'auth') at a round boundary after CState agreement.
            if self.pending_fence is None and not self.fenced:
                if who in NODES or (isinstance(who, str) and who.startswith('branch:')):
                    self.pending_fence = (self.r + 1, who)
            escalate = who in NODES and self.mode == 'auth' and (self.pending is None or self.pending[1] == 'auth')
            if (self.pending is None and self.mode == 'normal') or escalate:
                if who in NODES:
                    target, at = 'excl:' + who, max(self.r + 2, (self.r // 3 + 1) * 3)
                else:
                    target, at = 'auth', self.r + 2
                    if isinstance(who, str) and who.startswith('unattributed'):
                        L['safe_stop'] = True
                self.pending = (at, target)
            return
        escalate = who in NODES and self.mode == 'auth' and (self.pending is None or self.pending[1] == 'auth')
        if self.p.response != 'none' and ((self.pending is None and self.mode == 'normal') or escalate):
            if isinstance(who, str) and who.startswith('branch:'):
                target = 'auth'
            elif isinstance(who, str) and who.startswith('unattributed'):
                target, L['safe_stop'] = 'auth', True
            elif who in NODES:
                target = 'excl:' + who
            else:
                target = 'auth'
            if self.p.response == 'deferred':
                at = (self.r // 3 + 1) * 3
            elif self.p.response == 'immediate':
                at = self.r + 1
            else:
                at = self.r + 2
            self.pending = (at, target)

    def _evidence(self, who, rule):
        """v2: timing or silence evidence against `who`."""
        self._rule(rule)
        if rule == 'D8':
            self.L['d8_rounds'].setdefault(who, []).append(self.r)      # for Theorem 3 (silence episodes)
        self.ev[who].append((self.r, rule))
        self.ev[who] = self._window(self.ev[who])
        items = self.ev[who]
        timing = any(x[1] in ('D1', 'D2', 'D5') for x in items)
        if timing and len(items) >= self.p.K_ev:
            self._alarm('intrusion', rule, who)

    def _garble(self, o, rnd=None):
        """v2: one item of collision evidence for slot o in round rnd (a garbled frame or a conflict flag
        reported later for that round count once)."""
        rnd = self.r if rnd is None else rnd
        if any(x[0] == rnd for x in self.garble[o]):
            return
        self.garble[o].append((rnd, 'G'))
        self.garble[o] = self._window(self.garble[o])
        if self.p.garble_long:
            W_L, k_L = self.p.garble_long
            self.garble_l[o] = [x for x in self.garble_l[o] if x[0] > self.r - W_L] + [(rnd, 'G')]
            if o != 'MON':
                self.L['max_garble_long'] = max(self.L['max_garble_long'], len(self.garble_l[o]))
        if 'D4' in self.p.disabled:
            return
        if len(self.garble[o]) >= self.p.garble_k:
            self._rule('D4')
            who = self._timing_suspect() or self._owner_or_unattributed(o)
            self._alarm('intrusion', 'D4', who)
        elif self.p.garble_long and len(self.garble_l[o]) >= self.p.garble_long[1]:
            self._rule('D4L')
            who = self._timing_suspect() or self._owner_or_unattributed(o)
            self._alarm('intrusion', 'D4L', who)

    def _owner_or_unattributed(self, o):
        """Who a D4/D9 alarm names when no node has timing evidence: nobody (SlotSentry), or, with the ablation
        'attrib', the slot owner, as a detector without the attribution rule would."""
        if 'attrib' in self.p.disabled and o in NODES:
            return o
        return 'unattributed:' + o

    def _timing_suspect(self):
        if 'attrib' in self.p.disabled:
            return None
        best, n_best = None, 0
        for n in NODES:
            items = [x for x in self._window(self.ev[n]) if x[1] in ('D1', 'D2', 'D5', 'D8')]
            if len(items) >= self.p.K_ev and any(x[1] in ('D1', 'D2', 'D5') for x in items) and len(items) > n_best:
                best, n_best = n, len(items)
        return best

    def _v1_hit(self, rule, who, immediate=False):
        self._rule(rule)
        if immediate:
            self._alarm('intrusion', rule, who)
            return
        self.ev[who].append((self.r, rule))
        self.ev[who] = self._window(self.ev[who])
        if len(self.ev[who]) >= self.p.K:
            self._alarm('intrusion', rule, who)

    # ------------------------------------------------------------------ physical layer
    def _collide(self, tx):
        """Mark collisions: on a bus both frames are destroyed; on a star the coupler forwards the first and drops
        the later one.  Returns the colliding pairs."""
        p = self.p
        for f in tx:
            f['destroyed'] = f['dropped'] = f['conflict'] = False
        tx.sort(key=lambda f: f['start'])
        events = []
        for a in range(len(tx)):
            for b in range(a + 1, len(tx)):
                fa, fb = tx[a], tx[b]
                if not overlaps(fa, fb):
                    continue
                if p.topology == 'bus':
                    fa['destroyed'] = fb['destroyed'] = True
                    fa['conflict'] = fb['conflict'] = True
                else:
                    fb['dropped'] = True
                    fb['conflict'] = True
                events.append((fa, fb))
        return events

   
    def _thesis_round(self, R, T0, off, tx, delivered, active, atk, protected, crashed):
        """One round of the INCUS+ membership protocol, slot by slot, on a copy of every node's state.
        Mirrors the LLFSMs of the thesis (and the OMNeT++ model): Algorithm 1 (sender: own flag, counters reset),
        Algorithm 2 (receiver: CRC over the CState with the sender's flag set; a valid and consistent frame is
        agreed, any other activity is failed, silence only clears the flag), the acknowledgement cases 1-4 for
        the two successors of a sender, clique avoidance (Algorithm 3) before the own slot, and reintegration on
        a frame of the first round of the next cluster cycle.  Returns (state, votes, nodes that chose not to send).
        votes[o] lists (receiver, accepted frame or None) for slot o."""
        p, r = self.p, self.r
        N = NODES
        ix = {n: k for k, n in enumerate(N)}
        ns = {n: dict(v, cs=list(v['cs'])) for n, v in self.ns.items()}
        comp = lambda n: bool(active) and n == atk
        visible = tx if p.topology == 'bus' else [f for f in tx if not f['dropped']]

        def W(cs, *pairs):
            t = list(cs)
            for n, v in pairs:
                t[ix[n]] = v
            return tuple(t)

        def ok_at(n, f, Fa):
            e = f['start'] + off(n, f['start']) - Fa
            return abs(e) <= p.RW and not f['trunc'] and not f['noise'] and f['kind'] != 'garbage' \
                and not (protected and f['src'] == 'FOREIGN')

        for f in tx:
            f['cs'] = None
        no_send, votes = set(), {}
        for s in R['slots']:
            o, Fa, Ls = s['owner'], T0 + s['F'], s['L']
            own = [f for f in tx if f['src'] == o and f['claim'] == o]
            if o == 'MON':
                # the monitor's frame is a time source only (no membership flag)
                votes[o] = [(n, next((f for f in delivered if f['claim'] == 'MON' and ok_at(n, f, Fa)), None))
                            for n in N if ns[n]['st'] == 'active']
                continue
            # ---- the owner's own slot: clique avoidance, then Algorithm 1
            if o in N:
                st = ns[o]
                sends = False
                if st['st'] == 'active' and st['integ'] != r:
                    if comp(o) or st['agreed'] > st['failed']:
                        st['agreed'], st['failed'] = 1, 0
                        st['cs'][ix[o]] = 1
                        sends = True
                    else:
                        st.update(st='frozen', frozen_at=r, ack=-1)
                        self._freeze_note(o, 'clique')
                if not sends and not comp(o):
                    no_send.add(o)
                if sends:
                    for f in own:
                        f['cs'] = tuple(st['cs'])
                    if own:
                        st['ack'], st['succ1'] = 0, None
            # a foreign device that listened to the bus copies the agreed CState and sets the victim's flag
            ref = N[1] if o == N[0] else N[0]
            for f in tx:
                if f['src'] == 'FOREIGN' and f['claim'] == o:
                    f['cs'] = W(ns[ref]['cs'], (o, 1)) if o in N else None
            # ---- every other active node: Algorithm 2 and the acknowledgement cases
            cand = [f for f in delivered if f['claim'] == o]
            v = []
            for n in N:
                if n == o or ns[n]['st'] != 'active':
                    continue
                st, cs = ns[n], ns[n]['cs']
                got = next((f for f in cand if ok_at(n, f, Fa)), None)
                w0 = Fa - off(n, Fa) - p.RW
                w1 = w0 + Ls + 2 * p.RW
                activity = any(f['start'] < w1 and f['start'] + f['L'] > w0 for f in visible)
                consistent, freeze_now = False, False
                fc = got['cs'] if got is not None else None
                if fc is not None and o in N:
                    if st['ack'] == 0:
                        if fc == W(cs, (n, 1), (o, 1)):                            # case 1
                            st['ack'], consistent = -1, True
                        elif fc == W(cs, (n, 0), (o, 1)):                          # case 2
                            st['ack'], st['succ1'], consistent = 1, o, True
                    elif st['ack'] == 1:
                        s1 = st['succ1']
                        if fc == W(cs, (n, 1), (s1, 0), (o, 1)):                   # case 3: the successor failed
                            st['ack'], consistent = -1, True
                            cs[ix[s1]] = 0
                            st['agreed'] -= 1
                            st['failed'] += 1
                        elif fc == W(cs, (n, 0), (s1, 1), (o, 1)):                 # case 4: own frame failed
                            st['ack'], consistent = -1, True
                            cs[ix[n]] = 0
                            if not comp(n):
                                cs[ix[o]] = 1
                                st['failed'] += 1
                                freeze_now = True
                    else:
                        consistent = fc == W(cs, (o, 1))
                if got is not None and consistent:
                    cs[ix[o]] = 1
                    st['agreed'] += 1
                    v.append((n, got))
                else:
                    if got is not None or activity:
                        st['failed'] += 1
                    if o in N:
                        cs[ix[o]] = 0
                    v.append((n, None))
                if freeze_now:
                    st.update(st='frozen', frozen_at=r, ack=-1)
                    self._freeze_note(n, 'ack')
            votes[o] = v
            # ---- frozen nodes: integration on a frame of the first round of a later cluster cycle
            if r % 3 == 0:
                for n in N:
                    st = ns[n]
                    if st['st'] != 'frozen' or st['frozen_at'] >= r:
                        continue
                    fr = next((f for f in delivered if f['claim'] == o and f['src'] in N and f['src'] != n
                               and not f['trunc'] and not f['noise'] and f['kind'] != 'garbage'
                               and f['cs'] is not None), None)
                    if fr is not None:
                        cs = list(fr['cs'])
                        cs[ix[fr['src']]] = 1
                        cs[ix[n]] = 0
                        st.update(cs=cs, agreed=1, failed=0, ack=-1, succ1=None, st='active', integ=r)
                        self._pending_notes.append(('integrate', r, n))
        return ns, votes, no_send

    def _mon_return(self, n):
        """Thesis membership: the first round in which the monitor expects node n to transmit again, or None if
        it expects n to transmit in the current round.  A frozen node integrates on a frame of the first round
        of the next cluster cycle and transmits from the second round."""
        st = self.sh[n]
        if st['st'] == 'frozen':
            return 3 * (st['frozen_at'] // 3 + 1) + 1
        if st['integ'] is not None and st['integ'] == self.r:
            return self.r + 1
        return None

    def _mon_expect_silent(self, n):
        """(silence expected now, the expectation is certain).  Certain: the successors' CStates showed that n's
        own frame was rejected (acknowledgement case 4), so a correct n must be frozen."""
        if self.p.membership != 'thesis':
            return self.mon_expect_frozen[n] > 0, self.mon_expect_frozen[n] > 0
        ret = self._mon_return(n)
        silent = ret is not None and self.r < ret
        if self.sh[n]['cause'] == 'unexcused':
            # a freeze that followed a silence which itself came after an invalid or missing frame: excusing it
            # would let a node chain one expected silence onto another, so this silence counts towards a fault
            silent = False
        return silent, silent and self.sh[n]['cause'] == 'ack'

    def _shadow_round(self, R, T0, off, tx, seen, tagged=None):
        """Update the monitor's shadow of the membership protocol for this round (the rules of _thesis_round,
        applied to what the monitor observed).  A valid frame resynchronises its sender's shadow: its CRC encodes
        the sender's CState, and the sender has just reset its counters (Algorithm 1)."""
        p, r = self.p, self.r
        N = NODES
        ix = {n: k for k, n in enumerate(N)}
        sh = self.sh
        live = [f for f in seen if not (f['destroyed'] or f['dropped'])]
        not_own = set()        # ids of frames that claim an owner the monitor knows must be silent (D9)

        def W(cs, *pairs):
            t = list(cs)
            for n, v in pairs:
                t[ix[n]] = v
            return tuple(t)

        for s in R['slots']:
            o, Fa, Ls = s['owner'], T0 + s['F'], s['L']
            if o not in N:
                continue
            w0 = Fa - off('MON', Fa) - p.RW
            w1 = w0 + Ls + 2 * p.RW
            activity = any(f['start'] < w1 and f['start'] + f['L'] > w0 for f in tx)
            got = next((f for f in live if f['claim'] == o and f.get('cs') is not None and not f['trunc']
                        and not f['noise'] and f['kind'] != 'garbage'
                        and abs(f['start'] + off('MON', f['start']) - Fa) <= p.RW), None)
            # ---- the owner's slot.  A correct owner whose failure its successors have shown is frozen by now, so
            # a frame claiming it is not its own (D9), unless it carries the owner's pairwise tag.  While the owner
            # is otherwise expected to be silent after a freeze it did not cause itself (a predicted freeze or its
            # integration round), a frame claiming it outside the D1 band is not its own either: a correct owner
            # returning early transmits on time
            so = sh[o]
            expected = so['st'] == 'active' and so['integ'] != r
            if expected and so['agreed'] <= so['failed']:
                # clique avoidance, at the start of its slot: a correct owner freezes and sends nothing; excused
                # unless its last slot was empty and the frame before that was not accepted (a silence there would
                # be chained onto an earlier expected silence, so it counts towards a fault)
                so.update(st='frozen', frozen_at=r, ack=-1, nothing=False,
                          cause=('unexcused' if not so['missed_after_ok'] else 'silence') if so['nothing']
                          else 'clique')
                expected = False
            silent_now = (so['st'] == 'frozen' and r < self._mon_return(o)) or so['integ'] == r
            certain = so['st'] == 'frozen' and so['cause'] == 'ack' and r < self._mon_return(o)
            # a freeze that others caused (its frame failed, or its view diverged): a frame claiming it may be a
            # spoofer's; a freeze that only its own empty slot caused: a frame claiming it is taken as its own
            silent_now = silent_now and so['cause'] in ('ack', 'clique')
            for f in live:
                if f['claim'] != o or (tagged and tagged(f, o)):
                    continue
                band = abs(f['start'] + off('MON', f['start']) - Fa) > p.Pi + p.eps
                if certain or (silent_now and band):
                    not_own.add(id(f))
            if got is not None and id(got) in not_own:
                got = None
            if got is not None:
                so.update(st='active', cs=list(got['cs']), agreed=1, failed=0, ack=0, succ1=None, cause=None,
                          last_ok=True, missed_after_ok=False, nothing=False)
            elif expected:
                # it passed clique avoidance and set its own flag (Algorithm 1); with activity its frame was not
                # valid, without it nothing reached the bus (a start its guardian refused, or a crash), and no
                # acknowledgement is pending; if its view now differs from the cluster's, clique avoidance freezes
                # it at its next slot, which this shadow then predicts.  A silent slot is excusable later only if
                # the node's frame before it was accepted
                so['missed_after_ok'] = (not activity) and so['last_ok']
                so['last_ok'] = False
                so.update(agreed=1, failed=0, ack=0 if activity else -1, succ1=None, nothing=not activity)
                so['cs'][ix[o]] = 1
            # ---- every other node the monitor believes active
            fc = got['cs'] if got is not None else None
            for n in N:
                st = sh[n]
                if n == o or st['st'] != 'active':
                    continue
                cs = st['cs']
                consistent, freeze_now = False, False
                if fc is not None:
                    # the acknowledgement is decided by the successor's flag for n alone: the monitor may have missed
                    # a frame that the nodes received, so its view can differ from theirs in other flags
                    if st['ack'] == 0:
                        if fc[ix[n]] == 1:
                            st['ack'] = -1
                            consistent = fc == W(cs, (n, 1), (o, 1))
                        else:
                            st['ack'], st['succ1'] = 1, o
                            consistent = fc == W(cs, (n, 0), (o, 1))
                    elif st['ack'] == 1:
                        s1 = st['succ1']
                        if fc[ix[n]] == 1:                          # case 3: the first successor failed
                            st['ack'] = -1
                            consistent = fc == W(cs, (n, 1), (s1, 0), (o, 1))
                            cs[ix[s1]] = 0
                            st['agreed'] -= 1
                            st['failed'] += 1
                        else:                                         # case 4: its own frame failed
                            st['ack'] = -1
                            consistent = True
                            cs[ix[n]] = 0
                            cs[ix[o]] = 1
                            st['failed'] += 1
                            freeze_now = True
                    else:
                        consistent = fc == W(cs, (o, 1))
                if consistent:
                    cs[ix[o]] = 1
                    st['agreed'] += 1
                else:
                    if fc is not None or activity:
                        st['failed'] += 1
                    cs[ix[o]] = 0
                if freeze_now:
                    st.update(st='frozen', frozen_at=r, ack=-1, cause='ack', last_ok=False, nothing=False)
            # ---- integration on a frame of the first round of a cluster cycle
            if r % 3 == 0 and got is not None:
                for n in N:
                    st = sh[n]
                    if st['st'] == 'frozen' and st['frozen_at'] < r and n != o:
                        cs = list(got['cs'])
                        cs[ix[o]] = 1
                        cs[ix[n]] = 0
                        st.update(st='active', cs=cs, agreed=1, failed=0, ack=-1, succ1=None, integ=r, nothing=False)
        return not_own

    def _silence_safe(self, n):
        """For an attacker that knows the monitor's rules (A4x): would a silent slot of node n in this round leave
        SlotSentry without an alarm?  It would if the monitor expects the silence (a predicted freeze, an
        integration round, or a clique-avoidance freeze at this slot after one slot with nothing on the bus, when
        that is excused), or if it is not yet the S-th unexpected silent round in a row."""
        p, r = self.p, self.r
        if p.membership != 'thesis':
            return self.atk_silent_run + 1 < p.S_silent
        st = self.sh[n]
        if st['cause'] != 'unexcused':
            if st['st'] == 'frozen' and r < self._mon_return(n):
                return True
            if st['st'] == 'active' and st['integ'] == r:
                return True
            if st['st'] == 'active' and st['nothing'] and (st['last_ok'] or st['missed_after_ok']):
                return True
        return self.silent_run[n] + 1 < p.S_silent

    def _freeze_note(self, n, cause):
        self._pending_notes.append(('freeze', self.r, n, cause))

    # ------------------------------------------------------------------ one round
    def step_round(self):
        p, rng, A, L = self.p, self.rng, self.A, self.L
        # ---- mode switches take effect at round boundaries
        for (rr, m) in p.legit_switches:
            if rr == self.r:
                self.mode = m
                L['legit_switches_done'] += 1
        if self.pending_fence is not None and self.r >= self.pending_fence[0]:
            self.fenced.add(self.pending_fence[1])
            if L['fence_round'] is None:
                L['fence_round'] = self.r
            self.pending_fence = None
        if self.pending is not None and self.r >= self.pending[0]:
            self.mode = self.pending[1]
            L['switch_round'], L['switch_time'], L['switch_mode'] = self.r, self.t, self.mode
            self.pending = None
        j = self.r % 3
        R = self.sched(self.mode)[j]
        self._R = R
        T0 = self.t
        self.round_end = T0 + R['length']
        slot = {s['owner']: s for s in R['slots']}
        if p.drift == 'persistent':
            rate, grate = self.prate, self.pgrate
        else:
            rate = {n: rng.uniform(-p.rho, p.rho) for n in self.all}
            grate = {n: rng.uniform(-p.rho, p.rho) for n in self.all}
        off = lambda n, x: self.off[n] + rate[n] * (x - T0)
        goff = lambda n, x: self.goff[n] + grate[n] * (x - T0)
        active = bool(A) and A.get('start', 10 ** 9) <= self.r < A.get('start', 10 ** 9) + A.get('duration', 10 ** 9)
        atk = A.get('attacker')
        typ = A.get('type')
        late_spoof = None
        if active and 'period' in A:
            phase = (self.r - A['start']) % A['period']
            if typ == 'A10':
                # round 0 of each period: garble the victim's slot; rounds 1..reint: spoof it late while it is frozen
                if phase == 0:
                    typ = 'A3'
                elif phase <= p.reint:
                    typ, late_spoof = 'A2', A.get('late', 1.6)
                else:
                    active = False
            else:
                active = phase < A.get('burst', 1)
        if typ == 'A9':
            typ = 'A3'
        elif typ == 'A11':
            typ = 'A5'
        crashed = (p.crash is not None and p.crash['round'] <= self.r < p.crash['round'] + p.crash['down'])
        if p.membership == 'thesis':
            # a crashed controller is down; once it restarts it integrates like a frozen one
            for n in NODES:
                st = self.ns[n]
                if crashed and n == p.crash['node']:
                    st.update(st='down', ack=-1)
                elif st['st'] == 'down':
                    st.update(st='frozen', frozen_at=self.r - 1)
                self.frozen[n] = 0 if st['st'] == 'active' else 1

        # ---------------- transmissions
        tx = []
        loop = list(R['slots'])
        atk_on_old = bool(active and atk and p.guardian_mode == 'node' and self.mode != 'normal')
        if atk_on_old and atk not in slot:
            loop.append({'owner': atk})
        for s in loop:
            o = s['owner']
            if o in NODES and self.frozen[o] > 0 and not (active and o == atk):
                continue
            if crashed and o == p.crash['node']:
                continue
            base = R['slots']
            if atk_on_old and o == atk:
                base = self.sched('normal')[j]['slots']      # a compromised node keeps the old schedule
            s_own = {x['owner']: x for x in base}[o]
            Fa, Ls = T0 + s_own['F'], s_own['L']
            start = Fa - off(o, Fa) + rng.uniform(-p.jitter, p.jitter)
            if p.transient_p and not (active and o == atk) and rng.random() < p.transient_p:
                start += rng.choice((-1, 1)) * rng.uniform(1.3, 3.0)       # transient timing fault, one round
            Lsend = Ls
            if active and o == atk and typ in ('A4', 'A4s', 'A4o', 'A4m', 'A4x', 'A8'):
                i_own = [x['owner'] for x in base].index(o)
                nxt = base[(i_own + 1) % len(base)]
                gap = nxt['F'] - s_own['F'] - Ls
                can_strike = (self.D + Ls > (nxt['F'] - s_own['F']) - 0.05) and nxt is not s_own
                choice, dshift = 'shifted', self.D
                if typ == 'A4s':
                    choice = 'shifted' if can_strike else 'silent'
                elif typ == 'A4o':
                    choice = 'shifted' if can_strike else ('ontime' if self.D <= p.GS - 0.15 else 'silent')
                elif typ == 'A4m':
                    choice = self._adaptive_choice(can_strike)
                elif typ == 'A4x':
                    choice, dshift = self._optimal_choice(gap)
                if choice == 'silent':
                    self.atk_silent_run += 1
                    continue
                self.atk_silent_run = 0
                if choice == 'shifted':
                    start += dshift
                    if dshift > p.Pi + p.eps:
                        self.atk_hits.append(self.r)
            if active and o == atk and typ == 'A5' and (A.get('round') is None or j == A['round']):
                # A['round'] None (A11): the length of the next round, in whichever round the attack is active
                if A.get('round') is not None:
                    Lsend = A['L']
                else:
                    Lsend = {x['owner']: x for x in self.sched(self.mode)[(j + 1) % 3]['slots']}[o]['L']
            truncated = False
            if o in self.fenced and p.guardian_mode == 'bus':
                continue
            if o != 'MON':
                g_start = start + goff(o, start) - Fa
                if g_start < -p.GS or g_start > p.GB:
                    continue
                if g_start + Lsend > Ls + p.GE:
                    Lsend, truncated = Ls + p.GE - g_start, True
            req = None
            if active and typ == 'A6i' and o == 'VCN':
                req = 'auth' if self.mode == 'normal' else 'normal'
            noise = rng.random() < p.pf
            if active and o == atk and typ == 'A8' and self.r == A['start']:
                noise = True        # A8: the attacker corrupts its own frame once, so that it 'must' be frozen
            tx.append({'src': o, 'claim': o, 'start': start, 'L': Lsend, 'branch': BRANCH[o],
                       'trunc': truncated, 'flag': o in self.pending_flag, 'kind': 'legit',
                       'noise': noise, 'mode_req': req, 'req_auth': True})
        if active and typ in ('A1', 'A2', 'A3', 'A6'):
            v = A.get('victim', 'SFN1')
            if typ == 'A1':
                tb = T0 - off('MON', T0)
                tx.append(dict(src='FOREIGN', claim=v, start=tb + rng.uniform(0, R['length'] - p.ifg - 36.0),
                               L=36.0, kind='inject'))
            elif v in slot:
                Fa = T0 + slot[v]['F']
                Fa = Fa - off('MON', Fa)          # a foreign device listens to the bus and keeps bus time
                lead = -late_spoof if late_spoof is not None else A.get('lead', 0.5)
                tx.append(dict(src='FOREIGN', claim=v, start=Fa - lead, L=slot[v]['L'],
                               kind={'A2': 'spoof', 'A3': 'garbage', 'A6': 'modereq'}[typ]))
            for f in tx:
                if f['src'] == 'FOREIGN':
                    f.update(branch=BRANCH['FOREIGN'], trunc=False, flag=False, noise=False,
                             mode_req='normal' if f['kind'] == 'modereq' else None, req_auth=False)
        # electromagnetic burst: corrupts every frame it overlaps (receivers reject them)
        if p.emi_p and rng.random() < p.emi_p:
            b0 = T0 + rng.uniform(0, R['length']); bl = rng.uniform(*p.emi_len_us)
            for f in tx:
                if overlaps(f, {'start': b0, 'L': bl}):
                    f['noise'] = True
                    f['emi'] = True       # the sender's bit monitoring sees its own frame corrupted
        # a coupler that has blocked a branch
        sus = L['intrusion_suspect']
        blocked = {b.split(':')[1] for b in self.fenced if b.startswith('branch:')}
        if self.p.response != 'fence' and self.mode != 'normal' and isinstance(sus, str) and sus.startswith('branch:'):
            blocked.add(sus.split(':')[1])
        tx = [f for f in tx if f['branch'] not in blocked]

        # ---------------- collisions and membership
        protected = self.mode != 'normal'
        if p.membership == 'thesis':
            # a node may freeze before its own slot (acknowledgement or clique avoidance), so the frames it would
            # have sent are dropped and the round is evaluated again until the set of senders is stable
            tx_all, supp = tx, set()
            for _ in range(8):
                self._pending_notes = []
                tx = [f for f in tx_all if f['src'] not in supp]
                events = self._collide(tx)
                delivered = [f for f in tx if not f['destroyed'] and not f['dropped']]
                ns, votes, supp2 = self._thesis_round(R, T0, off, tx, delivered, active, atk, protected, crashed)
                supp2 = {o for o in supp2 if any(f['src'] == o for f in tx_all)}
                if supp2 == supp:
                    break
                supp = supp2
            self.ns = ns
            for note in self._pending_notes:
                if note[0] == 'freeze':
                    L['freeze_events'].append(note[1:])
                else:
                    L['integrate_events'].append(note[1:])
            accepted = {}
            for s in R['slots']:
                o = s['owner']
                v = votes.get(o, [])
                got = [f for _, f in v if f is not None]
                fails = sum(1 for _, f in v if f is None)
                best = max(got, key=lambda f: sum(1 for g in got if g is f)) if got else None
                accepted[o] = best if (best is not None and fails <= len(v) // 2) else None
        else:
            events = self._collide(tx)
            delivered = [f for f in tx if not f['destroyed'] and not f['dropped']]
        for fa, fb in events:
            if L['first_collision_round'] is None:
                L['first_collision_round'] = self.r
            L['collisions'] += 1
            if L['switch_round'] is not None or L['fence_round'] is not None:
                L['collisions_after_switch'] += 1
            if fa['kind'] == 'legit' and fb['kind'] == 'legit' and atk not in (fa['src'], fb['src']):
                L['overlap_violations'] += 1
        for f in tx:
            if (f['conflict'] or f.get('emi')) and f['src'] in self.all:
                self.pending_flag.add(f['src'])
                self.flag_round[f['src']] = self.r
            elif f['src'] in self.pending_flag and f in delivered and f['flag']:
                self.pending_flag.discard(f['src'])

        # ---------------- receivers, membership ('simple'); statistics (both)
        if p.membership != 'thesis':
            receivers = [n for n in NODES if not (self.frozen[n] > 0 and not (active and n == atk))]
            accepted = {}
        for s in R['slots']:
            o, Fa = s['owner'], T0 + s['F']
            if p.membership != 'thesis':
                cand = [f for f in delivered if f['claim'] == o]
                fails, got = 0, None
                rx = [r for r in receivers if r != o]
                for r in rx:
                    ok = False
                    for f in cand:
                        e = f['start'] + off(r, f['start']) - Fa
                        if abs(e) <= p.RW and not f['trunc'] and not f['noise'] and f['kind'] != 'garbage' \
                                and not (protected and f['src'] == 'FOREIGN'):
                            ok, got = True, f
                            break
                    fails += not ok
                accepted[o] = got if fails <= len(rx) // 2 else None
            got = accepted[o]
            if accepted[o] is not None and got['src'] == o:
                L['accepted_rounds'][o] = L['accepted_rounds'].get(o, 0) + 1
                if abs(got['L'] - s['L']) > BIT:
                    L['wrong_len_accepted'] += 1
            if accepted[o] is not None and got['src'] != o:
                L['spoof_accepted'] += 1
                if L['switch_round'] is not None or L['fence_round'] is not None:
                    L['spoof_after_switch'] += 1
            if accepted[o] is not None and got.get('mode_req'):
                self._mode_request(got, o)
            if accepted[o] is None:
                own = [f for f in tx if f['src'] == o]
                if o == atk and active:
                    L['attacker_losses'] += 1
                elif own and (own[0]['destroyed'] or own[0]['dropped']):
                    L['victim_losses'] += 1
                    L['victim_loss_events'].append((self.r, o))
                elif active and typ in ('A2', 'A3') and o == A.get('victim') and own:
                    L['victim_losses'] += 1
                    L['victim_loss_events'].append((self.r, o))
                elif own:
                    L['benign_losses'] += 1
                if p.membership != 'thesis' and own and o in NODES and not (active and o == atk):
                    self.frozen[o] = p.reint + 1          # freezes; silent for `reint` rounds
            self.lossrun[o] = self.lossrun[o] + 1 if accepted[o] is None else 0
        # forged (unauthenticated) mode request seen by the cluster
        for f in delivered:
            if f.get('mode_req') and not f.get('req_auth'):
                if p.detector in ('v1', 'v2'):
                    self._rule('D7')
                    who = 'branch:' + f['branch'] if p.topology == 'star' else 'unattributed:MON'
                    self._alarm('intrusion', 'D7', who)

        # ---------------- detectors
        d = p.detector
        if d != 'none':
            self._monitor(tx, delivered, slot, T0, off, accepted, atk, active)

        # ---------------- clock synchronisation
        Tend = self.round_end
        new_off = {}
        for r in self.all:
            dd = []
            for o, f in accepted.items():
                if f is None or o == r:
                    continue
                dd.append(f['start'] + off(r, f['start']) - (T0 + slot[o]['F']))
            v = off(r, Tend)
            if len(dd) >= 3:
                dd.sort()
                v -= float(np.mean(dd[1:-1]))
            new_off[r] = v
        honest = [n for n in self.all if n != atk and not (n in NODES and self.frozen[n] > 0)]
        vals = [new_off[n] for n in honest]
        if len(vals) > 1:
            L['max_precision'] = max(L['max_precision'], max(vals) - min(vals))
        for n in NODES:
            expect = goff(n, Tend)
            cand = new_off[n]
            if active and n == atk and typ in ('A4', 'A4s', 'A4o', 'A4m', 'A4x', 'A8'):
                delta = p.pi_NG - 2 * p.rho * R['length']
                if delta > 0:
                    trial = cand - (self.D + delta)
                    if abs(trial - expect) <= p.pi_NG:
                        self.D += delta
                cand = cand - self.D
            if abs(cand - expect) <= p.pi_NG:
                self.goff[n] = cand
            else:
                L['guardian_rejects'] += 1
                self.goff[n] = expect
        L['D_trace'].append(self.D)
        for n in NODES:
            if p.membership == 'thesis':
                self.frozen[n] = 0 if self.ns[n]['st'] == 'active' else 1
            elif self.frozen[n] > 0:
                self.frozen[n] -= 1
            if self.mon_expect_frozen[n] > 0:
                self.mon_expect_frozen[n] -= 1
        self.off = new_off
        self.t = Tend
        self.r += 1
        if self.r % 3 == 0:
            self.req_this_cycle = set()
            self.rejected_this_cycle = {}

    # ------------------------------------------------------------------ attacker policies
    def _optimal_choice(self, gap, margin=0.15):
        """A4x: knows Pi, eps, GS, GB and the monitor's rules.  Its guardian (clock lagging by D) lets a start
        through at any real shift d in [D - GS, D + GB]; it strikes as soon as D + GB reaches the gap, and
        otherwise picks the smallest d, which leaves no evidence while d stays below Pi + eps."""
        p = self.p
        d_max = self.D + p.GB - margin
        if d_max > gap - 0.2:
            return 'shifted', d_max
        d_min = max(0.0, self.D - p.GS + margin)
        if d_min <= p.Pi + p.eps - 0.3:
            return 'shifted', d_min
        assume = self.A.get('assume', 'v2')
        if assume == 'v2':
            silent_ok = self._silence_safe(self.A['attacker'])
        else:
            silent_ok = self.atk_silent_run + 1 < p.loss_run
        if silent_ok:
            return 'silent', 0.0
        return 'shifted', d_min

    def _adaptive_choice(self, can_strike):
        p, A = self.p, self.A
        if can_strike:
            return 'shifted'
        if self.D <= p.GS - 0.15:
            return 'ontime'
        if self.D <= p.Pi + p.eps - 0.35:
            return 'shifted'
        assume = A.get('assume', 'v2')
        lim_silent = p.loss_run if assume == 'v1' else p.S_silent
        hits = [x for x in self.atk_hits if x > self.r - p.W]
        silent_ok = self.atk_silent_run + 1 < lim_silent
        tx_ok = len(hits) + 1 < p.K
        if assume == 'v2':
            # v2 counts silence as evidence too: every evidence round costs the same, so the attacker
            # spends as few rounds as possible above the threshold and avoids a 'node silent' run
            return 'silent' if silent_ok else 'shifted'
        if silent_ok:
            return 'silent'
        if tx_ok:
            return 'shifted'
        return 'silent'

    # ------------------------------------------------------------------ mode requests (D7, policy)
    def _mode_request(self, f, slot_owner):
        p, L = self.p, self.L
        target = f['mode_req']
        if not f.get('req_auth'):
            return
        if target == 'auth' and self.mode == 'normal':
            # a single authorised requester may move the cluster into a more restrictive mode
            if self.pending is None:
                self.pending = (self.r + 2, 'auth')
            return
        if target == 'normal' and self.mode != 'normal':
            self.req_this_cycle.add(f['src'])
            if len(self.req_this_cycle) >= 2:
                if self.pending is None:
                    self.pending = (self.r + 2, 'normal')
            else:
                L['policy_rejects'] += 1
                n = self.rejected_this_cycle.get(f['src'], 0) + 1
                self.rejected_this_cycle[f['src']] = n
                if n >= 2 and p.detector == 'v2':
                    # an authenticated requester that repeats a request the policy rejects within one cycle
                    self._rule('D7')
                    self._alarm('intrusion', 'D7', f['src'])
            return

    # ------------------------------------------------------------------ monitors
    def _monitor(self, tx, delivered, slot, T0, off, accepted, atk, active):
        p, L, d = self.p, self.L, self.p.detector
        seen = tx if p.topology == 'star' else delivered
        if p.mon_miss_p:                     # frames the monitor itself failed to receive
            missed = {id(f) for f in tx if self.rng.random() < p.mon_miss_p}
            seen = [f for f in seen if id(f) not in missed]
            tx = [f for f in tx if id(f) not in missed]
        def meas(f, Fa):
            e = f['start'] + off('MON', f['start']) - Fa + self.rng.uniform(-p.eps_meas, p.eps_meas)
            if p.ts_outlier_p and self.rng.random() < p.ts_outlier_p:
                e += self.rng.uniform(-p.ts_outlier_us, p.ts_outlier_us)
            return e
        if d == 'rate':
            for o, s in slot.items():
                n_valid = sum(1 for f in seen if f['claim'] == o)
                if n_valid != 1:
                    self.anom[o].append((self.r, 'R'))
                    self.anom[o] = self._window(self.anom[o])
                    self._rule('R')
                    if len(self.anom[o]) >= p.K:
                        self._alarm('intrusion', 'R', o)
            return
        if d in ('timing', 'guardian'):
            for f in seen:
                c = f['claim']
                if c not in slot:
                    continue
                if d == 'guardian' and p.topology == 'star' and f['branch'] != BRANCH[c]:
                    self._rule('D3')
                    self._alarm('intrusion', 'D3', 'branch:' + f['branch'])
                    continue
                if f['destroyed'] or f['dropped']:
                    continue
                e = meas(f, T0 + slot[c]['F'])
                if abs(e) > p.Pi + p.eps:
                    self._v1_hit('D1', c)
            return
        if d == 'syncguard':   
            claims = {}
            for f in delivered:
                claims[f['claim']] = claims.get(f['claim'], 0) + 1
            reporters = len([n for n in NODES if n != atk]) - 1
            for o, s_ in slot.items():
                if o == 'MON' or (o in self.mon_expect_frozen and self.mon_expect_frozen[o] > 0):
                    continue
                g = accepted.get(o)
                bad = g is None or claims.get(o, 0) > 1
                if not bad:
                    e = meas(g, T0 + s_['F'])
                    bad = e < -p.GS or e > p.GB
                if g is None:
                    self.mon_expect_frozen[o] = p.reint + 1     # the node restarts or freezes; no report meanwhile
                if bad and reporters > p.sg_F:
                    self._rule('SG')
                    self._alarm('intrusion', 'SG', o)
            return
        if d == 'v1':
            for f in seen:
                c = f['claim']
                if c not in slot:
                    continue
                Fa = T0 + slot[c]['F']
                e = meas(f, Fa)
                if f['src'] == atk:
                    L['d1_offsets'].append((self.r, e))
                if p.topology == 'star' and f['branch'] != BRANCH[c]:
                    self._rule('D3')
                    self._alarm('intrusion', 'D3', 'branch:' + f['branch'])
                    continue
                if f['destroyed'] or f['dropped']:
                    continue
                if abs(e) > p.Pi + p.eps:
                    self._v1_hit('D1', c)
                if abs(f['L'] - slot[c]['L']) > BIT:
                    self._v1_hit('D2', c)
                h = self.e_hist[c]
                h.append(e)
                del h[:-p.trend_m]
                if len(h) == p.trend_m and all(h[i] < h[i + 1] for i in range(len(h) - 1)) and h[-1] - h[0] > p.Pi:
                    self._v1_hit('D5', c)
                if f['flag']:
                    self._v1_hit('D4', c, immediate=True)
            for o, run in self.lossrun.items():
                if run >= p.loss_run:
                    self._v1_hit('D4', o, immediate=True)
                    self.lossrun[o] = 0
            return
        # ---------------- v2
        live = [f for f in seen if not (f['destroyed'] or f['dropped'])]
        claims = {}
        for f in live:
            claims[f['claim']] = claims.get(f['claim'], 0) + 1
        if p.membership == 'thesis':
            # the shadow of the membership protocol, slot by slot: which owners must be frozen at their own slot
            # (for D9), and which silences it expects (for D8 and faults, below)
            is_tagged = lambda f, o: (p.prot_attrib and self.mode != 'normal' and f['src'] == o
                                      and f['kind'] == 'legit')
            not_own = self._shadow_round(self._R, T0, off, tx, seen, is_tagged)
        for f in tx:
            if f['src'] == 'MON' and f['conflict']:
                others = [g for g in tx if g is not f and overlaps(f, g)]
                if not others:
                    # the conflict came from an interference burst alone: a garble, not an intrusion
                    self._garble('MON', self.flag_round.get('MON', self.r))
                    continue
                # the monitor's own frame collided: someone transmitted in the monitor's slot
                if 'D4' in p.disabled:
                    continue
                self._rule('D4')
                self._alarm('intrusion', 'D4', 'branch:' + others[0]['branch']
                            if p.topology == 'star' else 'unattributed:MON')
        for f in seen:
            c = f['claim']
            if claims.get(c, 0) > 1 and not (f['destroyed'] or f['dropped']) and 'D9' not in p.disabled:
                # two frames claiming one sender in one round: one of them impersonates it
                self._rule('D9')
                who = self._timing_suspect() or ('branch:' + f['branch'] if p.topology == 'star' and
                                                  f['branch'] != BRANCH.get(c) else self._owner_or_unattributed(c))
                self._alarm('intrusion', 'D9', who)
                continue
            if c not in slot:
                if c in NODES and not (f['destroyed'] or f['dropped']):
                    self._evidence(c, 'D1')               # a frame for a slot the current mode does not have
                continue
            Fa = T0 + slot[c]['F']
            e = meas(f, Fa)
            if f['src'] == atk:
                L['d1_offsets'].append((self.r, e))
            if p.topology == 'star' and f['branch'] != BRANCH[c]:
                self._rule('D3')
                self._alarm('intrusion', 'D3', 'branch:' + f['branch'])
                continue
            if f['destroyed'] or f['dropped']:
                continue
            tagged = p.prot_attrib and self.mode != 'normal' and f['src'] == c and f['kind'] == 'legit'
            if p.membership == 'thesis':
                exp_silent = exp_certain = id(f) in not_own
            else:
                exp_silent, exp_certain = self._mon_expect_silent(c) if c in NODES else (False, False)
            if c in NODES and exp_silent and tagged and not f['noise'] and not f['trunc']:
                # protected mode: the frame's pairwise tag verifies, so it is the owner's own frame.  The
                # monitor's freeze record may be wrong (a foreign frame can garble the slot of an owner that was
                # silent anyway), so the frame is not an alarm by itself: it gets the ordinary timing checks below,
                # which give evidence against the owner only if it deviates.
                self.mon_expect_frozen[c] = 0
                exp_certain = False
            if c in NODES and exp_certain and not f['noise'] and not f['trunc'] \
                    and f['kind'] != 'garbage' and 'D9' not in p.disabled:
                # a correct owner must still be frozen, so this frame need not be its own: it gives no
                # evidence against the owner, who is named only if it already has timing evidence of its own
                self._rule('D9')
                own_timing = any(x[1] in ('D1', 'D2', 'D5') for x in self._window(self.ev[c]))
                who = c if own_timing else (self._timing_suspect() or (
                    'branch:' + f['branch'] if p.topology == 'star' else self._owner_or_unattributed(c)))
                self._alarm('intrusion', 'D9', who)
                continue
            h = self.e_hist[c]
            h.append(e)
            del h[:-p.trend_m]
            trend = len(h) == p.trend_m and all(h[i] < h[i + 1] for i in range(len(h) - 1)) and h[-1] - h[0] > p.Pi \
                and (not p.d5_strict or abs(h[-1]) > p.Pi)
            # one frame gives at most one item of evidence
            if abs(e) > p.Pi + p.eps:
                self._evidence(c, 'D1')
            elif abs(f['L'] - slot[c]['L']) > BIT and 'D2' not in p.disabled:
                self._evidence(c, 'D2')
            elif trend and 'D5' not in p.disabled:
                self._evidence(c, 'D5')
            if f['flag']:
                # a sender reports a transmit conflict (collision or interference): collision evidence for the
                # slot it reported, counted with garbled frames, not an alarm on its own
                self._garble(c, self.flag_round.get(c, self.r))
        # (the shadow has run: a freeze at the owner's own slot in this round explains its silence in this round)
        # per-slot activity: silence and garbling
        for o, s in slot.items():
            if o == 'MON':
                continue
            Fa = T0 + s['F']
            win = {'start': Fa - off('MON', Fa), 'L': s['L']}      # the slot on the monitor's clock
            act = [f for f in tx if overlaps(f, win)]
            if not act:
                if 'D8' in p.disabled:
                    continue
                if p.membership == 'thesis' and self._mon_expect_silent(o)[0]:
                    # expected silence of a frozen or integrating node: evidence, but no 'node silent' fault
                    # before the round in which the node should transmit again
                    if p.freeze_silence == 'evidence':
                        self._evidence(o, 'D8')
                    continue
                if self.mon_expect_frozen[o] > 0:
                    continue
                self.silent_run[o] += 1
                self._evidence(o, 'D8')
                items = self._window(self.ev[o])
                if self.silent_run[o] >= p.S_silent and not any(x[1] in ('D1', 'D2', 'D5') for x in items):
                    self._alarm('fault', 'D8', o)
                continue
            self.silent_run[o] = 0
            if accepted.get(o) is None:
                # activity but no valid frame: the owner (if correct) freezes ('simple' membership) or learns from
                # its successors that its frame failed (thesis membership: the shadow below predicts the freeze)
                if p.membership != 'thesis':
                    self.mon_expect_frozen[o] = p.reint + 1
                self._garble(o)


def run(p, attack=None, rounds=60, seed=0):
    s = Sim(p, attack, seed)
    for _ in range(rounds):
        s.step_round()
    out = dict(s.L)
    out['D_final'] = s.D
    sus = out['first_suspect']
    victims = {v for _, v in out['victim_loss_events']}
    out['victim_blamed'] = bool(sus in victims and sus != (attack or {}).get('attacker'))
    ar = out['alarm_round']
    out['victim_explained'] = sum(1 for r, v in out['victim_loss_events']
                                  if ar is not None and r >= ar - 3 and sus != v)
    return out


def channel_utilisation(slot_lengths_per_round, ifg=4.0, equal_slots=False, payload_bits=None):
    """CU (%) by eqs. (27)/(31) of Raja et al. 2022: frame time over cluster-cycle length.
    If payload_bits is given, also returns payload efficiency (payload time over cycle length)."""
    frames = [L for rnd in slot_lengths_per_round for L in rnd]
    if equal_slots:
        cycle = len(frames) * (max(frames) + ifg)
    else:
        cycle = sum(L + ifg for L in frames)
    cu = 100.0 * sum(frames) / cycle
    eff = 100.0 * payload_bits * BIT / cycle if payload_bits is not None else None
    return cu, cycle, eff
