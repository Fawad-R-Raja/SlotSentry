"""
Exhaustive search for K, the largest number of rounds from the last round in which a
guardian-desynchronising attacker can hide to SlotSentry's first alarm (Proposition 2).

Author:      Dr. Fawad et al.
Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia
"""
import functools
import itertools
import sys

HIDE = ('ok', 'okrej', 'garb', 'silent')
EXPOSED = ('acc', 'rejv', 'rej', 'silent')


class Monitor:
    def __init__(self, phase, ack_next, K_ev, S, W, mode, ack_kind='ack'):
        self.ack_kind = ack_kind
        self.phase, self.ack_next, self.K_ev, self.S, self.W, self.mode = phase, ack_next, K_ev, S, W, mode
        self.items = []                 # (round, timing item?)
        self.silent_run = 0
        self.frozen_at = self.cause = None
        self.last_ok, self.missed_after_ok = True, False
        self.clique_due = None          # round of the next slot after one with nothing on the bus
        self.ack_due = None             # round in which the successors complete the acknowledgement
        self.src = None                 # what caused the freeze: 'rejected', 'garbled' or 'silence'
        self.ack_src = None

    def ret(self, f):
        #First transmission round after a freeze in round f (rounds counted so that n_h = 0).
        a = f + self.phase
        return 3 * (a // 3 + 1) + 1 - self.phase

    def frozen(self, t):
        return self.frozen_at is not None and self.frozen_at <= t < self.ret(self.frozen_at)

    def expected_silent(self, t):
        return self.frozen(t) and self.cause != 'unexcused'

    def alarm_check(self, t):
        w = [x for x in self.items if x[0] > t - self.W]
        if len(w) >= self.K_ev and any(x[1] for x in w):
            return 'intrusion'
        return None

    def round(self, t, ch):
        #One round of the monitor (Sim._shadow_round, then Algorithm 1) for the attacker's choice ch.
        exposed = t >= 1
        if self.frozen_at is not None and t >= self.ret(self.frozen_at):
            self.frozen_at = None                                  # back: expected to transmit from now on
            if self.cause != 'unexcused':
                self.cause = None
        # an acknowledgement that completes in the next round completes before the owner's slot in it
        if self.ack_next and self.ack_due is not None and self.ack_due == t:
            self.frozen_at, self.cause, self.last_ok = t, self.ack_kind, False
            self.src = self.ack_src
            self.ack_due = self.clique_due = None
        expected = self.frozen_at is None
        # clique avoidance at the start of its slot, after a slot with nothing on the bus
        if expected and self.clique_due == t:
            self.frozen_at = t
            self.cause = 'silence' if self.missed_after_ok else 'unexcused'
            self.src = 'silence'
            self.clique_due = None
            expected = False
        silent_now = self.frozen(t)
        certain = silent_now and self.cause == 'ack' and not (self.frozen_at == t and not self.ack_next)
        valid_at_monitor = ch in ('ok', 'okrej', 'acc', 'rejv')
        rejected = ch in ('okrej', 'garb', 'rejv', 'rej')
        activity = ch != 'silent'
        # ---- frame checks: a valid frame claiming an owner that must be silent is not its own (D9)
        others_caused = silent_now and self.cause in ('ack', 'clique')   # not its own empty slot
        if valid_at_monitor and (certain or (others_caused and exposed)):
            return 'D9'
        if activity and exposed:
            self.items.append((t, True))                           # out of the D1 band (garbled ones too)
            a = self.alarm_check(t)
            if a:
                return a
        # ---- shadow: the owner's slot
        if valid_at_monitor:
            self.frozen_at, self.clique_due, self.cause = None, None, None
            self.last_ok, self.missed_after_ok = True, False
            self.ack_due = (t + (1 if self.ack_next else 0)) if rejected else None
            self.ack_src = 'rejected'
        elif expected:
            self.missed_after_ok = (not activity) and self.last_ok
            self.last_ok = False
            if activity:
                self.ack_due = t + (1 if self.ack_next else 0)     # its frame failed: acknowledgement pending
                self.ack_src = 'garbled'
            else:
                self.clique_due = t + 1
        if self.ack_due is not None and self.ack_due == t:
            # the acknowledgement (certain), or, if the successors were silent, clique avoidance at the next slot
            self.frozen_at, self.cause, self.last_ok = t, self.ack_kind, False
            self.src = self.ack_src
            self.ack_due = self.clique_due = None
        # ---- slot check
        if not activity:
            if self.expected_silent(t):
                if self.mode == 'evidence' or (self.mode == 'self' and self.src in ('rejected', 'silence')):
                    self.items.append((t, False))
                    return self.alarm_check(t)
                return None
            self.silent_run += 1
            self.items.append((t, False))
            a = self.alarm_check(t)
            if a:
                return a
            w = [x for x in self.items if x[0] > t - self.W]
            if self.silent_run >= self.S and not any(x[1] for x in w):
                return 'fault'
        else:
            self.silent_run = 0
        return None


def worst(mode, K_ev=2, S=2, W=10, H=16, P=3):
    """Depth-first search: after P hiding rounds, the attacker's longest run of exposed rounds with no alarm.
    Returns (K, witness): the alarm comes at the end of round K at the latest (K = H+1: none within H)."""
    import copy
    best = [0, None]

    def dfs(m, t, path):
        if t > H:
            if H + 1 > best[0]:
                best[0], best[1] = H + 1, path
            return
        for ch in EXPOSED:
            m2 = copy.deepcopy(m)
            a = m2.round(t, ch)
            if a:
                if t > best[0]:
                    best[0], best[1] = t, path + ((ch, a),)
            else:
                dfs(m2, t + 1, path + ((ch, None),))

    for phase, ack_next, ack_kind in itertools.product(range(3), (False, True), ('ack', 'clique')):
            for hide in itertools.product(HIDE, repeat=P):
                m = Monitor(phase, ack_next, K_ev, S, W, mode, ack_kind)
                ok = True
                for k, ch in enumerate(hide):
                    if m.round(k - P + 1, ch):
                        ok = False
                        break
                if ok:
                    before = best[0]
                    dfs(m, 1, (('phase', phase), ('ack_next', ack_next), ('ack_kind', ack_kind), ('hide', hide)))
    return best[0], best[1]


if __name__ == '__main__':
    for mode in ('evidence', 'excused'):
        for S in (1, 2, 3):
            print(mode, 'S =', S, worst(mode, S=S))
