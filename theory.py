"""
False-intrusion rate, Theorem 3 - one-round attacks, Theorem 4, used to check the simulation.

Author:      Dr. Fawad et al.
Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia
"""
from math import comb


def fa_rate_per_round(a, b, W=10, K=2):
   
    if K <= 1:
        return a
    n, q = W - 1, a + b

    def tail(p, k):                                     # P[B(n, p) >= k]
        return sum(comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k, n + 1))
    silence_only = sum(comb(n, k) * b ** k * (1 - a - b) ** (n - k) for k in range(K - 1, n + 1))
    return a * tail(q, K - 1) + b * (tail(q, K - 1) - silence_only)


def fa_rate_per_hour(a, b, nodes, rounds_per_hour, W=10, K=2, b_e=0.0, L_min=3):
    return nodes * fa_rate_per_round_episodes(a, b, b_e, W, K, L_min) * rounds_per_hour


def fa_rate_per_round_episodes(a, b, b_e, W=10, K=2, L_min=3):
    lam = fa_rate_per_round(a, b, W, K)
    if K >= 2 and K - 1 <= L_min:
        lam += 2 * (W - K + 1) * a * b_e
    return lam


def bursts_per_hour(emi_p, pf, frames_per_round, rounds_per_hour):
    """Lower bound of Theorem 4: bursts and frame corruptions that garble one slot, per hour."""
    return (emi_p + pf * frames_per_round) * rounds_per_hour


def latency_bounds(K_ev=2, S_silent=2, garble_k=3, membership='thesis'):
    silent = S_silent - 1 if membership != 'thesis' else S_silent + 3
    return {'foreign device, star (D3)': 0, 'persistent A1-A3, bus (D4)': garble_k - 1,
            'compromised node, timing (D1/D2/D5)': K_ev - 1, 'compromised node, silent (D8 fault)': silent,
            'forged mode request (D7)': 0, 'insider mode requests (D7)': '<= 1 cluster cycle'}
