// The SlotSentry monitor: rules D1-D9, evidence counting, attribution and fault reports.
//
// Author:      Dr. Fawad Riasat Raja
// Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia

#include <algorithm>
#include <array>
#include <initializer_list>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include "modules.h"

namespace incus {

Define_Module(Monitor);

void Monitor::initialize() { txMsg = new cMessage("monitorTx"); }

void Monitor::beginRound() {
    Enter_Method_Silent();
    auto *c = Controller::get();
    seen.clear();
    corr.clear();
    ownCollided = false; ownOther.clear();
    const Round &R = c->round();
    const Slot &s = R.slots[slotIndexOf(R, MON)];
    double t = clock.real(c->T0 + s.F) + uniform(-c->jitter, c->jitter);
    SimTime ts(t * 1e-6);
    scheduleAt(ts < simTime() ? simTime() : ts, txMsg);
}

void Monitor::handleMessage(cMessage *msg) {
    auto *c = Controller::get();
    const Round &R = c->round();
    const Slot &s = R.slots[slotIndexOf(R, MON)];
    Tx tx;
    tx.src = MON; tx.claim = MON; tx.round = c->r; tx.start = simTime().dbl() * 1e6; tx.lenSent = s.L;
    tx.branch = BRANCH[MON];
    c->medium->transmit(tx);
}

void Monitor::ownResult(const Tx &tx) {
    Enter_Method_Silent();
    if (tx.destroyed || tx.dropped) { ownCollided = true; ownStart = tx.start; ownEnd = tx.end; }
}

void Monitor::deliver(const Tx &tx) {
    Enter_Method_Silent();
    auto *c = Controller::get();
    double ls = clock.local(tx.start);
    double e = 0;
    const Round &R = c->round();
    int k = (tx.claim >= 0 && tx.claim < NN) ? slotIndexOf(R, tx.claim) : -1;
    if (k >= 0) {
        e = ls - (c->T0 + R.slots[k].F) + uniform(-c->eps, c->eps);          // timestamp error within eps
        if (c->tsOutP > 0 && uniform(0, 1) < c->tsOutP) e += uniform(-c->tsOutUs, c->tsOutUs);
    }
    seen.push_back(Seen{tx, e, ls});
}

bool Monitor::timingItem(int n) const {
    auto it = E.find(n);
    if (it == E.end()) return false;
    int r = Controller::get()->r, W = Controller::get()->W;
    for (auto &x : it->second)
        if (x.first > r - W && (x.second == "D1" || x.second == "D2" || x.second == "D5")) return true;
    return false;
}

void Monitor::addEvidence(int n, const std::string &rule) {
    auto *c = Controller::get();
    auto &v = E[n];
    v.erase(std::remove_if(v.begin(), v.end(), [&](const std::pair<int, std::string> &x) { return x.first <= c->r - c->W; }), v.end());
    v.push_back({c->r, rule});
    if (getenv("INCUS_DEBUG_MON")) fprintf(stderr, "MON r=%d evidence %s %s (items %zu)\n", c->r, NAMES[n], rule.c_str(), v.size());
    if ((int)v.size() >= c->Kev && timingItem(n)) c->alarm("intrusion", rule, NAMES[n]);
}

std::string Monitor::suspect() const {
    auto *c = Controller::get();
    int best = -1; size_t bestN = 0;
    for (int n = 0; n < NN; n++) {
        auto it = E.find(n);
        if (it == E.end()) continue;
        size_t cnt = std::count_if(it->second.begin(), it->second.end(),
                                   [&](const std::pair<int, std::string> &x) { return x.first > c->r - c->W; });
        if ((int)cnt >= c->Kev && timingItem(n) && cnt > bestN) { best = n; bestN = cnt; }
    }
    return best >= 0 ? NAMES[best] : "";
}

void Monitor::collisionItem(int i, int rr) {
    auto *c = Controller::get();
    auto &g = G[i];
    if (std::find(g.begin(), g.end(), rr) != g.end()) return;                // count a round once
    g.erase(std::remove_if(g.begin(), g.end(), [&](int x) { return x <= c->r - c->W; }), g.end());
    g.push_back(rr);
    if ((int)g.size() >= c->kg) {
        std::string s = suspect();
        c->alarm("intrusion", "D4", s.empty() ? "unattributed" : s);
    }
}

// Thesis membership as the monitor sees it.  A frozen controller integrates on a frame of the first round of the
// next cluster cycle and transmits again from the second round.
int Monitor::monReturn(int n) const {
    const Shadow &s = sh[n];
    int r = Controller::get()->r;
    if (s.frozen) return 3 * (s.frozenAt / 3 + 1) + 1;
    if (s.integ == r) return r + 1;
    return -1;
}

bool Monitor::expectSilent(int n, bool *certain) const {
    int ret = monReturn(n), r = Controller::get()->r;
    bool silent = ret >= 0 && r < ret && !sh[n].unexcused;   // no expected silence chained onto another
    if (certain) *certain = silent && sh[n].certain;
    return silent;
}

bool Monitor::silenceSafe(int n, int silentRun) const {
    const Shadow &st = sh[n];
    int r = Controller::get()->r;
    if (!st.unexcused) {
        if (st.frozen && r < monReturn(n)) return true;
        if (!st.frozen && st.integ == r) return true;
        if (!st.frozen && st.nothing && (st.lastOk || st.missedAfterOk)) return true;
    }
    return Sil[n] + 1 < Controller::get()->S;
}

// the rules of the controllers (Algorithms 1-3, acknowledgement cases 1-4, reintegration) applied to what the
// monitor observed; a valid frame resynchronises its sender's shadow, since its CRC encodes the sender's CState
void Monitor::shadowRound() {
    auto *c = Controller::get();
    const Round &R = c->round();
    auto with = [](const uint8_t *cs, std::initializer_list<std::pair<int, int>> kv) {
        std::array<uint8_t, NN> t; for (int q = 0; q < NN; q++) t[q] = cs[q];
        for (auto &p : kv) t[p.first] = (uint8_t)p.second;
        return t;
    };
    auto same = [](const std::array<uint8_t, NN> &a, const uint8_t *b) {
        for (int q = 0; q < NN; q++) if (a[q] != b[q]) return false;
        return true;
    };
    for (size_t k = 0; k < R.slots.size(); k++) {
        int o = R.slots[k].owner;
        if (o == MON) continue;
        double F = c->T0 + R.slots[k].F, L = R.slots[k].L;
        bool activity = false;
        const Tx *got = nullptr;
        for (auto &s : seen) {
            if (s.tx.round != c->r) continue;
            double a0 = s.localStart, a1 = s.localStart + s.tx.lenSent;
            if (a0 < F + L + c->RW && a1 > F - c->RW) activity = true;
            if (!got && s.tx.valid() && s.tx.claim == o && std::fabs(s.localStart - F) <= c->RW) got = &s.tx;
        }
        Shadow &so = sh[o];
        bool expected = !so.frozen && so.integ != c->r;
        if (expected && so.agreed <= so.failed) {       // clique avoidance at the start of its slot: it freezes
            so.frozen = true; so.frozenAt = c->r; so.ack = -1; so.certain = false;
            so.unexcused = so.nothing && !so.missedAfterOk;   // no expected silence chained onto another
            so.bySilence = so.nothing;                          // its own empty slot caused it
            so.nothing = false;
            expected = false;
        }
        // a correct owner whose failure its successors have shown is frozen by now: a frame claiming it is not its
        // own (D9); while it is otherwise expected silent, neither is a frame claiming it outside the D1 band
        bool silentNow = ((so.frozen && c->r < monReturn(o)) || so.integ == c->r) && !so.bySilence && !so.unexcused;
        bool certainNow = so.frozen && so.certain && c->r < monReturn(o);
        for (auto &s : seen) {
            if (s.tx.round != c->r || s.tx.claim != o || s.tx.destroyed || s.tx.dropped) continue;
            bool outBand = std::fabs(s.localStart - F) > c->Pi + c->eps;
            if (certainNow || (silentNow && outBand)) notOwn.insert(&s.tx);
        }
        if (got && notOwn.count(got)) got = nullptr;
        if (got) {
            so.frozen = false; so.certain = false; so.unexcused = false; so.bySilence = false; so.lastOk = true; so.missedAfterOk = false;
            for (int q = 0; q < NN; q++) so.cs[q] = got->cs.member[q];
            so.agreed = 1; so.failed = 0; so.ack = 0; so.succ1 = -1; so.nothing = false;
        } else if (expected) {                // passed clique avoidance; no ack pending if nothing reached the bus
            so.missedAfterOk = !activity && so.lastOk;       // excusable later only right after an accepted frame
            so.lastOk = false;
            so.agreed = 1; so.failed = 0; so.ack = activity ? 0 : -1; so.succ1 = -1; so.cs[o] = 1;
            so.nothing = !activity;
        }
        for (int n = 0; n < NN; n++) {
            Shadow &st = sh[n];
            if (n == o || st.frozen) continue;
            bool consistent = false, freezeNow = false;
            if (got) {
                const uint8_t *fc = got->cs.member;
                // the acknowledgement is decided by the successor's flag for n alone: the monitor may have missed a
                // frame that the nodes received, so its view can differ from theirs in other flags
                if (st.ack == 0) {
                    if (fc[n]) { st.ack = -1; consistent = same(with(st.cs, {{n, 1}, {o, 1}}), fc); }
                    else { st.ack = 1; st.succ1 = o; consistent = same(with(st.cs, {{n, 0}, {o, 1}}), fc); }
                } else if (st.ack == 1) {
                    int s1 = st.succ1;
                    if (fc[n]) {                                    // case 3: the first successor failed
                        st.ack = -1; consistent = same(with(st.cs, {{n, 1}, {s1, 0}, {o, 1}}), fc);
                        st.cs[s1] = 0; st.agreed--; st.failed++;
                    } else {                                        // case 4: its own frame failed
                        st.ack = -1; consistent = true; st.cs[n] = 0; st.cs[o] = 1; st.failed++; freezeNow = true;
                    }
                } else {
                    consistent = same(with(st.cs, {{o, 1}}), fc);
                }
            }
            if (consistent) { st.cs[o] = 1; st.agreed++; }
            else { if (got || activity) st.failed++; st.cs[o] = 0; }
            if (freezeNow) { st.frozen = true; st.frozenAt = c->r; st.ack = -1; st.certain = true; st.unexcused = false; st.bySilence = false; st.lastOk = false; st.nothing = false; }
        }
        if (c->r % 3 == 0 && got) {
            for (int n = 0; n < NN; n++) {
                Shadow &st = sh[n];
                if (!st.frozen || st.frozenAt >= c->r || n == o) continue;
                for (int q = 0; q < NN; q++) st.cs[q] = got->cs.member[q];
                st.cs[o] = 1; st.cs[n] = 0;
                st.frozen = false; st.agreed = 1; st.failed = 0; st.ack = -1; st.succ1 = -1; st.integ = c->r;
                st.nothing = false;
            }
        }
    }
}

void Monitor::endRound() {
    Enter_Method_Silent();
    auto *c = Controller::get();
    const Round &R = c->round();
    bool star = (c->topology == "star");
    std::sort(seen.begin(), seen.end(), [](const Seen &a, const Seen &b) { return a.tx.start < b.tx.start; });
    // the shadow of the membership protocol, slot by slot: which owners must be frozen at their own slot (D9), and
    // which silences it expects (D8 and faults, below); a freeze at an owner's own slot explains its silence
    notOwn.clear();
    shadowRound();
    auto forwarded = [&](const Tx &t) { return t.valid(); };   // intact and (on a star) forwarded
    // ------------------------------------------------------------------ frame checks (Algorithm 1, 1-13)
    std::map<int, int> validClaims;
    for (auto &s : seen)
        if (s.tx.round == c->r && forwarded(s.tx) && s.tx.claim >= 0 && s.tx.claim < NN) validClaims[s.tx.claim]++;
    std::set<int> dupDone;
    for (auto &s : seen) {
        const Tx &f = s.tx;
        int cl = f.claim;
        if (f.round != c->r || cl < 0 || cl >= NN) continue;
        if (validClaims[cl] >= 2) {
            if (!dupDone.count(cl)) {
                dupDone.insert(cl);
                std::string who = suspect();
                if (who.empty() && star)
                    for (auto &x : seen)
                        if (x.tx.claim == cl && x.tx.branch != BRANCH[cl]) { who = "branch:" + x.tx.branch; break; }
                c->alarm("intrusion", "D9", who.empty() ? "unattributed" : who);
            }
            continue;
        }
        if (star && f.branch != BRANCH[cl]) { c->alarm("intrusion", "D3", "branch:" + f.branch); continue; }
        // Algorithm 1, line 6: skip only a frame with no readable header (destroyed, or not forwarded by the
        // coupler); a truncated or corrupted frame is still measured.  timingOnTruncated=false measures valid
        // frames only (the earlier reading of line 6, kept for the comparison)
        bool measurable = c->timingOnTruncated ? !(f.destroyed || f.dropped) : forwarded(f);
        if (!measurable) continue;
        if (notOwn.count(&s.tx) && forwarded(f)) {
            std::string who = timingItem(cl) ? std::string(NAMES[cl]) : suspect();
            c->alarm("intrusion", "D9", who.empty() ? "unattributed" : who);
            continue;
        }
        const Slot &sl = R.slots[slotIndexOf(R, cl)];
        double e = s.e;
        auto &h = H[cl];
        h.push_back(e);
        while ((int)h.size() > c->m) h.pop_front();
        bool trend = false;
        if ((int)h.size() == c->m) {
            bool mono = true;
            for (size_t q = 1; q < h.size(); q++) mono &= (h[q] > h[q - 1]);
            bool monoDown = true;
            for (size_t q = 1; q < h.size(); q++) monoDown &= (h[q] < h[q - 1]);
            trend = (mono || monoDown) && std::fabs(h.back() - h.front()) > c->Pi;
        }
        if (std::fabs(e) > c->Pi + c->eps) addEvidence(cl, "D1");
        else if (std::fabs(f.lenSent - sl.L) > BIT) addEvidence(cl, "D2");
        else if (trend && std::fabs(e) > c->Pi) addEvidence(cl, "D5");
        if (f.flag) collisionItem(cl, f.flagRound);
    }
    // ------------------------------------------------------------------- slot checks (Algorithm 1, 14-22)
    for (size_t k = 0; k < R.slots.size(); k++) {
        int i = R.slots[k].owner;
        if (i == MON) continue;
        double F = c->T0 + R.slots[k].F, L = R.slots[k].L;
        bool activity = false, validFrame = false;
        for (auto &s : seen) {
            if (s.tx.round != c->r) continue;
            double a0 = s.localStart, a1 = s.localStart + s.tx.lenSent;
            if (a0 < F + L + c->RW && a1 > F - c->RW) {
                activity = true;
                if (forwarded(s.tx) && s.tx.claim == i) validFrame = true;
            }
        }
        if (!activity) {
            if (expectSilent(i, nullptr)) {                    // expected silence: evidence (or excused), no fault
                if (c->freezeSilenceEvidence) addEvidence(i, "D8");
                continue;
            }
            Sil[i]++;
            addEvidence(i, "D8");
            if (Sil[i] >= c->S && !timingItem(i)) c->alarm("fault", "D8", NAMES[i]);
        } else {
            Sil[i] = 0;
            if (!validFrame) collisionItem(i, c->r);
        }
    }
    if (ownCollided)                                                 // the frame it collided with
        for (auto &s : seen)
            if (s.tx.start < ownEnd && ownStart < s.tx.end) { ownOther = s.tx.branch; break; }
    if (ownCollided) c->alarm("intrusion", "D4", star && !ownOther.empty() ? "branch:" + ownOther : "unattributed");
    // ------------------------------------------------------------- clock synchronisation (as every node)
    for (auto &s : seen) {
        const Tx &f = s.tx;
        if (f.round != c->r || !forwarded(f) || f.claim < 0 || f.claim >= NN) continue;
        int k = slotIndexOf(R, f.claim);
        corr.push_back(s.localStart - (c->T0 + R.slots[k].F));
    }
    double Tend = c->T0 + R.length;
    clock.rebase(Tend);
    if (corr.size() >= 3) {
        std::sort(corr.begin(), corr.end());
        double sum = 0;
        for (size_t k = 1; k + 1 < corr.size(); k++) sum += corr[k];
        clock.off -= sum / (corr.size() - 2);
    }
}

}  // namespace incus
