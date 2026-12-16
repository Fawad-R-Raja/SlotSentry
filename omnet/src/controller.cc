// Experiment controller (rounds, clocks, foreign device, results), the medium (bus or star) and the
// node-synchronised bus guardian.
//
// Author:      Dr. Fawad Riasat Raja
// Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia

#include <algorithm>
#include <cmath>
#include <fstream>
#include <cstdio>
#include <cstdlib>
#include "modules.h"

namespace incus {

Define_Module(Controller);
Define_Module(Medium);
Define_Module(Guardian);

Controller *Controller::instance = nullptr;
static const double SILENT = -1e9;

// ------------------------------------------------------------------------------------------- Controller
void Controller::initialize(int stage) {
    if (stage == 0) {
        instance = this;
        topology = par("topology").stdstringValue();
        attack = par("attack").stdstringValue();
        attacker = par("attacker"); victim = par("victim");
        atkStart = par("atkStart"); atkRound = par("atkRound"); atkL = par("atkL");
        rounds = par("rounds"); bitLevel = par("bitLevel");
        ifg = par("ifg"); alpha = par("alpha"); beta = par("beta"); GE = par("GE"); RW = par("RW");
        Pi = par("Pi"); eps = par("eps"); rho = par("rho"); piNG = par("piNG"); jitter = par("jitter");
        pf = par("pf"); tsOutP = par("tsOutP"); tsOutUs = par("tsOutUs"); monMissP = par("monMissP");
        emiP = par("emiP"); transP = par("transP");
        Kev = par("Kev"); W = par("W"); S = par("S"); kg = par("kg"); m = par("m");
        timingOnTruncated = par("timingOnTruncated");
        freezeSilenceEvidence = par("freezeSilenceEvidence");
        medl = buildMedl(ifg);
        return;
    }
    medium = check_and_cast<Medium *>(getParentModule()->getSubmodule("medium"));
    monitor = check_and_cast<Monitor *>(getParentModule()->getSubmodule("monitor"));
    for (int n = 0; n < NN; n++) {
        node[n] = check_and_cast<Node *>(getParentModule()->getSubmodule("node", n));
        guardian[n] = check_and_cast<Guardian *>(getParentModule()->getSubmodule("guardian", n));
        node[n]->clock.off = uniform(-0.2, 0.2);
        guardian[n]->clock.off = node[n]->clock.off;
        guardian[n]->owner = n;
    }
    monitor->clock.off = uniform(-0.2, 0.2);
    T0 = 10.0;
    startMsg = new cMessage("startRound");
    endMsg = new cMessage("endRound");
    scheduleAt(SimTime((T0 - ifg / 2) * 1e-6), startMsg);
}

void Controller::handleMessage(cMessage *msg) {
    if (msg == startMsg) startRound();
    else if (msg == endMsg) endRound();
}

void Controller::startRound() {
    const Round &R = round();
    medium->newRound();
    auto redraw = [&](Clock &c) { c.rebase(T0); c.rate = uniform(-rho, rho); };
    for (int n = 0; n < NN; n++) { redraw(node[n]->clock); redraw(guardian[n]->clock); }
    redraw(monitor->clock);
    if (emiP > 0 && uniform(0, 1) < emiP) medium->addBurst(T0 + uniform(0, R.length), uniform(50, 500));
    foreignDevice();
    monitor->beginRound();
    for (int n = 0; n < NN; n++) node[n]->beginRound();
    // round-boundary bookkeeping happens in the middle of the closing inter-frame gap, so that a node whose
    // clock runs slightly ahead already knows the new round when its first slot opens
    scheduleAt(SimTime((T0 + R.length - ifg / 2 - clusterOffset()) * 1e-6), endMsg);
}

// how far the cluster's time (the median clock of the integrated controllers and the monitor) runs ahead of
// real time; the round bookkeeping follows cluster time, so that the slot that opens a round is never reached
// before its round has begun, however far the common clock wanders from real time
double Controller::clusterOffset() const {
    std::vector<double> v;
    double now = simTime().dbl() * 1e6;
    for (int n = 0; n < NN; n++)
        if (!node[n]->frozen) v.push_back(node[n]->clock.offsetAt(now));
    v.push_back(monitor->clock.offsetAt(now));
    std::sort(v.begin(), v.end());
    return v[v.size() / 2];
}

void Controller::foreignDevice() {
    if (!attackActive() || !(attack == "A1" || attack == "A2" || attack == "A3")) return;
    const Round &R = round();
    int k = slotIndexOf(R, victim);
    if (k < 0) return;
    Tx tx;
    tx.src = FOREIGN; tx.claim = victim; tx.round = r; tx.attacker = true; tx.branch = BRANCH[FOREIGN];
    // the device listens to the bus and keeps bus time (taken as the monitor's synchronised clock)
    if (attack == "A1") {
        tx.start = monitor->clock.real(T0) + uniform(0, R.length - ifg - 36.0);
        tx.lenSent = 36.0;
    } else {
        tx.start = monitor->clock.real(T0 + R.slots[k].F) - 0.5;   // spoof starts 0.5 us early
        tx.lenSent = R.slots[k].L;
        tx.garbage = (attack == "A3");
    }
    tx.end = tx.start + tx.lenSent;
    // the strongest device: it learnt the agreed CState by listening and computes a matching CRC
    int ref = (victim == 0) ? 1 : 0;
    tx.cs = node[ref]->cs; tx.cs.round = r; tx.cs.member[victim] = 1;
    uint32_t c = 0xB704CE;
    for (uint8_t b : tx.cs.bytes()) c = crc24Byte(c, b);
    tx.crc = c;
    tx.iframe = (r % 3 == 0);
    medium->transmit(tx);
}

double Controller::attackerShift(int k) {
    const Round &R = round();
    const Slot &s = R.slots[k];
    const Slot &nx = R.slots[(k + 1) % R.slots.size()];
    double gap = nx.F - s.F - s.L;
    bool canStrike = D > gap - 0.05;
    double shift = D;
    if (attack == "A4") shift = D;
    else if (attack == "A4s") shift = canStrike ? D : SILENT;
    else if (attack == "A4m") {
        if (canStrike) shift = D;
        else if (D <= alpha - 0.15) shift = 0.0;
        else if (D <= Pi + eps - 0.35) shift = D;
        else shift = (atkSilentRun + 1 < S) ? SILENT : D;
    } else if (attack == "A4x") {
        double dmax = D + beta - 0.15;
        double dmin = std::max(0.0, D - alpha + 0.15);
        if (dmax > gap - 0.2) shift = dmax;
        else if (dmin <= Pi + eps - 0.3) shift = dmin;
        else shift = monitor->silenceSafe(attacker, atkSilentRun) ? SILENT : dmin;   // knows the monitor's rules
    }
    if (shift <= SILENT / 2) atkSilentRun++;
    else { atkSilentRun = 0; atkMaxShift = std::max(atkMaxShift, shift); }
    return shift;
}

void Controller::endRound() {
    const Round &R = round();
    double Tend = T0 + R.length;
    monitor->endRound();
    for (int n = 0; n < NN; n++) node[n]->endRound();
    // guardian resynchronisation from its own node's periodic signal; a compromised node delays it (A4 family)
    for (int n = 0; n < NN; n++) {
        double cand = node[n]->clock.offsetAt(Tend);
        double expect = guardian[n]->clock.offsetAt(Tend);
        if (attackActive() && n == attacker && attack.rfind("A4", 0) == 0) {
            double delta = piNG - 2.0 * rho * R.length;
            if (delta > 0 && std::fabs(cand - (D + delta) - expect) <= piNG) D += delta;
            if (getenv("INCUS_DEBUG_D")) fprintf(stderr, "D r=%d len=%.3f delta=%.6f D=%.6f\n", r, R.length, delta, D);
            cand -= D;
        }
        if (std::fabs(cand - expect) <= piNG) guardian[n]->resync(cand, Tend);
        else { guardianRejects++; guardian[n]->resync(expect, Tend); }
    }
    // precision among correct, integrated clocks and the monitor
    std::vector<double> offs;
    for (int n = 0; n < NN; n++)
        if (!(attackActive() && n == attacker) && !node[n]->frozen) offs.push_back(node[n]->clock.offsetAt(Tend));
    offs.push_back(monitor->clock.offsetAt(Tend));
    if (offs.size() > 1)
        maxPrecision = std::max(maxPrecision, *std::max_element(offs.begin(), offs.end()) -
                                                  *std::min_element(offs.begin(), offs.end()));
    r++;
    T0 = Tend;
    if (r < rounds) startRound();
    else endSimulation();
}

void Controller::collision(const Tx &a, const Tx &b) {
    if (firstCollision < 0) firstCollision = std::min(a.round, b.round);
    bool legitA = !a.attacker && a.src != FOREIGN, legitB = !b.attacker && b.src != FOREIGN;
    if (legitA && legitB) legitOverlaps++;
}

void Controller::alarm(const std::string &kind, const std::string &rule, const std::string &who) {
    if (alarmRound >= 0) return;
    alarmRound = r; alarmKind = kind; alarmRule = rule; alarmWho = who;
}

void Controller::finish() {
    std::string path = par("csv").stdstringValue();
    bool exists = std::ifstream(path).good();
    std::ofstream out(path, std::ios::app);
    if (!exists)
        out << "label,attack,topology,attacker,victim,seed,rounds,bit_level,alarm_round,alarm_kind,alarm_rule,"
               "alarm_who,first_collision,legit_overlaps,max_precision_us,frozen_events,guardian_rejects,"
               "atk_max_shift_us,frames_accepted\n";
    long ringlets = 0;
    for (int n = 0; n < NN; n++) ringlets += node[n]->accepted;   // frames accepted by member nodes
    out << par("label").stdstringValue() << ',' << attack << ',' << topology << ','
        << (attacker >= 0 ? NAMES[attacker] : "") << ',' << (victim >= 0 ? NAMES[victim] : "") << ','
        << getEnvir()->getConfigEx()->getVariable("repetition") << ',' << r << ',' << (bitLevel ? 1 : 0) << ','
        << alarmRound << ',' << alarmKind << ',' << alarmRule << ',' << alarmWho << ',' << firstCollision << ','
        << legitOverlaps << ',' << maxPrecision << ',' << frozenEvents << ',' << guardianRejects << ','
        << atkMaxShift << ',' << ringlets << '\n';
}

// ----------------------------------------------------------------------------------------------- Medium
void Medium::initialize() {}

void Medium::transmit(const Tx &t) {
    Enter_Method_Silent();
    Tx tx = t;
    tx.id = nextId();
    tx.end = tx.start + tx.lenSent;
    auto *c = Controller::get();
    if (!tx.garbage && c->pf > 0 && uniform(0, 1) < c->pf) tx.noise = true;
    txs[tx.id] = tx;
    cMessage *msg = new cMessage("txEnd", 1);
    msg->setContextPointer((void *)tx.id);
    double now = simTime().dbl() * 1e6;
    SimTime te(std::max(tx.end, now) * 1e-6);
    scheduleAt(te < simTime() ? simTime() : te, msg);
}

void Medium::handleMessage(cMessage *msg) {
    long id = (long)msg->getContextPointer();
    delete msg;
    endOf(id);
}

void Medium::endOf(long id) {
    auto *c = Controller::get();
    Tx &tx = txs[id];
    for (auto &kv : txs) {
        Tx &o = kv.second;
        if (o.id == tx.id || !(o.start < tx.end && tx.start < o.end)) continue;
        bool reportHere = o.end > tx.end || (o.end == tx.end && o.id > tx.id);   // each pair once
        if (c->topology == "bus") {
            tx.destroyed = o.destroyed = true;
        } else {
            if (o.start < tx.start || (o.start == tx.start && o.id < tx.id)) tx.dropped = true;
            else o.dropped = true;
        }
        if (reportHere) c->collision(tx, o);
    }
    for (auto &b : bursts)
        if (b.first < tx.end && tx.start < b.second) tx.emi = true;
    // the sender learns the fate of its frame (bit monitoring / coupler feedback)
    if (tx.src >= 0 && tx.src < NN) c->node[tx.src]->ownResult(tx);
    if (tx.src == MON) c->monitor->ownResult(tx);
    // receivers: nodes get what the channel or coupler forwarded; the monitor (in the coupler on a star)
    // also sees frames that were not forwarded
    for (int n = 0; n < NN; n++)
        if (n != tx.src && !(c->topology == "star" && tx.dropped)) c->node[n]->deliver(tx);
    if (tx.src != MON && !(c->monMissP > 0 && uniform(0, 1) < c->monMissP)) c->monitor->deliver(tx);
    // forget transmissions that can no longer overlap anything
    double now = simTime().dbl() * 1e6;
    for (auto it = txs.begin(); it != txs.end();)
        if (it->second.end < now - 100000.0) it = txs.erase(it); else ++it;
}

// --------------------------------------------------------------------------------------------- Guardian
void Guardian::initialize() {}

bool Guardian::gate(double startReal, double nominalLocalStart, double slotLen, double &lenSent, bool &trunc) {
    auto *c = Controller::get();
    double g = clock.local(startReal) - nominalLocalStart;     // the start as the guardian's clock sees it
    trunc = false;
    if (getenv("INCUS_DEBUG_GATE") && owner == 0) fprintf(stderr, "GATE r=%d g=%.3f nodeoff=%.3f guardoff=%.3f\n", c->r, g, c->node[0]->clock.offsetAt(startReal), clock.offsetAt(startReal));
    if (g < -c->alpha || g > c->beta) return false;          // window opens GS early, blocks after GB
    if (g + lenSent > slotLen + c->GE) { lenSent = slotLen + c->GE - g; trunc = true; }
    return true;
}

void Guardian::resync(double offsetAtTend, double Tend) {
    clock.rebase(Tend);
    clock.off = offsetAtTend;
}

}  // namespace incus
