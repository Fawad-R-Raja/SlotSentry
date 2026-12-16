// INCUS+ node: the communication controller as LLFSMs, with membership, clique avoidance and clock
// synchronisation.
//
// Author:      Dr. Fawad Riasat Raja
// Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include "modules.h"

namespace incus {

Define_Module(Node);

static const double SILENT = -1e9;
static const uint32_t CRC_INIT = 0xB704CE;

static uint32_t crcBitStep(uint32_t crc, int bit) {
    crc ^= ((uint32_t)bit) << 23;
    crc <<= 1;
    if (crc & 0x1000000) crc ^= 0x1864CFB;
    return crc & 0xFFFFFF;
}

uint32_t Node::crcOf(const CState &c) const {
    uint32_t v = CRC_INIT;
    for (uint8_t b : c.bytes())
        for (int k = 7; k >= 0; k--) v = crcBitStep(v, (b >> k) & 1);
    return v;
}

bool Node::compromised() const {
    auto *c = Controller::get();
    return c->isAttacker(id) && (c->attack.rfind("A4", 0) == 0 || c->attack == "A5");
}

double Node::localSlotStart(const Slot &s) const { return Controller::get()->T0 + s.F; }

void Node::initialize() {
    id = par("id");
    agreed = 1; failed = 0;          // start-up has completed: the node agrees with the cluster
    wake = new cMessage("wake");
    build();
}

void Node::finish() { cancelAndDelete(wake); wake = nullptr; }

void Node::handleMessage(cMessage *msg) {
    if (msg == wake) runArrangement();
}

void Node::runArrangement() {
    double w = arr->run();
    if (getenv("INCUS_DEBUG_WAKE") && id == 0) fprintf(stderr, "WAKE now=%.3f main=%s send=%s next=%.3f\n", simTime().dbl()*1e6, mMain->stateName().c_str(), mSend->stateName().c_str(), w);
    if (wake->isScheduled()) cancelEvent(wake);
    if (std::isfinite(w)) { SimTime t(w * 1e-6); scheduleAt(t < simTime() ? simTime() : t, wake); }
}

void Node::beginRound() {
    Enter_Method_Silent();
    auto *c = Controller::get();
    cs.round = c->r;
    rxBuf.clear();
    corr.clear();
    roundStarted = true;
    if (getenv("INCUS_DEBUG_MON") && id == 0) fprintf(stderr, "NODE r=%d Camera begins in %s/%s sender=%s/%s sendDone=%.1f sendBits=%.1f chunk=%.1f frozen=%d agreed=%d failed=%d ack=%d\n",
        c->r, mMain->stateName().c_str(), mMain->isSuspended() ? "susp" : "run", mSend->stateName().c_str(), mSend->isSuspended() ? "susp" : "run", sendDone, sendBits, sendChunk, (int)frozen, agreed, failed, ackStage);
    runArrangement();
}

void Node::endRound() {
    Enter_Method_Silent();
    auto *c = Controller::get();
    double Tend = c->T0 + c->round().length;
    // Algorithm 4: discard the largest and the smallest correction terms and average the rest
    clock.rebase(Tend);
    if (corr.size() >= 3) {
        std::sort(corr.begin(), corr.end());
        double s = 0;
        for (size_t k = 1; k + 1 < corr.size(); k++) s += corr[k];
        clock.off -= s / (corr.size() - 2);
    }
}

void Node::deliver(const Tx &tx) {
    Enter_Method_Silent();
    rxBuf.push_back(Rx{tx, clock.local(tx.start)});
    auto *c = Controller::get();
    // a frozen controller still listens; it keeps time from correct frames until it reintegrates
    if (frozen && tx.valid() && tx.round == c->r) {
        int k = slotIndexOf(c->round(), tx.src);
        if (k >= 0) corr.push_back(clock.local(tx.start) - (c->T0 + c->round().slots[k].F));
    }
    if (frozen) runArrangement();
}

void Node::ownResult(const Tx &tx) {
    Enter_Method_Silent();
    if (tx.destroyed || tx.dropped || tx.emi) { conflictPending = true; conflictRound = tx.round; }
}

void Node::freeze() {
    auto *c = Controller::get();
    if (getenv("INCUS_DEBUG_MON")) fprintf(stderr, "NODE r=%d %s freezes\n", c->r, NAMES[id]);
    frozen = true;
    timesFrozen++;
    c->frozenEvents++;
    frozenAtRound = c->r;
    ackStage = -1;
    mReint->restart();
}

// membership point after a receive slot (Algorithm 2 and the acknowledgement cases 1-4)
void Node::membershipPoint() {
    auto *c = Controller::get();
    int o = rxOwner;
    const Tx *f = rxGot ? &rxFrame->tx : nullptr;
    const Slot &s = c->round().slots[slotIndexOf(c->round(), o)];
    if (o == MON) {                               // the monitor's frame is a time source only
        if (f) corr.push_back(rxFrame->localStart - localSlotStart(s));
        return;
    }
    bool consistent = false;
    if (getenv("INCUS_DEBUG")) fprintf(stderr, "r%d node%d slot-owner %d got=%d act=%d ack=%d crcVal=%06x fcrc=%06x buf=%zu\n",
        c->r, id, o, (int)rxGot, (int)rxActivity, ackStage, crcVal, f ? f->crc : 0u, rxBuf.size());
    if (f) {
        if (ackStage == 0) {
            CState c1 = cs; c1.member[id] = 1; c1.member[o] = 1;      // CASE 1
            CState c2 = cs; c2.member[id] = 0; c2.member[o] = 1;      // CASE 2
            if (crcOf(c1) == f->crc) { ackStage = -1; consistent = true; }
            else if (crcOf(c2) == f->crc) { ackStage = 1; succ1 = o; consistent = true; }
        } else if (ackStage == 1) {
            CState c3 = cs; c3.member[id] = 1; c3.member[succ1] = 0; c3.member[o] = 1;   // CASE 3
            CState c4 = cs; c4.member[id] = 0; c4.member[succ1] = 1; c4.member[o] = 1;   // CASE 4
            if (crcOf(c3) == f->crc) {
                ackStage = -1; consistent = true;
                cs.member[succ1] = 0; agreed--; failed++;                // the first successor was faulty
            } else if (crcOf(c4) == f->crc) {
                ackStage = -1; consistent = true;
                cs.member[id] = 0;                                       // own transmission not acknowledged
                if (!compromised()) { cs.member[o] = 1; failed++; frozen = true; }
            }
        } else {
            consistent = (crcVal == f->crc);                             // Algorithm 2, lines 10-12
        }
    }
    if (f && consistent) {
        cs.member[o] = 1; agreed++; accepted++;
        corr.push_back(rxFrame->localStart - localSlotStart(s));
    } else if (f || rxActivity) {
        cs.member[o] = 0; failed++;                                      // Algorithm 2, line 19
    } else {
        cs.member[o] = 0;                                                // silent slot: not a member now
    }
    if (frozen && !compromised()) { frozen = false; freeze(); }
}

void Node::build() {
    auto ctl = []() { return Controller::get(); };
    arr.reset(new llfsm::Arrangement([]() { return simTime().dbl() * 1e6; }));
    mMain = arr->add("INCUS+_MAIN");
    mCrc = arr->add("INCUS+_CRC");
    mSend = arr->add("INCUS+_SENDER");
    mRecv = arr->add("INCUS+_RECEIVER");
    mReint = arr->add("RE_INTEGRATION");

    // ------------------------------------------------------------------------------ INCUS+_CRC (Fig. 5.4)
    {
        auto &M = *mCrc;
        int Initial = M.addState("Initial", [this]() { crcVal = CRC_INIT; crcByte = 0; crcBit = 0; });
        int CState_ = M.addState("CRC_CState", [this]() { crcBit = 0; });
        int NextBit = M.addState("CRC_Cstate_Next_Bit", [this]() {
            crcVal = crcBitStep(crcVal, (crcData[crcByte] >> (7 - crcBit)) & 1);
            crcBit++;
        });
        int NextByte = M.addState("CRC_Cstate_Next_Byte", [this]() { crcByte++; });
        int Done = M.addState("CRC_Done", [this]() { mCrc->suspend(); });         // suspend_self()
        M.addTransition(Initial, []() { return true; }, CState_);
        M.addTransition(CState_, []() { return true; }, NextBit);
        M.addTransition(NextBit, [this]() { return crcBit < 8; }, NextBit);
        M.addTransition(NextBit, []() { return true; }, NextByte);
        M.addTransition(NextByte, [this]() { return crcByte < crcData.size(); }, CState_);
        M.addTransition(NextByte, []() { return true; }, Done);
        M.addTransition(Done, []() { return true; }, Done);
        M.suspend();
    }
    // --------------------------------------------------------------------------- INCUS+_SENDER (Fig. 5.5)
    // bit level: one bit per Clock_Low / Write_Bit / Clock_High; frame level: the whole part as one chunk
    {
        auto &M = *mSend;
        int Initial = M.addState("Initial", [this]() { sendDone = 0; });
        int NextByte = M.addState("Next_Byte", [this, ctl]() {
            double left = sendBits - sendDone;
            sendChunk = ctl()->bitLevel ? 1.0 : left;
            byteBitsLeft = ctl()->bitLevel ? std::min(8.0, left) : 1.0;
        });
        int ClockLow = M.addState("Clock_Low");
        int WriteBit = M.addState("Write_Bit");
        int ClockHigh = M.addState("Clock_High");
        int NextBit = M.addState("Next_Bit", [this]() {
            sendDone += sendChunk; byteBitsLeft -= 1.0;
        });
        int CheckNext = M.addState("Check_Next_Byte");
        int Finished = M.addState("Send_Finished", [this]() { mSend->suspend(); });   // suspend_self()
        M.addTransition(Initial, []() { return true; }, NextByte);
        M.addTransition(NextByte, []() { return true; }, ClockLow);
        M.addTransition(ClockLow, [this]() { return mSend->after(0.5 * sendChunk * BIT); }, WriteBit);
        M.addTransition(WriteBit, []() { return true; }, ClockHigh);
        M.addTransition(ClockHigh, [this]() { return mSend->after(0.5 * sendChunk * BIT); }, NextBit);
        M.addTransition(NextBit, [this]() { return byteBitsLeft > 0.5; }, ClockLow);            // nd->bit < 8
        M.addTransition(NextBit, []() { return true; }, CheckNext);
        M.addTransition(CheckNext, [this]() { return sendDone >= sendBits - 1e-9; }, Finished); // nd->bytes == 0
        M.addTransition(CheckNext, []() { return true; }, NextByte);
        M.addTransition(Finished, []() { return true; }, Finished);
        M.suspend();
    }
    // ------------------------------------------------------------------------- INCUS+_RECEIVER (Fig. 5.2)
    {
        auto &M = *mRecv;
        int Initial = M.addState("Initial");
        int RcvByte = M.addState("RcvByte", [this, ctl]() {
            auto *c = ctl();
            const Slot &s = c->round().slots[slotIndexOf(c->round(), rxOwner)];
            double F = localSlotStart(s);
            rxFrame = nullptr; rxActivity = false;
            for (auto &x : rxBuf) {
                if (x.tx.round != c->r) continue;
                double a0 = x.localStart, a1 = x.localStart + x.tx.lenSent;
                if (a0 < F + s.L + c->RW && a1 > F - c->RW) rxActivity = true;
                if (x.tx.claim == rxOwner && x.tx.valid() && std::fabs(x.localStart - F) <= c->RW && !rxFrame)
                    rxFrame = &x;
            }
            rxGot = rxFrame != nullptr;
        });
        int Finished = M.addState("Read_Finished", [this]() { mRecv->suspend(); });
        M.addTransition(Initial, []() { return true; }, RcvByte);
        M.addTransition(RcvByte, []() { return true; }, Finished);
        M.addTransition(Finished, []() { return true; }, Finished);
        M.suspend();
    }
    // ----------------------------------------------------------------- INCUS+_MAIN (Fig. 5.3 and Fig. 5.2)
    {
        auto &M = *mMain;
        int Initial = M.addState("Initial", nullptr, nullptr, [this, ctl]() {
            slotCounter = resumeSlot >= 0 ? resumeSlot : 0;    // slot zero, or the slot after an integration frame
            mainRound = ctl()->r; resumeSlot = -1; roundStarted = false;
        });
        int ChkSlot = M.addState("Chk_Slot_Pos");
        int Clique = M.addState("Clique_Avoidance");
        int CrcS = M.addState("CRC_Cstate_S", [this]() {
            agreed = 0; failed = 0;                 // Algorithm 3: agrees with the majority, reset counters
            cs.member[id] = 1; agreed = 1;          // Algorithm 1: own flag TRUE, agreedSlotCounter = 1
            crcData = cs.bytes(); mCrc->restart();  // restart_at(machine_id + NODE_CRC)
        });
        int WaitCrcS = M.addState("Wait_CRC_Cstate_S_F");
        int WaitSend = M.addState("Wait_to_Send", [this, ctl]() {
            auto *c = ctl();
            const Round &R = c->round();
            int k = slotIndexOf(R, id);
            silentThisSlot = false;
            plannedStart = clock.real(localSlotStart(R.slots[k])) + uniform(-c->jitter, c->jitter);
            if (!compromised() && c->transP > 0 && uniform(0, 1) < c->transP)
                plannedStart += (uniform(0, 1) < 0.5 ? -1 : 1) * uniform(1.3, 3.0);   // transient timing fault
            if (compromised() && c->attack.rfind("A4", 0) == 0) {
                double sh = c->attackerShift(k);
                if (sh <= SILENT / 2) silentThisSlot = true; else plannedStart += sh;
            }
        });
        int SendData = M.addState("Send_Data", [this, ctl]() {
            auto *c = ctl();
            const Round &R = c->round();
            int k = slotIndexOf(R, id);
            double L = R.slots[k].L;
            if (compromised() && c->attack == "A5" && (c->atkRound < 0 || c->r % 3 == c->atkRound)) L = c->atkL;
            curTx = Tx();
            curTx.src = id; curTx.claim = id; curTx.round = c->r; curTx.start = simTime().dbl() * 1e6;
            curTx.lenSent = L; curTx.branch = BRANCH[id]; curTx.cs = cs; curTx.crc = crcVal;
            curTx.flag = conflictPending; curTx.flagRound = conflictRound; curTx.iframe = (c->r % 3 == 0);
            curTx.attacker = compromised();
            conflictPending = false;
            bool trunc = false;
            txStarted = c->guardian[id]->gate(curTx.start, localSlotStart(R.slots[k]), R.slots[k].L, curTx.lenSent, trunc);
            curTx.trunc = trunc;
            if (txStarted) c->medium->transmit(curTx);
            sendBits = (L - CRC_BITS) / BIT; mSend->restart();
        });
        int WaitSendData = M.addState("Wait_Send_Data_F");
        int SendCrc = M.addState("Send_CRC", [this]() { sendBits = CRC_BITS; mSend->restart(); });
        int WaitSendCrc = M.addState("Wait_Send_CRC_F", nullptr, nullptr, [this]() {
            if (txStarted) { ackStage = 0; succ1 = -1; }
        });
        int Finished = M.addState("Finished_Transmission", [this]() { slotCounter++; });
        int WaitRcv = M.addState("Wait_Rcv", [this, ctl]() {
            auto *c = ctl();
            const Slot &s = c->round().slots[slotCounter];
            rxOwner = s.owner;
            rxClose = clock.real(localSlotStart(s) + s.L + 1.5);   // before the round bookkeeping at the gap middle
        });
        int RcvData = M.addState("RcvData", [this]() { mRecv->restart(); });
        int WaitRcvData = M.addState("Wait_RcvData_F");
        int RcvCrc = M.addState("RcvCRC", [this]() {
            needCrc = rxGot && rxOwner < NN && ackStage < 0;
            if (needCrc) {
                CState t = cs; t.member[rxOwner] = 1;   // Algorithm 2, line 2: sender's flag TRUE first
                crcData = t.bytes(); mCrc->restart();
            }
        });
        int WaitRcvCrc = M.addState("Wait_RcvCRC_F");
        int FRcvp = M.addState("F_Rcvp", [this]() { membershipPoint(); slotCounter++; });
        int Freeze = M.addState("Freeze", [this]() { if (!frozen) freeze(); mMain->suspend(); });

        M.addTransition(Initial, [this]() { return resumeSlot >= 0 || roundStarted; }, ChkSlot);
        // the MEDL position follows time: a new round has begun while this machine was busy (e.g. a frame
        // that ran past the end of its round) -> start the new round's slot list
        M.addTransition(ChkSlot, [this, ctl]() { return mainRound != ctl()->r; }, Initial);
        M.addTransition(ChkSlot, [this, ctl]() { return slotCounter >= (int)ctl()->round().slots.size(); }, Initial);
        M.addTransition(ChkSlot, [this, ctl]() {        // integrating: listen for the rest of this round
            return ctl()->round().slots[slotCounter].owner == id && integrateRound == ctl()->r; }, Finished);
        M.addTransition(ChkSlot, [this, ctl]() { return ctl()->round().slots[slotCounter].owner == id; }, Clique);
        M.addTransition(ChkSlot, []() { return true; }, WaitRcv);
        M.addTransition(Clique, [this]() { return agreed > failed || compromised(); }, CrcS);
        M.addTransition(Clique, []() { return true; }, Freeze);
        M.addTransition(CrcS, [this]() { return mCrc->isRunning(); }, WaitCrcS);
        M.addTransition(WaitCrcS, [this]() { return mCrc->isSuspended(); }, WaitSend);
        M.addTransition(WaitSend, [this]() { return silentThisSlot; }, Finished);
        M.addTransition(WaitSend, [this]() { return plannedStart < simTime().dbl() * 1e6 - 1e-3; }, Finished);   // slot already missed
        M.addTransition(WaitSend, [this]() { return mMain->at(plannedStart); }, SendData);
        M.addTransition(SendData, [this]() { return mSend->isRunning(); }, WaitSendData);
        M.addTransition(WaitSendData, [this]() { return mSend->isSuspended(); }, SendCrc);
        M.addTransition(SendCrc, [this]() { return mSend->isRunning(); }, WaitSendCrc);
        M.addTransition(WaitSendCrc, [this]() { return mSend->isSuspended(); }, Finished);
        M.addTransition(Finished, []() { return true; }, ChkSlot);
        M.addTransition(WaitRcv, [this]() { return mMain->at(rxClose); }, RcvData);
        M.addTransition(RcvData, [this]() { return mRecv->isRunning(); }, WaitRcvData);
        M.addTransition(WaitRcvData, [this]() { return mRecv->isSuspended(); }, RcvCrc);
        M.addTransition(RcvCrc, [this]() { return !needCrc; }, FRcvp);
        M.addTransition(RcvCrc, [this]() { return mCrc->isRunning(); }, WaitRcvCrc);
        M.addTransition(WaitRcvCrc, [this]() { return mCrc->isSuspended(); }, FRcvp);
        M.addTransition(FRcvp, [this]() { return frozen; }, Freeze);
        M.addTransition(FRcvp, []() { return true; }, ChkSlot);
        M.addTransition(Freeze, []() { return true; }, Freeze);
    }
    // ----------------------------------------------------------------------- RE_INTEGRATION (Fig. 5.6)
    // A frozen controller restarts in a healthy state, waits for the next cluster cycle, listens for an
    // initialisation frame (first round of the cycle), adopts its CState and restarts INCUS+_MAIN; it sends
    // again from the next round (Sec. 4.3.2.2 and the TTP integration rule it follows).
    {
        auto &M = *mReint;
        int Initial = M.addState("Initial", [this]() { mMain->suspend(); integrated = false; });
        int WaitCycle = M.addState("Wait_Cycle_Start");
        int Listen = M.addState("Listen_Frame");
        int ChkFType = M.addState("ChkFType");
        int IFrm = M.addState("IFrm", [this, ctl]() {
            auto *c = ctl();
            const Tx &f = iframe->tx;
            cs = f.cs; cs.member[f.src] = 1; cs.member[id] = 0; cs.round = c->r;
            // integration also takes the time from the initialisation frame: its start is the sender's slot start
            {
                int k = slotIndexOf(c->round(), f.src);
                double err = iframe->localStart - (c->T0 + c->round().slots[k].F);
                clock.rebase(simTime().dbl() * 1e6);
                clock.off -= err;
            }
            agreed = 1; failed = 0; ackStage = -1;
            if (getenv("INCUS_DEBUG_MON")) fprintf(stderr, "NODE r=%d %s integrates\n", c->r, NAMES[id]);
            frozen = false; integrated = true; integrateRound = c->r;
            resumeSlot = slotIndexOf(c->round(), f.src) + 1;
        });
        int StartMain = M.addState("StartMAIN", [this]() {
            slotCounter = resumeSlot; mMain->restart(); mReint->suspend();
        });
        M.addTransition(Initial, []() { return true; }, WaitCycle);
        M.addTransition(WaitCycle, [this, ctl]() {
            return ctl()->r > frozenAtRound && ctl()->r % 3 == 0;
        }, Listen);
        M.addTransition(Listen, [this, ctl]() {
            auto *c = ctl();
            iframe = nullptr;
            for (auto &x : rxBuf)
                if (x.tx.round == c->r && x.tx.iframe && x.tx.valid() && x.tx.src < NN && x.tx.src != id) { iframe = &x; break; }
            return iframe != nullptr;
        }, ChkFType);
        M.addTransition(ChkFType, []() { return true; }, IFrm);
        M.addTransition(IFrm, []() { return true; }, StartMain);
        M.addTransition(StartMain, []() { return true; }, StartMain);
        M.suspend();
    }
}

}  // namespace incus
