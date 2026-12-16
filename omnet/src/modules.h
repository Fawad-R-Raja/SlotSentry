// Declarations of the model's modules: controller, medium, guardian, node and monitor.
//
// Author:      Dr. Fawad Riasat Raja
// Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia

#ifndef INCUSPLUS_MODULES_H
#define INCUSPLUS_MODULES_H

#include <deque>
#include <map>
#include <memory>
#include <set>
#include "incus.h"
#include "llfsm.h"

namespace incus {

class Medium;
class Guardian;
class Node;
class Monitor;

// a local clock: reading = t + off + rate * (t - tref)  (all in us)
struct Clock {
    double off = 0, rate = 0, tref = 0;
    double local(double t) const { return t + off + rate * (t - tref); }
    double real(double L) const { return (L - off + rate * tref) / (1.0 + rate); }
    double offsetAt(double t) const { return off + rate * (t - tref); }
    void rebase(double t) { off = offsetAt(t); tref = t; }
};

class Controller : public cSimpleModule {
  public:
    // parameters
    std::string topology, attack;
    int attacker = -1, victim = -1, atkStart = 6, atkRound = -1, rounds = 60;
    double atkL = 0;
    bool bitLevel = false;
    double ifg, alpha, beta, GE, RW, Pi, eps, rho, piNG, jitter;
    double pf, tsOutP, tsOutUs, monMissP, emiP, transP;
    int Kev, W, S, kg, m;
    bool timingOnTruncated = true;
    bool freezeSilenceEvidence = false;  // true: predicted silence of a frozen node is D8 evidence (never a fault)
    std::vector<Round> medl;

    // run state
    int r = 0;
    double T0 = 0;
    double D = 0;                       // covert shift of the compromised node's guardian (A4 family)
    int atkSilentRun = 0;
    // results
    int firstCollision = -1, legitOverlaps = 0, alarmRound = -1;
    std::string alarmKind, alarmRule, alarmWho;
    double maxPrecision = 0;
    long frozenEvents = 0, framesAccepted = 0, guardianRejects = 0;
    double atkMaxShift = 0;
    double clusterOffset() const;

    Medium *medium = nullptr;
    Node *node[NN] = {};
    Guardian *guardian[NN] = {};
    Monitor *monitor = nullptr;

    static Controller *get() { return instance; }
    double nowUs() const { return simTime().dbl() * 1e6; }
    const Round &round() const { return medl[r % 3]; }
    bool attackActive() const { return !attack.empty() && attack != "none" && r >= atkStart; }
    bool isAttacker(int n) const { return attackActive() && n == attacker; }
    void collision(const Tx &a, const Tx &b);
    void alarm(const std::string &kind, const std::string &rule, const std::string &who);
    // A4 family: the shift (us) the compromised node applies this round, or < -1e8 for silent
    double attackerShift(int slotK);

  protected:
    void initialize(int stage) override;
    int numInitStages() const override { return 2; }
    void handleMessage(cMessage *msg) override;
    void finish() override;

  private:
    static Controller *instance;
    cMessage *startMsg = nullptr, *endMsg = nullptr;
    void startRound();
    void endRound();
    void foreignDevice();
};

class Medium : public cSimpleModule {
  public:
    void transmit(const Tx &tx);                 // schedules the transmission at tx.start (real time, us)
    void addBurst(double b0, double len) { bursts.push_back({b0, b0 + len}); }
    void newRound() { bursts.clear(); }
    long nextId() { return ++idc; }

  protected:
    void initialize() override;
    void handleMessage(cMessage *msg) override;

  private:
    long idc = 0;
    std::map<long, Tx> txs;                       // registered transmissions (kept for a few rounds)
    std::vector<std::pair<double, double>> bursts;
    void endOf(long id);
};

class Guardian : public cSimpleModule {
  public:
    Clock clock;
    int owner = 0;
    // returns false if the start is blocked; otherwise sets the length the guardian lets through
    bool gate(double startReal, double nominalLocalStart, double slotLen, double &lenSent, bool &trunc);
    void resync(double candidateOffsetAtTend, double Tend);

  protected:
    void initialize() override;
};

class Node : public cSimpleModule, public Listener {
  public:
    int id = 0;
    Clock clock;
    CState cs;
    bool frozen = false;
    int agreed = 0, failed = 0;
    bool conflictPending = false; int conflictRound = -1;
    void beginRound();
    void endRound();                              // clock synchronisation (Algorithm 4)
    void deliver(const Tx &tx) override;          // from the medium: a frame (any status) ended
    void ownResult(const Tx &tx);                 // the medium's verdict on this node's own frame
    double fta = 0; bool ftaValid = false;
    long accepted = 0, timesFrozen = 0;

  protected:
    void initialize() override;
    void handleMessage(cMessage *msg) override;
    void finish() override;

  private:
    struct Rx { Tx tx; double localStart; };
    std::vector<Rx> rxBuf;                        // frames heard this round
    std::vector<double> corr;                     // clock correction terms this round
    std::unique_ptr<llfsm::Arrangement> arr;
    llfsm::Machine *mMain = nullptr, *mCrc = nullptr, *mSend = nullptr, *mRecv = nullptr, *mReint = nullptr;
    cMessage *wake = nullptr;
    bool roundStarted = false;
    int slotCounter = 0;
    // CRC machine data
    std::vector<uint8_t> crcData; size_t crcByte = 0; int crcBit = 0; uint32_t crcVal = 0;
    // sender machine data
    double sendBits = 0, sendChunk = 0, sendDone = 0; bool sendCrcPart = false;
    bool txStarted = false; Tx curTx; double plannedStart = 0; bool silentThisSlot = false;
    // receiver data
    int rxOwner = -1; const Rx *rxFrame = nullptr; bool rxActivity = false; bool rxGot = false;
    // acknowledgement state (Sec. 4.3.2.1): -1 none, 0 waiting for first successor, 1 for the second
    int ackStage = -1; int succ1 = -1; uint32_t lastRemoteCrc = 0;
    // reintegration
    int64_t frozenAtRound = -1; bool integrated = false; int64_t integrateRound = -1;
    int resumeSlot = -1; const Rx *iframe = nullptr;
    int64_t mainRound = -1;
    double byteBitsLeft = 0, rxClose = 0; bool needCrc = false;
    bool compromised() const;
    void build();
    void runArrangement();
    double localSlotStart(const Slot &s) const;
    uint32_t crcOf(const CState &c) const;
    void freeze();
    void membershipPoint();
};

class Monitor : public cSimpleModule, public Listener {
  public:
    Clock clock;
    void beginRound();
    void endRound();
    void deliver(const Tx &tx) override;
    void ownResult(const Tx &tx);

  protected:
    void initialize() override;
    void handleMessage(cMessage *msg) override;

  private:
    struct Seen { Tx tx; double e; double localStart; };
    std::vector<Seen> seen;
    bool ownCollided = false; std::string ownOther; double ownStart = 0, ownEnd = 0;
    // state of Algorithms 1 and 2
    std::map<int, std::vector<std::pair<int, std::string>>> E;   // evidence items (round, rule) per node
    std::map<int, std::vector<int>> G;                             // garbled rounds per slot
    std::map<int, std::deque<double>> H;                           // offset history per node
    int Sil[NN] = {};
    // the monitor's shadow of every controller's membership state, built from what it observes
    struct Shadow {
        bool frozen = false; uint8_t cs[NN] = {1, 1, 1, 1};
        int agreed = 1, failed = 0, ack = -1, succ1 = -1, frozenAt = -1, integ = -1;
        bool certain = false;          // frozen by acknowledgement case 4 (the successors' CStates showed it)
        bool unexcused = false;        // frozen after a silence that followed an invalid or missing frame
        bool bySilence = false;        // frozen by clique avoidance after its own empty slot (caused by itself)
        bool lastOk = true, missedAfterOk = false;
        bool nothing = false;          // passed clique avoidance in its last slot but put nothing on the bus
    };
    Shadow sh[NN];
    std::set<const Tx *> notOwn;      // frames that claim an owner the monitor knows must be silent (D9)
    int monReturn(int n) const;
    bool expectSilent(int n, bool *certain) const;
    void shadowRound();
  public:
    bool silenceSafe(int n, int silentRun) const;   // A4x: would a silent slot of n raise no alarm?
    std::vector<double> corr;
    cMessage *txMsg = nullptr;
    bool timingItem(int n) const;
    void addEvidence(int n, const std::string &rule);
    void collisionItem(int slotOwner, int rr);
    std::string suspect() const;
};

}  // namespace incus

#endif
