// Common types: schedule, controller state, CRC and transmissions.
//
// Author:      Dr. Fawad Riasat Raja
// Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia

#ifndef INCUSPLUS_INCUS_H
#define INCUSPLUS_INCUS_H

#include <omnetpp.h>
#include <cstdint>
#include <string>
#include <vector>

using namespace omnetpp;

namespace incus {

constexpr int NN = 4;                // member nodes: Camera, SFN1, SFN2, VCN
constexpr int MON = 4;               // the monitor's slot owner index
constexpr int FOREIGN = 5;
extern const char *NAMES[6];
extern const char *BRANCH[6];

// case study (Raja et al. 2022): payload bits per node and round, 28 control bits, 1 Mbit/s
constexpr int CTRL = 28, TAG = 32, MODE_FIELD = 8;
constexpr double BIT = 1.0;          // us per bit
constexpr int CRC_BITS = 24;

struct Slot { int owner; double F; double L; };            // nominal frame start from the round start, length (us)
struct Round { std::vector<Slot> slots; double length; };
std::vector<Round> buildMedl(double ifg);
int slotIndexOf(const Round &R, int owner);

// controller state: CRC'd implicitly with every frame (implicit acknowledgement, thesis Sec. 4.3.2.1)
struct CState {
    int64_t round = 0;               // global round number
    uint8_t mode = 0;
    uint8_t member[NN] = {1, 1, 1, 1};
    std::vector<uint8_t> bytes() const;
};

uint32_t crc24Byte(uint32_t crc, uint8_t byte);           // one byte, bit by bit (CRC-24, poly 0x864CFB)

struct Tx {
    long id = 0;
    int src = -1, claim = -1;        // physical sender, sender claimed in the header
    int round = 0;                   // global round of the transmission
    double start = 0, end = 0;       // real time (us)
    double lenSent = 0;
    bool trunc = false, noise = false, emi = false, garbage = false;
    bool destroyed = false, dropped = false;   // bus collision / not forwarded by the star coupler
    std::string branch;
    bool flag = false; int flagRound = -1;     // transmit-conflict flag for the sender's earlier frame
    bool iframe = false;             // carries the CState explicitly (initialisation frame, first round of a cycle)
    CState cs;                       // CState the CRC was computed over (receivers recompute it)
    uint32_t crc = 0;
    bool attacker = false;           // sent by the compromised node or the foreign device
    bool valid() const { return !trunc && !noise && !garbage && !destroyed && !dropped && !emi; }
};

class Listener {
  public:
    virtual ~Listener() {}
    virtual void deliver(const Tx &tx) = 0;    // called at the end of a transmission
};

}  // namespace incus

#endif
