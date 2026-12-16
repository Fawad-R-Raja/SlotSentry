// Schedule (MEDL), controller state (CState) and CRC shared by all modules.
//
// Author:      Dr. Fawad Riasat Raja
// Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia

#include "incus.h"

namespace incus {

const char *NAMES[6] = {"Camera", "SFN1", "SFN2", "VCN", "MON", "FOREIGN"};
const char *BRANCH[6] = {"b1", "b2", "b2", "b3", "b0", "bx"};

// payload bits per round (I, B and P frame rounds of the camera); Raja et al. (2022)
static const int PAYLOAD[NN][3] = {{75032, 4400, 20392}, {8, 8, 8}, {8, 8, 8}, {0, 0, 0}};

std::vector<Round> buildMedl(double ifg) {
    std::vector<Round> rounds;
    for (int j = 0; j < 3; j++) {
        Round R;
        double t = 0;
        for (int n = 0; n <= MON; n++) {
            int bits;
            if (n == MON) bits = CTRL + MODE_FIELD + TAG * 2 * NN;      // monitor: mode field and 2N tags
            else bits = CTRL + PAYLOAD[n][j] + (n == 3 ? TAG : 0);      // VCN carries the request tag
            R.slots.push_back(Slot{n, t, bits * BIT});
            t += bits * BIT + ifg;
        }
        R.length = t;
        rounds.push_back(R);
    }
    return rounds;
}

int slotIndexOf(const Round &R, int owner) {
    for (size_t k = 0; k < R.slots.size(); k++)
        if (R.slots[k].owner == owner) return (int)k;
    return -1;
}

std::vector<uint8_t> CState::bytes() const {
    std::vector<uint8_t> b;
    for (int k = 0; k < 8; k++) b.push_back((uint8_t)((round >> (8 * k)) & 0xff));
    b.push_back(mode);
    for (int n = 0; n < NN; n++) b.push_back(member[n]);
    return b;
}

uint32_t crc24Byte(uint32_t crc, uint8_t byte) {
    crc ^= ((uint32_t)byte) << 16;
    for (int bit = 0; bit < 8; bit++) {
        crc <<= 1;
        if (crc & 0x1000000) crc ^= 0x1864CFB;
    }
    return crc & 0xFFFFFF;
}

}  // namespace incus
