// Network description: the INCUS+ case-study cluster with the SlotSentry monitor, and the model's
// parameters.
//
// Author:      Dr. Fawad Riasat Raja
// Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia

package incusplus;

simple Controller
{
    parameters:
        string topology = default("bus");          // "bus" (replicated bus) or "star" (redundant active star)
        string attack = default("none");           // none, A1, A2, A3, A4, A4s, A4m, A4x, A5
        int attacker = default(-1);                // compromised node (A4 family, A5): 0 Camera .. 3 VCN
        int victim = default(-1);                  // victim slot of a foreign-device attack (A1-A3)
        int atkStart = default(6);
        int atkRound = default(-1);                // A5: round of the cycle in which the wrong length is sent
        double atkL = default(0);                  // A5: length sent (us)
        int rounds = default(60);
        bool bitLevel = default(false);            // INCUS+_SENDER one bit per clock step
        double ifg = default(4.0);
        double alpha = default(1.0);               // guardian early tolerance Ft_S - GS (us)
        double beta = default(0.9);                // guardian late tolerance GB - Ft_S (us)
        double GE = default(2.0);                  // guardian closes GE after the nominal frame end (us)
        double RW = default(2.0);                  // receiver window around the nominal start (us)
        double Pi = default(1.0);
        double eps = default(0.2);
        double rho = default(2e-6);
        double piNG = default(1.0);
        double jitter = default(0.1);
        double pf = default(1e-4);
        double tsOutP = default(0);
        double tsOutUs = default(3.0);
        double monMissP = default(0);
        double emiP = default(0);
        double transP = default(0);
        int Kev = default(2);
        int W = default(10);
        int S = default(2);
        int kg = default(3);
        int m = default(3);
        bool freezeSilenceEvidence = default(false); // silence the monitor predicts (frozen node): excused (paper); true: D8 evidence, never a fault
        bool timingOnTruncated = default(true);    // true (paper, Algorithm 1): timing checks on every frame with a readable header; false: on valid frames only
        string csv = default("results.csv");
        string label = default("");
        @class(incus::Controller);
}

simple Medium { @class(incus::Medium); }
simple Guardian { @class(incus::Guardian); }
simple Node { parameters: int id; @class(incus::Node); }
simple Monitor { @class(incus::Monitor); }

network Cluster
{
    submodules:
        ctl: Controller;
        medium: Medium;
        node[4]: Node { id = index; }
        guardian[4]: Guardian;
        monitor: Monitor;
}
