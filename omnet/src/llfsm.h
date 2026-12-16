// Logic-labelled finite-state machine (LLFSM) engine used to model the INCUS+ controller.
//
// Author:      Dr. Fawad Riasat Raja
// Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia

#ifndef INCUSPLUS_LLFSM_H
#define INCUSPLUS_LLFSM_H

#include <functional>
#include <stdexcept>
#include <limits>
#include <string>
#include <vector>

namespace llfsm {

class Arrangement;

class Machine {
  public:
    struct Transition { std::function<bool()> expr; int target; };
    struct State {
        std::string name;
        std::function<void()> onEntry, internal, onExit;
        std::vector<Transition> transitions;
    };

    Machine(Arrangement *arr, const std::string &name) : arr_(arr), name_(name) {}

    int addState(const std::string &name, std::function<void()> onEntry = nullptr,
                 std::function<void()> internal = nullptr, std::function<void()> onExit = nullptr) {
        states_.push_back(State{name, onEntry, internal, onExit, {}});
        return (int)states_.size() - 1;
    }
    void addTransition(int from, std::function<bool()> expr, int to) {
        states_[from].transitions.push_back(Transition{expr, to});
    }

    // control by other machines (subsumption)
    void restart() { suspended_ = false; cur_ = 0; entered_ = false; }
    void resume() { suspended_ = false; }
    void suspend() { suspended_ = true; }
    bool isSuspended() const { return suspended_; }
    bool isRunning() const { return !suspended_; }

    const std::string &name() const { return name_; }
    const std::string &stateName() const { return states_[cur_].name; }
    int state() const { return cur_; }

    // time in the current state (microseconds of simulation time)
    bool after(double us);
    // a guard that becomes true at an absolute simulation time (us)
    bool at(double tUs);

    // one ringlet; returns true if a transition fired
    bool ringlet();

    uint64_t ringlets = 0, transitionsFired = 0;

  private:
    Arrangement *arr_;
    std::string name_;
    std::vector<State> states_;
    int cur_ = 0;
    bool entered_ = false, suspended_ = false;
    double enteredAt_ = 0;
};

class Arrangement {
  public:
    explicit Arrangement(std::function<double()> nowUs) : now_(nowUs) {}
    ~Arrangement() { for (auto *m : machines_) delete m; }
    Machine *add(const std::string &name) { machines_.push_back(new Machine(this, name)); return machines_.back(); }
    double now() const { return now_(); }
    void requestWake(double tUs) { if (tUs > now() + 1e-5 && tUs < wake_) wake_ = tUs; }
    // run ringlets of all machines in turn until a full pass fires no transition; returns the next wake time
    double run(int maxPasses = 10000);
    const std::vector<Machine *> &machines() const { return machines_; }

  private:
    std::function<double()> now_;
    std::vector<Machine *> machines_;
    double wake_ = std::numeric_limits<double>::infinity();
};

inline bool Machine::after(double us) {
    double t = enteredAt_ + us;
    if (arr_->now() >= t - 1e-5) return true;   // 10 ps: below the simulator's time resolution
    arr_->requestWake(t);
    return false;
}

inline bool Machine::at(double tUs) {
    if (arr_->now() >= tUs - 1e-5) return true;
    arr_->requestWake(tUs);
    return false;
}

inline bool Machine::ringlet() {
    if (suspended_) return false;
    ringlets++;
    State &s = states_[cur_];
    if (!entered_) {
        entered_ = true;
        enteredAt_ = arr_->now();
        if (s.onEntry) s.onEntry();
        if (suspended_) return true;   // the state suspended its own machine (suspend_self)
    }
    for (auto &t : s.transitions) {
        if (t.expr()) {
            if (s.onExit) s.onExit();
            cur_ = t.target;
            entered_ = false;
            transitionsFired++;
            return true;
        }
    }
    if (s.internal) s.internal();
    return false;
}

inline double Arrangement::run(int maxPasses) {
    wake_ = std::numeric_limits<double>::infinity();
    for (int pass = 0; pass < maxPasses; pass++) {
        bool fired = false;
        for (auto *m : machines_) fired |= m->ringlet();
        if (!fired) break;
        if (pass == maxPasses - 1) throw std::runtime_error("LLFSM arrangement did not become quiescent");
        wake_ = std::numeric_limits<double>::infinity();   // only the last, quiescent pass sets the wake time
    }
    return wake_;
}

}  // namespace llfsm

#endif
