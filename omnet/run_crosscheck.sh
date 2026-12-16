#!/usr/bin/env bash
# Runs every OMNeT++ cross-check experiment and writes results/omnet_*.csv.
#
# Author:      Dr. Fawad Riasat Raja
# Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia

cd "$(dirname "$0")"
source "${OMNETPP_ROOT:-$HOME/omnet/omnetpp-6.1}/setenv" -f >/dev/null 2>&1
mkdir -p results
RUNS="0..49"
sim() {  # config csv label extra-args...
    local cfg=$1 csv=$2 label=$3; shift 3
    ./incusplus -u Cmdenv -n ned -c "$cfg" -r "$RUNS" "$@" "--**.ctl.csv=\"$PWD/results/$csv\"" "--**.ctl.label=\"$label\"" \
        > /dev/null 2>results/err_$label.log || echo "failed: $label $*"
}
attacks() {
    for topo in bus star; do
        for v in 0 1 2 3; do
            for a in A1 A2 A3; do
                sim Realistic omnet_attacks.csv "$a" "--**.ctl.attack=\"$a\"" --**.ctl.victim=$v "--**.ctl.topology=\"$topo\""
            done
        done
    done
}
desync() {
    for a in A4 A4s A4m A4x; do
        for n in 0 1 2 3; do
            sim Realistic omnet_attacks2.csv "$a" "--**.ctl.attack=\"$a\"" --**.ctl.attacker=$n
        done
    done
    for cfg in "0 1 4428" "1 2 20420" "2 0 75060" "0 2 20420"; do
        set -- $cfg
        sim Realistic omnet_attacks2.csv A5 '--**.ctl.attack="A5"' --**.ctl.attacker=0 --**.ctl.atkRound=$1 --**.ctl.atkL=$3
    done
    for g in 4 7 10 12; do
        for n in 0 1 2 3; do
            sim Realistic omnet_gap.csv "A4x-gap$g" '--**.ctl.attack="A4x"' --**.ctl.attacker=$n --**.ctl.ifg=$g
        done
    done
    for n in 0 1 2 3; do
        sim Realistic omnet_gap.csv "A4x-thesis-window" '--**.ctl.attack="A4x"' --**.ctl.attacker=$n --**.ctl.beta=0 --**.ctl.GE=1
    done
}
benign() {
    RUNS="0..19"
    for env in Realistic Harsh; do
        for topo in bus star; do
            sim $env omnet_benign.csv "benign-$env" --**.ctl.rounds=3000 "--**.ctl.topology=\"$topo\""
        done
    done
}
variants() {
    # A5 with the monitor measuring every frame with a readable header (the default, as Algorithm 1 and the Python
    # simulator do) and, for comparison, valid frames only
    for cfg in "0 4428" "1 20420" "2 75060" "0 20420"; do
        set -- $cfg
        sim Realistic omnet_a5_variant.csv "A5-r$1-L$2-truncfalse" '--**.ctl.attack="A5"' --**.ctl.attacker=0 --**.ctl.atkRound=$1 --**.ctl.atkL=$2 --**.ctl.timingOnTruncated=false
        sim Realistic omnet_a5_variant.csv "A5-r$1-L$2-trunctrue" '--**.ctl.attack="A5"' --**.ctl.attacker=0 --**.ctl.atkRound=$1 --**.ctl.atkL=$2 --**.ctl.timingOnTruncated=true
    done
    # benign runs with the paper's guardian window and with the thesis window (GB = 2 Pi, beta = 0)
    RUNS="0..19"
    sim Realistic omnet_thesis_window_benign.csv beta0.9 --**.ctl.rounds=600
    sim Realistic omnet_thesis_window_benign.csv beta0 --**.ctl.rounds=600 --**.ctl.beta=0 --**.ctl.GE=1
    RUNS="0..49"
}
rm -f results/omnet_*.csv
attacks & desync & wait
variants
benign
echo done
