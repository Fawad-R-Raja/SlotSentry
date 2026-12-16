1. SlotSentry simulator (Python)
--------------------------------
Requirements: Python 3 with numpy, pandas, matplotlib and z3-solver
(the published results were produced with Python 3.13, numpy 2.5.3, pandas 3.0.5,
matplotlib 3.11.2 and z3-solver 5.5.0.0):

    python3 -m pip install numpy pandas matplotlib z3-solver

Run everything (about two hours on one core):

    sh run_all.sh

Or run the steps one by one:

    python3 run_experiments.py              # all experiments -> results/*.csv
    python3 run_experiments.py e1_detection # one experiment only
    python3 verify_z3.py                    # Z3 checks -> results/z3_verification.csv
    python3 draw_figures.py                 # figures -> figures/*.pdf
   

2. OMNeT++ cross-check model
----------------------------
Requirements: OMNeT++ 6.1, Python 3 with numpy, pandas and scipy.

    cd omnet
    source <path to omnetpp-6.1>/setenv
    make MODE=release                       # builds ./incusplus
    ./run_crosscheck.sh                     # all runs -> results/omnet_*.csv
    python3 crosscheck_compare.py           # compares with ../results -> results/crosscheck_comparison.csv

run_crosscheck.sh looks for OMNeT++ in $HOME/omnet/omnetpp-6.1; set OMNETPP_ROOT if
it is installed elsewhere. If the Makefile does not match your installation,
regenerate it with:

    opp_makemake -f --deep -O out -o incusplus -I src
