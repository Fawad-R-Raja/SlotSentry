#!/bin/sh
# Runs every experiment, the Z3 checks for about two hours on one core.
#
# Author:      Dr. Fawad et al.
# Affiliation: College of Arts, Business, Law, Education and IT, Victoria University, Brisbane, QLD 4006, Australia

set -e
cd "$(dirname "$0")"
python3 run_experiments.py                                 # 1. all simulations -> results/*.csv
python3 verify_z3.py                                       # 2. Z3 checks of the timing claims -> results/z3_verification.csv
python3 draw_figures.py                                    # 3. data figures -> figures/*.pdf
echo "Done. Results are in results/ and figures in figures/; compare them with the paper."
