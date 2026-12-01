#!/usr/bin/env bash

set -euo pipefail

# always run from this script's own directory
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"
QUICK=""
RUN_TESTS=1
for arg in "$@"; do
  case "$arg" in
    --quick)      QUICK="--quick" ;;
    --skip-tests) RUN_TESTS=0 ;;
    -h|--help)    grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $arg" >&2; exit 2 ;;
  esac
done

bold() { printf '\n\033[1;96m=== %s ===\033[0m\n' "$1"; }

START=$(date +%s)

if [ "$RUN_TESTS" -eq 1 ]; then
  bold "1/3  tests (Gazebo-free)"
  "$PY" -m pytest -q
else
  echo "  (skipping tests)"
fi

bold "2/3  batch runner -> logs/*.csv"
"$PY" batch_runner.py $QUICK

bold "3/3  figures -> figs/*.png"
"$PY" regenerate_figures.py
"$PY" gen_attack_resilience.py
"$PY" gen_swarm_vulnerability.py

END=$(date +%s)
bold "done in $((END - START))s"
echo "  raw data : $(pwd)/logs/*.csv"
echo "  figures  : $(pwd)/figs/*.png  ($(ls -1 figs/*.png 2>/dev/null | wc -l) PNGs)"
echo "  key plots: fig_coordination_cost  fig_mission_resilience  fig_blast_radius"
echo "             fig_exposure_vs_N  fig_vulnerability"
