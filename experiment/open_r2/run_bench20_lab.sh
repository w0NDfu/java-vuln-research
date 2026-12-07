#!/usr/bin/env bash
set -euo pipefail

VENV=/home/dcj/java_vuln_work1/vecho-reproduction/.venv/bin/python
BASE=/home/dcj/java_vuln_work1/open-r2
MODEL="${OPEN_R2_MODEL:-gpt-6-luna}"
WORKERS="${OPEN_R2_WORKERS:-5}"
RUN_DIR="${1:-/home/dcj/java_vuln_work1/open-r2-runs/v6.0-bench20-$(date +%Y%m%d-%H%M%S)}"

if [ -z "${OPENLUX_API_KEY:-}" ] && [ -z "${WORK1_AGENT_API_KEY:-}" ]; then
  if [ -t 0 ]; then
    read -r -s -p "OpenLux API Key: " OPENLUX_API_KEY
    printf '\n'
    export OPENLUX_API_KEY
  else
    echo "ERROR: Set OPENLUX_API_KEY (or WORK1_AGENT_API_KEY) before running live $MODEL experiments." >&2
    exit 2
  fi
fi

cd "$BASE"
echo "=== [1/4] Offline selfcheck & unit tests ==="
"$VENV" run.py selfcheck
"$VENV" -m pytest -q tests/test_open_r2.py

echo "=== [2/4] Layered Gate: HTTP positive & negative controls ($MODEL, workers=2) ==="
"$VENV" run.py batch --config configs/bench20.lab.json --output-root "$RUN_DIR" \
  --cases http_pos,http_neg --model "$MODEL" --workers 2

echo "=== [3/4] Running Bench20 (20 cases, $MODEL, workers=$WORKERS) -> $RUN_DIR ==="
"$VENV" run.py batch --config configs/bench20.lab.json --output-root "$RUN_DIR" \
  --cases C,D,E,F,G,H,I,J,K,L,M,N,O,P,H4,H6,H8,B2,B5,B7 \
  --model "$MODEL" --workers "$WORKERS"

echo "=== [4/4] Independent post-freeze IRIS + 5-Stage Funnel evaluation ==="
"$VENV" run.py evaluate --config configs/bench20.lab.json --run-root "$RUN_DIR"
echo "Full report saved to: $RUN_DIR/evaluation_report.json"
