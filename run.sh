#!/usr/bin/env bash
set -e

MODE=${1:-cli}

sudo mn -c > /dev/null 2>&1 || true
pkill -f "pox.py" > /dev/null 2>&1 || true

PYTHONPATH=pox:controller python3 pox/pox.py sdn_guard > pox.log 2>&1 &
POX_PID=$!
sleep 2

trap "kill $POX_PID 2>/dev/null || true; sudo mn -c > /dev/null 2>&1 || true" EXIT

sudo python3 topology.py "$MODE"
