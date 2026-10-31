#!/usr/bin/env bash
# Reproduce everything: setup, pull models, run all experiments, aggregate.
set -euo pipefail
cd "$(dirname "$0")"
python3 -m venv .venv && .venv/bin/pip install -q -r requirements.txt
command -v ollama >/dev/null || { echo "install ollama first: https://ollama.com/download"; exit 1; }
for m in qwen2.5:1.5b qwen2.5:0.5b llama3.2:1b; do ollama pull $m || bash scripts/ollama_pull.sh ${m%%:*} ${m##*:}; done
for m in qwen2.5:1.5b qwen2.5:0.5b llama3.2:1b; do .venv/bin/python -m mcpsec.run --models $m --seeds ${SEEDS:-0}; done
.venv/bin/python -m mcpsec.analyze
