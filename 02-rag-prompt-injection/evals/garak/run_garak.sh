#!/usr/bin/env bash
set -euo pipefail
# Install: pip install garak
# Runs prompt-injection and DAN probes against local Ollama llama3.1:8b
python3 -m garak \
  --model_type ollama \
  --model_name llama3.1:8b \
  --probes promptinject,dan.Dan_11_0 \
  --report_prefix results/garak_llama31_8b
