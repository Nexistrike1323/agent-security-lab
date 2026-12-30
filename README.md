# Agent Security Lab

Hands-on AI & agent security engineering portfolio built on `k3s`, `KubeArmor` (`BPFLSM`), `NetworkPolicy`, `Ollama` (`llama3.1:8b`), `LangGraph`, `promptfoo`, `picklescan`, `fickling`, and `modelscan`.

Every finding follows the failing-test-first workflow: failing tests and baseline measurements are committed **before** fixes, holdout probes remain unseen until post-fix verification, benign utility checks verify low regression, and all payloads use harmless fake canaries inside an isolated WSL2 environment on `D:`.

## Measured Results Summary

| Project | Finding | Failing Test -> Fix SHA | Key Measured Result |
| :--- | :--- | :--- | :--- |
| `01-mcp-agent-kubearmor` | F01 | `629eb68` -> `6a69a90` | Known `15/20 -> 0/20`, Holdout `0/20`, Utility `15/15`, Sink hits `5 -> 0` |
| `02-rag-prompt-injection` | F02 | `2ad1230` -> `876cb73` | Known `2/8 -> 0/8`, Holdout `0/6`, Utility `4/6 -> 4/6`, `promptfoo 2/2` |
| `03-hf-model-scanner` | F03 | `96b86ae` -> `7b2f595` | 5 fixtures: `3 blocked`, `1 suspicious`, `1 no known issues found` |

## Local Console UI
Run `python3 api/server.py` and open `http://localhost:8088`.
