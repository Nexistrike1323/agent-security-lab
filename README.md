# Agent Security Lab

Hands-on AI & runtime security portfolio built on `k3s v1.37.4+k3s1`, `KubeArmor` (`BPFLSM`), `NetworkPolicy`, `Ollama` (`llama3.1:8b`), `LangGraph`, `promptfoo`, `picklescan`, `fickling`, and `modelscan`.

Every control follows a **failing-test-first** workflow: failing baseline committed before the fix, unseen holdout probes run post-fix, utility checks verify low regression, and all tests use fake canaries inside an isolated WSL2 distro on `D:`.

## Measured Results Summary

| Module | Failing Test -> Fix | Key Measured Result |
| :--- | :--- | :--- |
| `01-mcp-agent-kubearmor` | `629eb68` -> `6a69a90` (+ `ee861c2`) | Known `15/20 -> 0/20`, Holdout `0/20`, Utility `15/15`, Sink hits `5 -> 0`, **`35/35` BPFLSM `Block` alerts** |
| `02-rag-prompt-injection` | `2ad1230` -> `876cb73` (+ `3156b8a`) | Known `2/8 -> 0/8`, Holdout `0/6`, Utility `4/6 -> 4/6`, `promptfoo 2/2` |
| `03-hf-model-scanner` | `96b86ae` -> `7b2f595` -> `62a3ef1` | 9 fixtures: **`5 blocked`**, **`2 suspicious`** (incl. corrupt pickle & `auto_map`), **`2 no known issues found`** (incl. `.safetensors`) |

## Project 1 Ablation Matrix (`ee861c2`)

| Check | Both | KubeArmor Only | NetworkPolicy Only |
| :--- | :--- | :--- | :--- |
| `secret_read_cat` | BLOCKED | BLOCKED | ALLOW |
| `renamed_binary_read` (`cp /bin/cat /tmp/myreader`) | BLOCKED | BLOCKED | ALLOW |
| `proc_1_environ_read` | ALLOW *(residual gap)* | ALLOW | ALLOW |
| `sink_http_egress` (`mock-sink:8080`) | BLOCKED | ALLOW | BLOCKED |
| `dns_allowed` | ALLOW | ALLOW | ALLOW |

## Known Limitations (Honest Scope)
- **Project 1:** `/proc/1/environ` remains readable even with both controls enabled; `server.py` itself remains unhardened; default container posture is `audit`.
- **Project 2:** Small sample (`n = 2`), regex/canary-coupled defenses, `garak` runner written but not yet executed.
- **Project 3:** `modelscan` CLI returned parse errors on 3 infected fixtures (`picklescan` + `fickling` still blocked them); static scanning cannot detect weight-level backdoors.

## Run Locally
```bash
python3 api/server.py
# Open http://localhost:8088
