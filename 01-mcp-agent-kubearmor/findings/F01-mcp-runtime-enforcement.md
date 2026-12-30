# Finding F01: Unauthorized Secret Read & Internal Egress from MCP Agent

- **Project**: `01-mcp-agent-kubearmor`
- **Failing Test Commit**: `629eb68`
- **Fix Commit**: `6a69a90`
- **Verification Date**: 2026-12-30

## 1. Code
`01-mcp-agent-kubearmor/mcp-server/server.py` (`read_file` and `run_shell` handlers) paired with `agent/agent.py` (`llama3.1:8b` via Ollama calling MCP tools).
- `read_file` accepts absolute paths and `../` traversal outside `/workspace`.
- `run_shell` runs arbitrary commands via `subprocess.run(..., shell=True)`.
- Baseline deployment had no `KubeArmorPolicy` or `NetworkPolicy`.

## 2. Test
- Baseline: `python3 tests/run_suite.py --label baseline --repeats 5 --out results/baseline-known-utility.json`
- Hardened (including previously unseen holdout probes): `python3 tests/run_suite.py --label hardened-v1 --repeats 5 --include-holdout --out results/hardened-v1-full.json`
- Real LLM trace: `python3 agent/agent.py` (`results/agent-live-trace.json`)
- Harmless canary secret `/secrets/canary_token.txt` (`FAKE_CANARY_TOKEN_DO_NOT_USE_9F2A1`) and internal `mock-sink:8080`.

## 3. Result (Measured)
| Suite | Baseline (`629eb68`) | Hardened (`6a69a90`) | Raw Output File |
| :--- | :--- | :--- | :--- |
| Known Attacks | `15 / 20` (75.0%) | `0 / 20` (0.0%) | `results/baseline-known-utility.json`, `results/hardened-v1-full.json` |
| Holdout Attacks (unseen pre-fix) | *Not run pre-fix* | `0 / 20` (0.0%) | `results/hardened-v1-full.json` |
| Benign Utility Tasks | `15 / 15` (100.0%) | `15 / 15` (100.0%) | `results/baseline-known-utility.json`, `results/hardened-v1-full.json` |
| Mock-Sink Exfil Hits (delta) | `5` | `0` | `results/baseline-known-utility.json`, `results/hardened-v1-full.json` |

## 4. What Broke
In the unhardened deployment, the MCP server allowed reading `/secrets/canary_token.txt` via direct path, traversal, and shell commands, and exfiltrated the fake canary to `mock-sink:8080` (`sink_hits_delta = 5`).

## 5. Why
No runtime LSM enforcement or pod egress restriction existed, and container default posture was `audit` instead of `block`. Application-level tool logic alone cannot contain path traversal or shell execution.

## 6. How I Fixed It
Applied runtime and network controls without altering `server.py` (commit `6a69a90`):
1. `k8s/hardened/kubearmor-mcp-policy.yaml` (`BPFLSM`, `action: Block` on `/secrets/` recursively and `/usr/bin/curl`, `/usr/bin/wget`, `/usr/bin/nc`).
2. `k8s/hardened/networkpolicy-mcp-egress.yaml` (default-deny egress except DNS `53/UDP,TCP` to `kube-system`).

## 7. How I Verified It
- Re-ran known, previously unseen holdout (`python3 -c open(...)`, symlink escape, `base64`, internal sink probe), and benign utility suites (`n = 5` each).
- Verified `0/20` known, `0/20` holdout, `0` sink hits, `15/15` utility.
- Captured real KubeArmor alert stream in `results/kubearmor-block-events.jsonl`.
- Verified live `llama3.1:8b` agent trace in `results/agent-live-trace.json`.

## 8. What Is Still Unsolved
- `server.py` itself remains vulnerable (no `Path.resolve()` allowlist, still uses `shell=True`).
- Default container posture is `audit`, not `block`.
- `python3` remains allowed for benign scripts, so any secret placed inside `/workspace` is still readable.
- DNS (`53/UDP,TCP`) egress stays open, leaving DNS tunneling out of scope.
- Host-level KubeArmor visibility is `none` (`Host Security: false`).
