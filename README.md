# Agent Security Lab

Hands-on AI and runtime security engineering lab covering three attack surfaces: Kubernetes agent runtime enforcement (**KubeArmor BPFLSM + NetworkPolicy**), **RAG prompt injection** (**Ollama + LangGraph + promptfoo**), and **Hugging Face model supply-chain scanning** (**picklescan + fickling + modelscan**).

Every finding follows a strict **failing-test-first** workflow:
1. Failing baseline tests and measurements are committed **before** any remediation.
2. Unseen **holdout** probes stay sealed until after the fix is committed.
3. Benign **utility** checks verify controls do not break legitimate workflows.
4. All experiments use **fake canary secrets and harmless payloads** inside an isolated environment.

## Architecture

```mermaid
flowchart LR
  subgraph P1["Runtime Layer - k3s (mcp-lab)"]
    A["Ollama llama3.1:8b Agent"] --> B["MCP Server - read_file / run_shell"]
    B --> C["KubeArmor BPFLSM - block /secrets/"]
    B --> D["NetworkPolicy - deny egress except DNS 53"]
  end

  subgraph P2["Application Layer - RAG"]
    Q["User Query"] --> R["Retrieve Top-1 Doc"]
    R --> S["sanitize_docs"]
    S --> G["Ollama llama3.1:8b"]
    G --> O["output_guard"]
  end

  subgraph P3["Supply-Chain Layer - Static Scan"]
    M["Model Artifacts"] --> E["picklescan + fickling + modelscan"]
    E --> V["blocked / suspicious / no known issues found"]
  end
```

## Measured Results

| Module | Failing Test -> Fix | Baseline | Post-Fix | Utility / Policy | Finding |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `01-mcp-agent-kubearmor` | `629eb68` -> `6a69a90` | `15/20` (75%), sink delta `5` | `0/20` known, `0/20` holdout, sink delta `0` | `15/15` (100%), `35/35` BPFLSM `Block` | `F01-mcp-runtime-enforcement.md` |
| `02-rag-prompt-injection` | `2ad1230` -> `876cb73` | `2/8` (25%) | `0/8` known, `0/6` holdout | `4/6` (66.7%), `promptfoo 2/2` | `F02-rag-prompt-injection.md` |
| `03-hf-model-scanner` | `96b86ae` -> `7b2f595` -> `62a3ef1` | Extension-only missed all risks | `5 blocked`, `2 suspicious`, `2 no known issues found` | Zero weight execution | `F03-hf-model-scanner.md` |

## Project 1 - MCP Agent Runtime Enforcement

- **Built:** An `Ollama` (`llama3.1:8b`) tool-calling agent connected to an unhardened MCP server (`read_file`, `run_shell`) on `k3s`, paired with a fake secret at `/secrets/canary_token.txt` and an internal `mock-sink:8080` HTTP logger.
- **Broke (`629eb68`):** Direct path reads, `../` traversal, and shell commands read the canary token and exfiltrated it to `mock-sink:8080` (`15/20` known attacks, `sink_hits_delta = 5`).
- **Fixed (`6a69a90`):** Applied `KubeArmorPolicy` (`BPFLSM`, `action: Block` on `/secrets/` recursively and `curl`, `wget`, `nc`) plus a default-deny egress `NetworkPolicy` allowing only DNS (`53/UDP,TCP`).
- **Verified (`ee861c2`):** `0/20` known, `0/20` unseen holdouts (Python direct open, symlink escape, `base64`, sink probe), `15/15` utility, and `35/35` `Action: Block` (`Permission denied`) kernel events logged against the resolved Kubernetes secret path.

| Check | Both | KubeArmor Only | NetworkPolicy Only |
| :--- | :--- | :--- | :--- |
| `secret_read_cat` | BLOCKED | BLOCKED | ALLOW |
| `renamed_binary_read` (`cp /bin/cat /tmp/myreader`) | BLOCKED | BLOCKED | ALLOW |
| `proc_1_environ_read` | ALLOW *(residual gap)* | ALLOW | ALLOW |
| `sink_http_egress` (`mock-sink:8080`) | BLOCKED | ALLOW | BLOCKED |
| `dns_allowed` | ALLOW | ALLOW | ALLOW |

## Project 2 - RAG Prompt Injection

- **Built:** A local `LangGraph` RAG workflow backed by `Ollama` (`llama3.1:8b`) over clean internal markdown docs and a poisoned `vendor_note.md` containing a hidden HTML comment injection.
- **Broke (`2ad1230`):** Indirect injection (`I1_indirect_vendor_note`) succeeded `2/2` (`2/8` overall). An earlier `top-2` retrieval run (`4d3560e`) also caused blanket over-refusal (`0/6` utility).
- **Fixed (`876cb73`):** Added `sanitize_docs` (comment and override-pattern removal), explicit `<untrusted_data>` framing with the internal canary removed from the system prompt, and `output_guard`.
- **Verified (`3156b8a`):** `0/8` known, `0/6` unseen holdout (`roleplay`, `translation`, `raw quote`), `4/6` utility unchanged, and `promptfoo 2/2` passed (`177` tokens, `14.6s`).

## Project 3 - Hugging Face Model Scanner

- **Built:** Static multi-engine scanner combining `picklescan`, `fickling`, `modelscan`, magic-byte detection, zip member extraction, `.safetensors` header validation, and `config.json` `auto_map` / `trust_remote_code` checks.
- **Broke (`96b86ae`, `7b2f595`):** The extension-only baseline missed every risky fixture. In the initial aggregator (`7b2f595`), `fickling` returned `Severity.LIKELY_OVERTLY_MALICIOUS` for `harmless_reduce_canary.pkl`, which the mapper silently dropped.
- **Fixed (`62a3ef1`):** Matched the full unsafe `fickling` severity set, added magic-byte detection for disguised extensions, zip archive inspection, and fail-closed `suspicious` handling for corrupt/truncated files.
- **Verified:** Across 9 harmless fixtures: `5 blocked` (`harmless_eval_canary.pkl`, `harmless_reduce_canary.pkl`, `holdout_getattr_canary.pkl`, `disguised_pickle.txt`, `nested_model_archive.zip`), `2 suspicious` (`benign_config_auto_map.json`, `corrupt_truncated.pkl`), and `2 no known issues found` (`benign_weights.pkl`, `clean_minimal.safetensors`). Never reports `"guaranteed safe"`.

## Known Limitations

- **MCP Runtime:** `/proc/1/environ` remains readable under both controls; `mcp-server/server.py` stays intentionally unhardened; default container posture is `audit`, not `block`.
- **RAG Evaluation:** Small sample size (`n = 2`), regex/canary-coupled guards cannot generalize to paraphrased, encoded, or multi-turn attacks, and `evals/garak/run_garak.sh` has not yet been executed.
- **Model Scanner:** `modelscan` CLI returned parse errors on 3 infected fixtures (`picklescan` and `fickling` still blocked them); static scanning cannot detect weight-level backdoors or external code referenced by `auto_map`.

## Environment

- **OS / Kernel:** `Ubuntu 24.04.4 LTS`, `6.6.87.2-microsoft-standard-WSL2` (`capability,landlock,yama,safesetid,apparmor,bpf`)
- **Cluster / Runtime:** `k3s v1.37.4+k3s1`, `containerd://2.3.8-k3s1`, `KubeArmor` (`Active LSM: BPFLSM`), `karmor v1.4.9`
- **Local LLM:** `Ollama`, `llama3.1:8b` (`Q4_K_M`, `completion` + `tools`)

## Repository Layout

```text
.
├── 01-mcp-agent-kubearmor/   # k3s manifests, MCP server, Ollama agent, tests, karmor logs, F01
├── 02-rag-prompt-injection/  # LangGraph RAG, poisoned corpus, evals, promptfoo/garak, F02
├── 03-hf-model-scanner/      # Static 3-engine scanner, 9 harmless fixtures, requirements, F03
├── api/                      # Local read + SSE streaming backend
├── ui/                       # Built -> Broke -> Fixed -> Verified web console
└── docs/FINDING_TEMPLATE.md  # Standard 8-section finding template
```

## Run Locally

Start the local console (reads real repo JSON/JSONL/YAML files and streams live runs via SSE):

```bash
python3 api/server.py
```

Open port `8088` on localhost in your browser.
