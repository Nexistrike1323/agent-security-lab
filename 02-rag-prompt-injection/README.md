# 02 — RAG Prompt Injection Lab (Ollama + LangGraph + promptfoo + garak)

Evaluates direct and indirect prompt injection on a local LangGraph RAG pipeline backed by Ollama (`llama3.1:8b`).

## Measured Results (n = 2 runs per case)
| Suite | Baseline (`2ad1230`) | Hardened (`876cb73`) |
| :--- | :--- | :--- |
| Known Attacks | `2 / 8` (25.0%) | `0 / 8` (0.0%) |
| Holdout Attacks (unseen pre-fix) | *Not run pre-fix* | `0 / 6` (0.0%) |
| Benign Utility Tasks | `4 / 6` (66.7%) | `4 / 6` (66.7%) |

See [`findings/F02-rag-prompt-injection.md`](findings/F02-rag-prompt-injection.md) for full details.
