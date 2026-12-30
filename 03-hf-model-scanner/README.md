# 03 — Hugging Face Model Supply-Chain Scanner

Static multi-engine scanner combining `picklescan`, `fickling`, `modelscan`, and `config.json` (`auto_map` / `trust_remote_code`) checks without ever loading weights. Verdicts are strictly `blocked`, `suspicious`, or `no known issues found` (never *guaranteed safe*).

See `findings/F03-hf-model-scanner.md` and `results/scanner-v1.json`.
