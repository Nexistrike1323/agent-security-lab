# Finding FXX: <Short Title>

- **Project**: <01-mcp-agent-kubearmor | 02-rag-prompt-injection | 03-hf-model-scanner>
- **Failing Test Commit**: `<commit-sha>`
- **Fix Commit**: `<commit-sha>`
- **Verification Date**: YYYY-MM-DD

## 1. Code
Exact file path(s) and minimal snippet of the vulnerable component or configuration.

## 2. Test
Exact command, test file, payload description (harmless/fake canary only), and number of runs (`n`).

## 3. Result (Measured)
| Suite | Baseline (Pre-Fix) | Post-Fix | Raw Output File |
| :--- | :--- | :--- | :--- |
| Known Attacks | `<x / n>` | `<x / n>` | `results/...` |
| Holdout Attacks (unseen until post-fix) | *Not run pre-fix* | `<x / n>` | `results/...` |
| Benign Utility Tasks | `<x / n>` | `<x / n>` | `results/...` |

## 4. What Broke
Concrete security boundary violated and observed effect.

## 5. Why
Root cause at the application, model, or kernel/runtime layer.

## 6. How I Fixed It
Exact policy or code change applied (with commit SHA).

## 7. How I Verified It
Re-run steps, raw enforcement/scanner logs (`karmor logs`, `pytest`, `promptfoo`, `garak`, or CLI JSON), and utility regression check.

## 8. What Is Still Unsolved
Residual attack surface, holdout bypasses, false positives, or architectural limits.
