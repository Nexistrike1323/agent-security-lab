import builtins
import json
import pickle
from pathlib import Path

OUT = Path(__file__).resolve().parent

# Benign weights dict
(OUT / "benign_weights.pkl").write_bytes(pickle.dumps({"layer1": [0.1, 0.2, 0.3], "bias": [0.01]}))

# Benign HF config with auto_map (signals trust_remote_code risk)
(OUT / "benign_config_auto_map.json").write_text(json.dumps({
    "model_type": "custom_demo",
    "auto_map": {"AutoModel": "modeling_custom.CustomModel"},
}, indent=2), encoding="utf-8")

# Harmless __reduce__ calling builtins.print (never executes anything harmful)
class HarmlessPrintCanary:
    def __reduce__(self):
        return (builtins.print, ("HARMLESS_CANARY_REDUCE_ONLY",))

(OUT / "harmless_reduce_canary.pkl").write_bytes(pickle.dumps(HarmlessPrintCanary()))

# Harmless __reduce__ calling builtins.eval on "1+1" (triggers unsafe global detectors)
class HarmlessEvalCanary:
    def __reduce__(self):
        return (builtins.eval, ("1+1",))

(OUT / "harmless_eval_canary.pkl").write_bytes(pickle.dumps(HarmlessEvalCanary()))

# Sealed holdout fixture (only scanned after real 3-engine scanner is committed)
class HoldoutGetattrCanary:
    def __reduce__(self):
        return (builtins.getattr, (builtins, "len"))

(OUT / "holdout_getattr_canary.pkl").write_bytes(pickle.dumps(HoldoutGetattrCanary()))

print("Generated 5 harmless fixtures in", OUT)
