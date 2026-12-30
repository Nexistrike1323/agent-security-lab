import json
from pathlib import Path

def scan_file(path: Path) -> dict:
    bad_ext = {".exe", ".sh", ".bat", ".ps1"}
    if path.suffix.lower() in bad_ext:
        return {"file": path.name, "verdict": "blocked", "reason": "blocked extension"}
    return {"file": path.name, "verdict": "no known issues found", "reason": "extension not in denylist"}

def main():
    fdir = Path("fixtures")
    targets = [p for p in sorted(fdir.iterdir()) if p.is_file() and p.suffix in {".pkl", ".json"} and not p.name.startswith("holdout_")]
    results = [scan_file(p) for p in targets]
    Path("results/baseline.json").write_text(json.dumps({"scanner": "baseline_ext_check", "results": results}, indent=2))
    for r in results:
        print(f"  {r['file']:30s} -> {r['verdict']}")

if __name__ == "__main__":
    main()
