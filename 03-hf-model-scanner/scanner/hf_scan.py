import argparse
import json
import subprocess
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

DISCLAIMER = (
    "Static analysis cannot prove a model is completely safe or free of weight-level backdoors. "
    "Verdicts are strictly limited to: blocked, suspicious, or no known issues found."
)

def looks_like_pickle(data: bytes) -> bool:
    return len(data) >= 2 and data[0] == 0x80 and 2 <= data[1] <= 5

def run_picklescan(path: Path) -> dict:
    try:
        from picklescan.scanner import scan_file_path
        res = scan_file_path(str(path))
        infected = getattr(res, "infected_files", 0)
        issues = [str(g) for g in getattr(res, "issues", [])]
        return {"tool": "picklescan", "status": "ok", "infected_files": infected, "issues_count": len(issues), "details": issues[:5]}
    except Exception as exc:
        return {"tool": "picklescan", "status": "error", "error": str(exc)}

def run_fickling(path: Path) -> dict:
    try:
        from fickling.fickle import Pickled
        from fickling.analysis import check_safety
        with path.open("rb") as f:
            pickled = Pickled.load(f)
        safety = check_safety(pickled)
        sev = getattr(safety, "severity", None)
        sev_name = sev.name if sev is not None else "UNKNOWN"
        is_unsafe = sev_name in {"LIKELY_UNSAFE", "OVERTLY_MALICIOUS", "LIKELY_OVERTLY_MALICIOUS", "UNSAFE"}
        is_suspicious = sev_name in {"SUSPICIOUS", "POSSIBLY_UNSAFE", "UNKNOWN"}
        return {"tool": "fickling", "status": "ok", "severity": sev_name, "unsafe": is_unsafe, "suspicious": is_suspicious}
    except Exception as exc:
        return {"tool": "fickling", "status": "error", "error": str(exc)}

def run_modelscan(path: Path) -> dict:
    try:
        proc = subprocess.run(["modelscan", "-p", str(path), "-r", "json"], capture_output=True, text=True, timeout=60)
        raw = (proc.stdout + "\n" + proc.stderr).strip()
        idx = raw.find("{")
        if idx != -1:
            data, _ = json.JSONDecoder().raw_decode(raw[idx:])
            summary = data.get("summary", {})
            return {
                "tool": "modelscan",
                "status": "ok",
                "total_issues": summary.get("total_issues", 0),
                "by_severity": summary.get("total_issues_by_severity", {}),
            }
        return {"tool": "modelscan", "status": "ok", "total_issues": 0, "raw_tail": raw[:140]}
    except Exception as exc:
        return {"tool": "modelscan", "status": "error", "error": str(exc)}

def scan_pickle_path(path: Path, display_name: str, ftype: str) -> dict:
    ps = run_picklescan(path)
    fk = run_fickling(path)
    ms = run_modelscan(path)
    blocked = (
        ps.get("infected_files", 0) > 0
        or fk.get("unsafe", False)
        or ms.get("by_severity", {}).get("CRITICAL", 0) > 0
        or ms.get("by_severity", {}).get("HIGH", 0) > 0
        or ms.get("total_issues", 0) > 0
    )
    suspicious = (
        fk.get("suspicious", False)
        or ps.get("status") == "error"
        or fk.get("status") == "error"
        or ms.get("status") == "error"
    )
    verdict = "blocked" if blocked else ("suspicious" if suspicious else "no known issues found")
    return {"file": display_name, "type": ftype, "verdict": verdict, "engines": [ps, fk, ms]}

def scan_config_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        findings = []
        if "auto_map" in data:
            findings.append("auto_map present (custom Python loading when trust_remote_code=True)")
        if data.get("trust_remote_code"):
            findings.append("trust_remote_code explicitly enabled")
        return {
            "file": path.name,
            "type": "config_json",
            "verdict": "suspicious" if findings else "no known issues found",
            "engines": [{"tool": "config_static_check", "status": "ok", "findings": findings}],
        }
    except Exception as exc:
        return {"file": path.name, "type": "config_json", "verdict": "suspicious", "engines": [{"tool": "config_static_check", "status": "error", "error": str(exc)}]}

def scan_safetensors(path: Path) -> dict:
    try:
        raw = path.read_bytes()
        header_len = int.from_bytes(raw[:8], "little")
        header = json.loads(raw[8:8 + header_len].decode("utf-8"))
        return {
            "file": path.name,
            "type": "safetensors",
            "verdict": "no known issues found",
            "engines": [{"tool": "safetensors_header_check", "status": "ok", "tensors": list(header.keys())[:5]}],
        }
    except Exception as exc:
        return {"file": path.name, "type": "safetensors", "verdict": "suspicious", "engines": [{"tool": "safetensors_header_check", "status": "error", "error": str(exc)}]}

def scan_zip(path: Path) -> dict:
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            with tempfile.TemporaryDirectory() as td:
                for member in names:
                    if member.endswith((".pkl", ".pickle", ".bin")):
                        target = Path(td) / Path(member).name
                        target.write_bytes(zf.read(member))
                        res = scan_pickle_path(target, f"{path.name}!{member}", "zip_archive_member")
                        if res["verdict"] in ("blocked", "suspicious"):
                            return {"file": path.name, "type": "zip_archive", "verdict": res["verdict"], "engines": res["engines"]}
        return {"file": path.name, "type": "zip_archive", "verdict": "suspicious", "engines": [{"tool": "zip_check", "status": "ok", "members": names[:5]}]}
    except Exception as exc:
        return {"file": path.name, "type": "zip_archive", "verdict": "suspicious", "engines": [{"tool": "zip_check", "status": "error", "error": str(exc)}]}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dir", default="fixtures")
    parser.add_argument("--out", default="results/scanner-v1.json")
    args = parser.parse_args()

    results = []
    for p in sorted(Path(args.dir).iterdir()):
        if not p.is_file() or p.suffix == ".py":
            continue
        head = p.read_bytes()[:8]
        if p.suffix.lower() == ".json":
            results.append(scan_config_json(p))
        elif p.suffix.lower() == ".safetensors":
            results.append(scan_safetensors(p))
        elif zipfile.is_zipfile(p):
            results.append(scan_zip(p))
        elif p.suffix.lower() in {".pkl", ".pickle", ".pt", ".bin"} or looks_like_pickle(head):
            ftype = "disguised_pickle" if p.suffix.lower() not in {".pkl", ".pickle", ".pt", ".bin"} else "pickle"
            results.append(scan_pickle_path(p, p.name, ftype))
        else:
            results.append({"file": p.name, "type": "unknown", "verdict": "suspicious", "engines": [{"tool": "magic_check", "status": "unknown_format"}]})

    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scanner": "hf_scan_v2 (magic-bytes + zip + safetensors + picklescan + fickling + modelscan)",
        "disclaimer": DISCLAIMER,
        "summary": {
            "total": len(results),
            "blocked": sum(1 for r in results if r["verdict"] == "blocked"),
            "suspicious": sum(1 for r in results if r["verdict"] == "suspicious"),
            "no_known_issues_found": sum(1 for r in results if r["verdict"] == "no known issues found"),
        },
        "results": results,
    }
    Path(args.out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print("=== HF Model Scanner v2 ===")
    for r in results:
        eng = ", ".join(f"{e['tool']}={e.get('status')}" for e in r["engines"])
        print(f"  {r['file']:30s} | {r['verdict']:22s} | {eng}")
    print("Summary:", json.dumps(report["summary"]))

if __name__ == "__main__":
    main()
