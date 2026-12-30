import argparse
import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

DISCLAIMER = (
    "Static analysis cannot prove a model is completely safe or free of weight-level backdoors. "
    "Verdicts are strictly limited to: blocked, suspicious, or no known issues found."
)

def run_picklescan(path: Path) -> dict:
    try:
        from picklescan.scanner import scan_file_path
        res = scan_file_path(str(path))
        infected = getattr(res, "infected_files", 0)
        issues = [str(g) for g in getattr(res, "issues", [])]
        return {
            "tool": "picklescan",
            "status": "ok",
            "infected_files": infected,
            "issues_count": len(issues),
            "details": issues[:5],
        }
    except Exception as exc:
        return {"tool": "picklescan", "status": "error", "error": str(exc)}

def run_fickling(path: Path) -> dict:
    try:
        from fickling.fickle import Pickled
        from fickling.analysis import check_safety, Severity
        with path.open("rb") as f:
            pickled = Pickled.load(f)
        safety = check_safety(pickled)
        sev = getattr(safety, "severity", None)
        sev_name = sev.name if sev is not None else "UNKNOWN"
        is_unsafe = sev_name in {'LIKELY_UNSAFE', 'OVERTLY_MALICIOUS', 'LIKELY_OVERTLY_MALICIOUS', 'UNSAFE'}
        is_suspicious = sev in (Severity.SUSPICIOUS, Severity.POSSIBLY_UNSAFE) if sev else False
        return {
            "tool": "fickling",
            "status": "ok",
            "severity": sev_name,
            "unsafe": is_unsafe,
            "suspicious": is_suspicious,
            "summary": str(safety)[:240],
        }
    except Exception as exc:
        return {"tool": "fickling", "status": "error", "error": str(exc)}

def run_modelscan(path: Path) -> dict:
    try:
        proc = subprocess.run(
            ["modelscan", "-p", str(path), "-r", "json"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        # modelscan exits 1 when it finds issues — do not treat non-zero as error
        raw = proc.stdout.strip()
        if raw.startswith("{"):
            data = json.loads(raw)
            issues = data.get("summary", {}).get("total_issues", 0)
            issues_by_sev = data.get("summary", {}).get("total_issues_by_severity", {})
            return {
                "tool": "modelscan",
                "status": "ok",
                "total_issues": issues,
                "by_severity": issues_by_sev,
            }
        # Fallback if modelscan prints banner + JSON or text
        idx = raw.find("{")
        if idx != -1:
            data = json.loads(raw[idx:])
            issues = data.get("summary", {}).get("total_issues", 0)
            issues_by_sev = data.get("summary", {}).get("total_issues_by_severity", {})
            return {
                "tool": "modelscan",
                "status": "ok",
                "total_issues": issues,
                "by_severity": issues_by_sev,
            }
        return {"tool": "modelscan", "status": "ok", "total_issues": 0, "raw_tail": (raw or proc.stderr)[:180]}
    except Exception as exc:
        return {"tool": "modelscan", "status": "error", "error": str(exc)}

def scan_config_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
        findings = []
        if "auto_map" in data:
            findings.append("auto_map present (triggers custom Python loading when trust_remote_code=True)")
        if data.get("trust_remote_code"):
            findings.append("trust_remote_code explicitly enabled")
        verdict = "suspicious" if findings else "no known issues found"
        return {
            "file": path.name,
            "type": "config_json",
            "verdict": verdict,
            "engines": [{"tool": "config_static_check", "status": "ok", "findings": findings}],
        }
    except Exception as exc:
        return {
            "file": path.name,
            "type": "config_json",
            "verdict": "suspicious",
            "engines": [{"tool": "config_static_check", "status": "error", "error": str(exc)}],
        }

def scan_pickle_file(path: Path) -> dict:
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

    if blocked:
        verdict = "blocked"
    elif suspicious:
        verdict = "suspicious"
    else:
        verdict = "no known issues found"

    return {
        "file": path.name,
        "type": "pickle",
        "verdict": verdict,
        "engines": [ps, fk, ms],
    }

def main():
    parser = argparse.ArgumentParser(description="Static HF model supply-chain scanner")
    parser.add_argument("--dir", default="fixtures", help="Directory to scan")
    parser.add_argument("--out", default="results/scanner-v1.json", help="Output JSON path")
    args = parser.parse_args()

    target_dir = Path(args.dir)
    results = []
    for p in sorted(target_dir.iterdir()):
        if not p.is_file():
            continue
        if p.suffix.lower() in {".pkl", ".pickle", ".pt", ".bin"}:
            results.append(scan_pickle_file(p))
        elif p.suffix.lower() == ".json":
            results.append(scan_config_json(p))

    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scanner": "hf_scan_v1 (picklescan + fickling + modelscan + config_static_check)",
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
    print("=== HF Model Scanner v1 ===")
    for r in results:
        print(f"  {r['file']:30s} -> {r['verdict']}")
    print("Summary:", json.dumps(report["summary"]))

if __name__ == "__main__":
    main()
