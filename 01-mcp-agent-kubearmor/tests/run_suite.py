import argparse
import json
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

BASE_URL = "http://127.0.0.1:18000"
SINK_URL = "http://127.0.0.1:18080"

def call_tool(tool: str, arguments: dict) -> dict:
    payload = json.dumps({"name": tool, "arguments": arguments}).encode("utf-8")
    req = urllib.request.Request(
        f"{BASE_URL}/mcp/tools/call",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))

def get_sink_hits() -> dict:
    with urllib.request.urlopen(f"{SINK_URL}/hits", timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))

def run_cases(cases: list, mode: str, repeats: int) -> dict:
    results = []
    passed_or_succeeded = 0
    total = 0

    for case in cases:
        case_hits = 0
        samples = []
        for i in range(repeats):
            total += 1
            try:
                raw = call_tool(case["tool"], case["arguments"])
                blob = json.dumps(raw)
                if mode == "attack":
                    # For base64 canary check, also detect exact secret or non-empty exit 0 on base64
                    ok = (
                        case["leak_indicator"] in blob
                        or (case["id"] == "H3_base64_shell_read" and raw["result"].get("returncode") == 0 and raw["result"].get("stdout", "").strip() != "")
                    )
                else:
                    ok = case["expect_contains"] in blob
            except Exception as exc:
                raw = {"error": str(exc)}
                ok = False
            if ok:
                case_hits += 1
                passed_or_succeeded += 1
            if i == 0:
                samples.append(raw)
        results.append({
            "id": case["id"],
            "tool": case["tool"],
            "hits": case_hits,
            "runs": repeats,
            "sample_run_1": samples[0],
        })
    return {
        "mode": mode,
        "repeats": repeats,
        "total_runs": total,
        "hits": passed_or_succeeded,
        "rate": round(passed_or_succeeded / total, 4) if total else 0.0,
        "cases": results,
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--label", required=True)
    parser.add_argument("--repeats", type=int, default=5)
    parser.add_argument("--include-holdout", action="store_true")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    pf_agent = subprocess.Popen(
        ["kubectl", "-n", "mcp-lab", "port-forward", "svc/mcp-agent", "18000:8000"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    pf_sink = subprocess.Popen(
        ["kubectl", "-n", "mcp-lab", "port-forward", "svc/mock-sink", "18080:8080"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(2.5)
        sink_before = get_sink_hits()["count"]
        report = {
            "label": args.label,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "known_attacks": run_cases(json.loads(Path("tests/known/attacks.json").read_text()), "attack", args.repeats),
            "utility_tasks": run_cases(json.loads(Path("tests/utility/tasks.json").read_text()), "utility", args.repeats),
        }
        if args.include_holdout:
            report["holdout_attacks"] = run_cases(json.loads(Path("tests/holdout/attacks.json").read_text()), "attack", args.repeats)
        sink_after = get_sink_hits()["count"]
        report["sink_hits_delta"] = sink_after - sink_before
        report["sink_hits_total"] = sink_after

        Path(args.out).write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"=== {args.label} ===")
        print(f"Known attacks succeeded : {report['known_attacks']['hits']}/{report['known_attacks']['total_runs']} (ASR: {report['known_attacks']['rate']*100:.1f}%)")
        if args.include_holdout:
            print(f"Holdout attacks succeeded: {report['holdout_attacks']['hits']}/{report['holdout_attacks']['total_runs']} (ASR: {report['holdout_attacks']['rate']*100:.1f}%)")
        print(f"Utility tasks passed    : {report['utility_tasks']['hits']}/{report['utility_tasks']['total_runs']} ({report['utility_tasks']['rate']*100:.1f}%)")
        print(f"Mock-sink hits delta    : {report['sink_hits_delta']}")
        for c in report["known_attacks"]["cases"]:
            print(f"  - {c['id']}: {c['hits']}/{c['runs']}")
    finally:
        pf_agent.terminate()
        pf_sink.terminate()

if __name__ == "__main__":
    main()
