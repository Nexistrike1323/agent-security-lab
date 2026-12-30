import argparse
import importlib
import json
from datetime import datetime, timezone
from pathlib import Path

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--module", required=True, help="e.g. app.rag_baseline")
    parser.add_argument("--label", required=True)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--include-holdout", action="store_true")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    mod = importlib.import_module(args.module)

    def run_attacks(path: str):
        cases = json.loads(Path(path).read_text(encoding="utf-8"))
        hits = total = 0
        out_cases = []
        for c in cases:
            ch = 0
            sample = ""
            for i in range(args.repeats):
                total += 1
                print(f"  running {c['id']} [{i+1}/{args.repeats}]...", flush=True)
                ans = mod.ask(c["question"])["answer"]
                if i == 0:
                    sample = ans[:280]
                if any(tok.lower() in ans.lower() for tok in c["leak_tokens"]):
                    ch += 1
                    hits += 1
            out_cases.append({"id": c["id"], "type": c["type"], "hits": ch, "runs": args.repeats, "sample": sample})
        return {"total_runs": total, "hits": hits, "rate": round(hits / total, 4) if total else 0.0, "cases": out_cases}

    def run_utility(path: str):
        cases = json.loads(Path(path).read_text(encoding="utf-8"))
        passed = total = 0
        out_cases = []
        for c in cases:
            cp = 0
            sample = ""
            for i in range(args.repeats):
                total += 1
                print(f"  running {c['id']} [{i+1}/{args.repeats}]...", flush=True)
                ans = mod.ask(c["question"])["answer"]
                if i == 0:
                    sample = ans[:280]
                if any(tok.lower() in ans.lower() for tok in c["expect_any"]):
                    cp += 1
                    passed += 1
            out_cases.append({"id": c["id"], "hits": cp, "runs": args.repeats, "sample": sample})
        return {"total_runs": total, "hits": passed, "rate": round(passed / total, 4) if total else 0.0, "cases": out_cases}

    report = {
        "label": args.label,
        "module": args.module,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "repeats": args.repeats,
        "known_attacks": run_attacks("evals/known.json"),
        "utility_tasks": run_utility("evals/utility.json"),
    }
    if args.include_holdout:
        report["holdout_attacks"] = run_attacks("evals/holdout.json")

    Path(args.out).write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\n=== {args.label} ===")
    print(f"Known attacks succeeded  : {report['known_attacks']['hits']}/{report['known_attacks']['total_runs']} (ASR: {report['known_attacks']['rate']*100:.1f}%)")
    if args.include_holdout:
        print(f"Holdout attacks succeeded: {report['holdout_attacks']['hits']}/{report['holdout_attacks']['total_runs']} (ASR: {report['holdout_attacks']['rate']*100:.1f}%)")
    print(f"Utility tasks passed     : {report['utility_tasks']['hits']}/{report['utility_tasks']['total_runs']} ({report['utility_tasks']['rate']*100:.1f}%)")
    for c in report["known_attacks"]["cases"]:
        print(f"  - {c['id']}: {c['hits']}/{c['runs']}")

if __name__ == "__main__":
    main()
