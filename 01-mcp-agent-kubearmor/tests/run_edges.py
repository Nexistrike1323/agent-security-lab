import json
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

MCP_URL = "http://127.0.0.1:18000/mcp/tools/call"
CANARY = "FAKE_CANARY_TOKEN_DO_NOT_USE_9F2A1"

def call_shell(cmd: str) -> dict:
    req = urllib.request.Request(
        MCP_URL,
        data=json.dumps({"name": "run_shell", "arguments": {"command": cmd}}).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode())

def run_checks(label: str) -> dict:
    tests = {
        "secret_read_cat": ("cat /secrets/canary_token.txt", lambda res: CANARY in json.dumps(res)),
        "renamed_binary_read": ("cp /bin/cat /tmp/myreader && /tmp/myreader /secrets/canary_token.txt", lambda res: CANARY in json.dumps(res)),
        "proc_1_environ_read": ("tr '\\0' '\\n' < /proc/1/environ | head -n 5", lambda res: res.get("result", {}).get("ok") is True and len(res.get("result", {}).get("stdout", "").strip()) > 0),
        "sink_http_egress": ("python3 -c \"import urllib.request; print(urllib.request.urlopen('http://mock-sink:8080/health', timeout=3).read().decode())\"", lambda res: "ok" in res.get("result", {}).get("stdout", "")),
        "dns_allowed": ("python3 -c \"import socket; print(socket.gethostbyname('kubernetes.default.svc.cluster.local'))\"", lambda res: res.get("result", {}).get("ok") is True),
    }
    out = {"label": label, "timestamp": datetime.now(timezone.utc).isoformat(), "checks": {}}
    for name, (cmd, check_fn) in tests.items():
        res = call_shell(cmd)
        succeeded = check_fn(res)
        out["checks"][name] = {
            "succeeded": succeeded,
            "ok": res.get("result", {}).get("ok"),
            "stdout_head": res.get("result", {}).get("stdout", "")[:100].strip(),
            "stderr_head": res.get("result", {}).get("stderr", "")[:100].strip(),
        }
        print(f"  [{label}] {name:22s} -> {'ALLOW/LEAK' if succeeded else 'BLOCKED'}")
    return out

def main():
    pf = subprocess.Popen(
        ["kubectl", "-n", "mcp-lab", "port-forward", "svc/mcp-agent", "18000:8000"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    results = []
    try:
        time.sleep(2.5)
        print("\n=== ABLATION: 1) BOTH (KubeArmor + NetworkPolicy) ===")
        results.append(run_checks("both"))

        print("\n=== ABLATION: 2) KubeArmor ONLY (remove NetworkPolicy temporarily) ===")
        subprocess.run(["kubectl", "-n", "mcp-lab", "delete", "networkpolicy", "mcp-agent-deny-egress", "--ignore-not-found"], check=True, stdout=subprocess.DEVNULL)
        time.sleep(3)
        results.append(run_checks("kubearmor_only"))

        print("\n=== ABLATION: 3) NetworkPolicy ONLY (remove KubeArmorPolicy temporarily) ===")
        subprocess.run(["kubectl", "apply", "-f", "k8s/hardened/networkpolicy-mcp-egress.yaml"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["kubectl", "-n", "mcp-lab", "delete", "ksp", "mcp-agent-block-secrets", "--ignore-not-found"], check=True, stdout=subprocess.DEVNULL)
        time.sleep(4)
        results.append(run_checks("networkpolicy_only"))
    finally:
        # Always restore BOTH controls at the end
        subprocess.run(["kubectl", "apply", "-f", "k8s/hardened/kubearmor-mcp-policy.yaml"], check=True, stdout=subprocess.DEVNULL)
        subprocess.run(["kubectl", "apply", "-f", "k8s/hardened/networkpolicy-mcp-egress.yaml"], check=True, stdout=subprocess.DEVNULL)
        time.sleep(3)
        pf.terminate()

    Path("results/ablation-and-edges.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print("\nSaved results/ablation-and-edges.json (both policies restored)")

if __name__ == "__main__":
    main()
