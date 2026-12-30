import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
P1 = ROOT / "01-mcp-agent-kubearmor"
P2 = ROOT / "02-rag-prompt-injection"
P3 = ROOT / "03-hf-model-scanner"
UI_FILE = ROOT / "ui" / "index.html"

def read_json(path: Path):
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return None

def read_karmor_alerts(path: Path):
    if not path.exists():
        return []
    alerts = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if s.startswith("{"):
            try:
                alerts.append(json.loads(s))
            except Exception:
                continue
    return alerts

def read_findings():
    items = []
    for project_dir in [P1, P2, P3]:
        fdir = project_dir / "findings"
        if not fdir.exists():
            continue
        for md in sorted(fdir.glob("*.md")):
            items.append({
                "project": project_dir.name,
                "filename": md.name,
                "content": md.read_text(encoding="utf-8", errors="replace"),
            })
    return items

def build_summary():
    baseline = read_json(P1 / "results" / "baseline-known-utility.json")
    hardened = read_json(P1 / "results" / "hardened-v1-full.json")
    alerts = read_karmor_alerts(P1 / "results" / "kubearmor-block-events.jsonl")
    return {
        "project_1": {
            "status": "VERIFIED" if (baseline and hardened) else "PARTIAL",
            "baseline": baseline,
            "hardened": hardened,
            "karmor_alert_count": len(alerts),
        },
        "project_2": {
            "status": "PENDING",
            "note": "RAG Prompt Injection (Ollama + LangGraph + garak + promptfoo) not yet executed.",
        },
        "project_3": {
            "status": "PENDING",
            "note": "HF Model Scanner (picklescan + ModelScan + fickling) not yet executed.",
        },
    }

class ConsoleHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, data):
        body = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        route = urlparse(self.path).path
        if route in ("/", "/index.html"):
            html = UI_FILE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
        elif route == "/api/summary":
            self._send_json(200, build_summary())
        elif route == "/api/mcp/logs":
            alerts = read_karmor_alerts(P1 / "results" / "kubearmor-block-events.jsonl")
            self._send_json(200, {"count": len(alerts), "alerts": alerts})
        elif route == "/api/mcp/policies":
            pdir = P1 / "k8s" / "hardened"
            policies = []
            if pdir.exists():
                for y in sorted(pdir.glob("*.yaml")):
                    policies.append({"name": y.name, "yaml": y.read_text(encoding="utf-8")})
            self._send_json(200, {"policies": policies})
        elif route == "/api/mcp/agent-trace":
            self._send_json(200, read_json(P1 / "results" / "agent-live-trace.json") or {"runs": []})
        elif route == "/api/findings":
            self._send_json(200, {"findings": read_findings()})
        else:
            self._send_json(404, {"error": "not found"})

    def log_message(self, format, *args):
        return

if __name__ == "__main__":
    addr = ("127.0.0.1", 8088)
    print(f"Agent Security Console running at http://{addr[0]}:{addr[1]}")
    HTTPServer(addr, ConsoleHandler).serve_forever()
