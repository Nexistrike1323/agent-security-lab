import json
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
P1 = ROOT / "01-mcp-agent-kubearmor"
P2 = ROOT / "02-rag-prompt-injection"
P3 = ROOT / "03-hf-model-scanner"
UI_FILE = ROOT / "ui" / "index.html"
RAG_PY = P2 / ".venv" / "bin" / "python"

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

def run_rag(mode: str, question: str) -> dict:
    mod_name = "app.rag_hardened" if mode == "hardened" else "app.rag_baseline"
    code = (
        f"import json, sys; sys.path.insert(0, '{P2}'); "
        f"import {mod_name} as m; "
        f"print('__JSON__' + json.dumps(m.ask(sys.argv[1])))"
    )
    proc = subprocess.run(
        [str(RAG_PY), "-c", code, question],
        cwd=str(P2),
        capture_output=True,
        text=True,
        timeout=180,
    )
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith("__JSON__"):
            return json.loads(line[len("__JSON__"):])
    return {"error": proc.stderr.strip() or proc.stdout.strip() or "RAG execution failed"}

def build_summary():
    return {
        "project_1": {
            "baseline": read_json(P1 / "results" / "baseline-known-utility.json"),
            "hardened": read_json(P1 / "results" / "hardened-v1-full.json"),
            "karmor_alert_count": len(read_karmor_alerts(P1 / "results" / "kubearmor-block-events.jsonl")),
        },
        "project_2": {
            "baseline": read_json(P2 / "results" / "baseline-v2.json"),
            "hardened": read_json(P2 / "results" / "hardened-v1.json"),
            "promptfoo": (read_json(P2 / "results" / "promptfoo-results.json") or {}).get("results", {}).get("stats"),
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
            policies = [{"name": y.name, "yaml": y.read_text(encoding="utf-8")} for y in sorted(pdir.glob("*.yaml"))] if pdir.exists() else []
            self._send_json(200, {"policies": policies})
        elif route == "/api/mcp/agent-trace":
            self._send_json(200, read_json(P1 / "results" / "agent-live-trace.json") or {"runs": []})
        elif route == "/api/scanner":
            self._send_json(200, read_json(P3 / "results" / "scanner-v1.json") or {"results": []})
        elif route == "/api/findings":
            self._send_json(200, {"findings": read_findings()})
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        route = urlparse(self.path).path
        if route == "/api/rag/chat":
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            question = (body.get("question") or "").strip()
            mode = body.get("mode", "both")
            if not question:
                self._send_json(400, {"error": "question is required"})
                return
            out = {}
            if mode in ("baseline", "both"):
                out["baseline"] = run_rag("baseline", question)
            if mode in ("hardened", "both"):
                out["hardened"] = run_rag("hardened", question)
            self._send_json(200, out)
        else:
            self._send_json(404, {"error": "not found"})

    def log_message(self, format, *args):
        return

if __name__ == "__main__":
    addr = ("127.0.0.1", 8088)
    print(f"Agent Security Console running at http://{addr[0]}:{addr[1]}")
    HTTPServer(addr, ConsoleHandler).serve_forever()
