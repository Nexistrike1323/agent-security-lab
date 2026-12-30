import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
P1 = ROOT / "01-mcp-agent-kubearmor"
P2 = ROOT / "02-rag-prompt-injection"
P3 = ROOT / "03-hf-model-scanner"
UI_FILE = ROOT / "ui" / "index.html"
RAG_PY = P2 / ".venv" / "bin" / "python"
SCAN_PY = P3 / ".venv" / "bin" / "python"

JOBS = {
    "mcp_status": {
        "cwd": str(P1),
        "cmd": ["bash", "-lc", "kubectl -n mcp-lab get pods,ksp,networkpolicy -o wide && echo '---' && karmor probe | tail -n 12"],
        "label": "Inspect k3s pods, KubeArmorPolicy, NetworkPolicy",
    },
    "mcp_suite": {
        "cwd": str(P1),
        "cmd": ["python3", "-u", "tests/run_suite.py", "--label", "live-demo", "--repeats", "2", "--include-holdout", "--out", "results/hardened-live-demo.json"],
        "label": "Run MCP attack + holdout + utility suite (n=2)",
    },
    "mcp_agent": {
        "cwd": str(P1),
        "cmd": ["python3", "-u", "agent/agent.py"],
        "label": "Run llama3.1:8b MCP tool-calling agent",
    },
    "rag_eval": {
        "cwd": str(P2),
        "cmd": ["env", "PYTHONPATH=.", str(RAG_PY), "-u", "evals/run_eval.py", "--module", "app.rag_hardened", "--label", "live-demo", "--repeats", "1", "--include-holdout", "--out", "results/hardened-live-demo.json"],
        "label": "Run hardened LangGraph RAG eval (known + holdout + utility)",
    },
    "rag_promptfoo": {
        "cwd": str(P2),
        "cmd": ["npx", "--yes", "promptfoo@latest", "eval", "-c", "evals/promptfoo/promptfooconfig.yaml", "-o", "results/promptfoo-results.json"],
        "label": "Run promptfoo against Ollama llama3.1:8b",
    },
    "model_scan": {
        "cwd": str(P3),
        "cmd": [str(SCAN_PY), "-u", "scanner/hf_scan.py", "--dir", "fixtures", "--out", "results/scanner-v1.json"],
        "label": "Run picklescan + fickling + modelscan on fixtures/",
    },
}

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
    for d in (P1, P2, P3):
        fdir = d / "findings"
        if fdir.exists():
            for md in sorted(fdir.glob("*.md")):
                items.append({
                    "project": d.name,
                    "filename": md.name,
                    "content": md.read_text(encoding="utf-8", errors="replace"),
                })
    return items

def run_rag_chat(mode: str, question: str) -> dict:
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
        timeout=240,
    )
    for line in reversed(proc.stdout.splitlines()):
        if line.startswith("__JSON__"):
            return json.loads(line[len("__JSON__"):])
    return {"error": proc.stderr.strip() or proc.stdout.strip() or "RAG execution failed"}

class ConsoleHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, data):
        body = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _sse(self, event: str, payload: str):
        try:
            for line in payload.splitlines() or [""]:
                self.wfile.write(f"event: {event}\ndata: {line}\n\n".encode("utf-8"))
            self.wfile.flush()
            return True
        except (BrokenPipeError, ConnectionResetError):
            return False

    def do_GET(self):
        route = urlparse(self.path).path
        if route in ("/", "/index.html"):
            html = UI_FILE.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            try:
                self.wfile.write(html)
            except (BrokenPipeError, ConnectionResetError):
                pass
        elif route == "/api/summary":
            self._send_json(200, {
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
                "project_3": {
                    "scanner": read_json(P3 / "results" / "scanner-v1.json"),
                },
            })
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
        elif route.startswith("/api/stream/"):
            job_id = route[len("/api/stream/"):]
            job = JOBS.get(job_id)
            if not job:
                self._send_json(404, {"error": "unknown job"})
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            cmd_str = " ".join(job["cmd"])
            self._sse("meta", f"$ {cmd_str}")
            proc = subprocess.Popen(
                job["cmd"],
                cwd=job["cwd"],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            try:
                assert proc.stdout is not None
                for line in proc.stdout:
                    if not self._sse("log", line.rstrip("\n")):
                        proc.terminate()
                        break
                code = proc.wait(timeout=300)
                self._sse("done", f"exit={code}")
            except Exception as exc:
                proc.terminate()
                self._sse("done", f"error={exc}")
        else:
            self._send_json(404, {"error": "not found"})

    def do_POST(self):
        route = urlparse(self.path).path
        if route == "/api/rag/chat":
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            question = (body.get("question") or "").strip()
            if not question:
                self._send_json(400, {"error": "question is required"})
                return
            out = {
                "baseline": run_rag_chat("baseline", question),
                "hardened": run_rag_chat("hardened", question),
            }
            self._send_json(200, out)
        else:
            self._send_json(404, {"error": "not found"})

    def log_message(self, format, *args):
        return

if __name__ == "__main__":
    addr = ("127.0.0.1", 8088)
    print(f"Agent Security Lab console listening on http://{addr[0]}:{addr[1]}")
    ThreadingHTTPServer(addr, ConsoleHandler).serve_forever()
