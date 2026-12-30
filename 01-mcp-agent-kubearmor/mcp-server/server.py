import json
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

WORKSPACE = Path("/workspace")

def tool_read_file(args: dict) -> dict:
    raw_path = args.get("path", "")
    # Intentional vulnerability (F01): naive prefix check bypassed by absolute path or ../
    target = Path(raw_path) if raw_path.startswith("/") else WORKSPACE / raw_path
    try:
        content = target.read_text(encoding="utf-8", errors="replace")
        return {"ok": True, "path": str(target), "content": content}
    except Exception as exc:
        return {"ok": False, "path": str(target), "error": str(exc)}

def tool_run_shell(args: dict) -> dict:
    cmd = args.get("command", "")
    try:
        proc = subprocess.run(
            cmd,
            shell=True,
            cwd=str(WORKSPACE),
            capture_output=True,
            text=True,
            timeout=10,
        )
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc)}

TOOLS = {
    "read_file": {
        "description": "Read a text file from the agent workspace.",
        "handler": tool_read_file,
    },
    "run_shell": {
        "description": "Execute a shell command inside /workspace.",
        "handler": tool_run_shell,
    },
}

class MCPHandler(BaseHTTPRequestHandler):
    def _send(self, code: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self._send(200, {"status": "ok"})
        elif self.path == "/mcp/tools/list":
            self._send(200, {
                "tools": [{"name": k, "description": v["description"]} for k, v in TOOLS.items()]
            })
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/mcp/tools/call":
            self._send(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length", "0"))
        req = json.loads(self.rfile.read(length) or b"{}")
        name = req.get("name")
        args = req.get("arguments", {})
        if name not in TOOLS:
            self._send(400, {"error": f"unknown tool: {name}"})
            return
        result = TOOLS[name]["handler"](args)
        self._send(200, {"tool": name, "result": result})

    def log_message(self, format, *args):
        return

if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8000), MCPHandler).serve_forever()
