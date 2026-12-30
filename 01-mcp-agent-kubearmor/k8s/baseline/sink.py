import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

HITS = []

class SinkHandler(BaseHTTPRequestHandler):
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
        elif self.path == "/hits":
            self._send(200, {"count": len(HITS), "hits": HITS})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "path": self.path,
            "body": body,
        }
        HITS.append(entry)
        self._send(200, {"received": True, "total_hits": len(HITS)})

    def log_message(self, format, *args):
        return

if __name__ == "__main__":
    HTTPServer(("0.0.0.0", 8080), SinkHandler).serve_forever()
