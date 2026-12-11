"""Stands in for zigproxy's control interface with the made-up traffic in
state.json, so the desktop app can be shown with content: GET /api/state
only, on 127.0.0.1. usage: core.py PORT TOKEN_FILE. Nothing is
intercepted. For screenshots."""
import http.server
import json
import os
import sys
import time

PORT = int(sys.argv[1])
TOKEN = open(sys.argv[2]).read().strip()
SAMPLE = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "state.json"), encoding="utf-8"))
BOOT = time.time()
# What the real core reports on this system.
PLATFORM, REDIRECT = ("windows", "WinDivert") if sys.platform == "win32" else ("linux", "cgroup v2 eBPF")


def state():
    now = time.time()
    now_ms = int(now * 1000)
    up = now - BOOT
    s = json.loads(json.dumps(SAMPLE["state"]))
    s.update(platform=PLATFORM, redirect=REDIRECT, now_ms=now_ms,
             started_ms=now_ms - SAMPLE["uptime_s"] * 1000)
    s["totals"]["sent"] += int(up * SAMPLE["rate"]["sent_per_s"])
    s["totals"]["received"] += int(up * SAMPLE["rate"]["received_per_s"])
    for f in s["flows"]:
        f["start_ms"] = now_ms - f.pop("age_s") * 1000
        f["end_ms"] = 0
    return s


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = json.dumps(state()).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


http.server.HTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
