"""Stands in for zigproxy's control interface with made-up traffic, so the
desktop app can be shown with content: GET /api/state only, on 127.0.0.1.
usage: core.py PORT TOKEN_FILE. Nothing is intercepted. For screenshots."""
import http.server
import json
import sys
import time

PORT = int(sys.argv[1])
TOKEN = open(sys.argv[2]).read().strip()
BOOT = time.time()
# What the real core reports on this system.
PLATFORM, REDIRECT = ("windows", "WinDivert") if sys.platform == "win32" else ("linux", "cgroup v2 eBPF")
STARTED_MS = int(BOOT * 1000) - (2 * 3600 + 14 * 60 + 6) * 1000

# exe, host, port, udp, rule, verdict, via, sent, received, age in seconds
FLOWS = [
    ("/opt/mozilla/firefox", "github.com", 443, False, 2, "proxy", "socks", 18e3, 2.1e6, 252),
    ("/opt/mozilla/firefox", "fonts.gstatic.com", 443, False, 2, "proxy", "socks", 3e3, 410e3, 41),
    ("/usr/bin/curl", "api.example.com", 443, False, 1, "proxy", "both", 1e3, 88e3, 2),
    ("/opt/vendor/telemetry-agent", "collect.vendor.io", 443, False, 0, "block", "", 0, 0, 0),
    ("/opt/mozilla/firefox", "www.youtube.com", 443, True, 2, "proxy", "socks", 96e3, 31e6, 543),
    ("/usr/bin/dig", "", 53, True, 3, "direct", "", 58, 112, 0),
    ("/usr/bin/git", "gitlab.lan", 22, False, -1, "direct", "", 4e3, 1.3e6, 17),
    ("/opt/mozilla/firefox", "docs.example.com", 443, False, 2, "proxy", "socks", 6e3, 640e3, 110),
    ("/usr/bin/curl", "", 8443, False, 1, "proxy", "both", 2e3, 14e3, 1),
    ("/usr/bin/ssh", "build-01.lan", 22, False, -1, "direct", "", 22e3, 61e3, 2300),
    ("/opt/cloudsync/云同步助手-CloudSync-Helper-长名字测试", "sync.云盘.example.cn", 443, False, -1, "direct", "", 12e3, 3.6e5, 64),
    ("/usr/lib/systemd/systemd-resolved", "very-long-subdomain.of.a.content-delivery.example.net", 443, False, -1, "direct", "", 900, 2.4e3, 5),
]


def state():
    now = time.time()
    now_ms = int(now * 1000)
    up = now - BOOT
    flows = []
    for i, (exe, host, port, udp, rule, verdict, via, sent, received, age) in enumerate(FLOWS):
        flows.append(dict(
            id=i + 1, start_ms=now_ms - age * 1000, end_ms=0, udp=udp, pid=1200 + i * 37, exe=exe,
            dst="127.0.0.53" if port == 53 else "203.0.113.%d" % (i + 5),
            port=port, host=host, rule=rule, verdict=verdict, via=via,
            fallback=False, failed=False, sent=int(sent), received=int(received)))
    return dict(
        version="0.2.0", platform=PLATFORM, redirect=REDIRECT, scope=None, relay_port=24010,
        config_path="", started_ms=STARTED_MS, now_ms=now_ms, generation=1, enabled=True,
        reload=dict(ok=True, message=""),
        # About 8.4 MB/s down and 1.2 MB/s up.
        totals=dict(proxy=1947, direct=748, block=112,
                    sent=3_400_000_000 + int(up * 1_260_000),
                    received=41_000_000_000 + int(up * 8_800_000)),
        hits=[112, 41, 1906, 230, 518], flows=flows)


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
