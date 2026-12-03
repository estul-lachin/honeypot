#!/usr/bin/env python3
"""Honeypot #2 Experiment 4: passive/low-interaction HTTP decoy (H2-40).

Listens on TCP 80, serves convincing static responses for common web targets
(generic login, WordPress, phpMyAdmin), never executes attacker input or reads
requested files from disk, and logs every request as one JSON line to
/var/log/hp2-web/requests.jsonl for Wazuh (rules 100230-100236).
"""
import datetime
import json
import os
import signal
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LISTEN_HOST = "0.0.0.0"
LISTEN_PORT = 80
LOG_PATH = "/var/log/hp2-web/requests.jsonl"
MAX_BODY = 4096
MAX_HEADERS = 1024

LOG_LOCK = threading.Lock()

LOGIN_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Portal Sign In</title></head>
<body><h1>Internal Portal</h1>
<form method="POST" action="/login">
  <label>Username <input name="username" type="text"></label><br>
  <label>Password <input name="password" type="password"></label><br>
  <button type="submit">Sign in</button>
</form></body></html>
"""

WP_LOGIN_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Log In &lsaquo; Site &#8212; WordPress</title></head>
<body class="login">
<form name="loginform" id="loginform" action="/wp-login.php" method="post">
  <p><label for="user_login">Username or Email Address</label><input type="text" name="log" id="user_login"></p>
  <p><label for="user_pass">Password</label><input type="password" name="pwd" id="user_pass"></p>
  <p><input type="submit" name="wp-submit" value="Log In"></p>
</form></body></html>
"""

PMA_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>phpMyAdmin</title></head>
<body><h1>Welcome to phpMyAdmin</h1>
<form method="post" action="/phpmyadmin/index.php" name="login_form">
  <input type="text" name="pma_username" placeholder="Username">
  <input type="password" name="pma_password" placeholder="Password">
  <input type="submit" value="Log in">
</form></body></html>
"""

NOT_FOUND_HTML = "<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1><hr><center>nginx/1.22.1</center></body></html>\n"


def log_event(record: dict) -> None:
    line = json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n"
    with LOG_LOCK:
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()


class DecoyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "nginx/1.22.1"
    sys_version = ""

    def log_message(self, fmt, *args):
        # Silence default stderr access log; structured JSON goes to LOG_PATH.
        return

    def _handle(self) -> None:
        self.connection.settimeout(10.0)
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path or "/"
        query = parsed.query

        length = 0
        raw_cl = self.headers.get("Content-Length")
        if raw_cl and raw_cl.isdigit():
            length = min(int(raw_cl), MAX_BODY)
        body_bytes = b""
        if length > 0:
            try:
                body_bytes = self.rfile.read(length)
            except Exception:
                body_bytes = b""

        body_text = body_bytes.decode("utf-8", errors="replace")
        hdr_summary = "; ".join(f"{k}: {v}" for k, v in self.headers.items())[:MAX_HEADERS]

        lp = path.lower()
        if lp in ("/", "/index.php", "/index.html", "/login", "/login.php", "/admin", "/admin/", "/admin/login"):
            status, payload = 200, LOGIN_HTML
        elif "wp-login" in lp or "wp-admin" in lp:
            status, payload = 200, WP_LOGIN_HTML
        elif "phpmyadmin" in lp or lp.startswith("/pma"):
            status, payload = 200, PMA_HTML
        elif lp == "/robots.txt":
            status, payload = 200, "User-agent: *\nDisallow: /admin/\nDisallow: /wp-admin/\n"
        else:
            status, payload = 404, NOT_FOUND_HTML

        rec = {
            "hp2_web": True,
            "ts": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "srcip": self.client_address[0],
            "method": self.command,
            "path": path[:512],
            "query": query[:1024],
            "host": (self.headers.get("Host") or "")[:256],
            "ua": (self.headers.get("User-Agent") or "")[:512],
            "ctype": (self.headers.get("Content-Type") or "")[:256],
            "headers": hdr_summary,
            "body": body_text,
            "status": status,
        }
        try:
            log_event(rec)
        except Exception as exc:
            print(f"hp2-webtrap log error: {exc}", file=sys.stderr, flush=True)

        encoded = payload.encode("utf-8")
        ctype = "text/plain; charset=utf-8" if lp == "/robots.txt" else "text/html; charset=utf-8"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("X-Powered-By", "PHP/8.1.27")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            try:
                self.wfile.write(encoded)
            except Exception:
                pass

    def do_GET(self): self._handle()
    def do_POST(self): self._handle()
    def do_HEAD(self): self._handle()
    def do_PUT(self): self._handle()
    def do_DELETE(self): self._handle()
    def do_OPTIONS(self): self._handle()
    def do_PATCH(self): self._handle()


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64


def main() -> int:
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    srv = ReusableThreadingHTTPServer((LISTEN_HOST, LISTEN_PORT), DecoyHandler)

    def _stop(signum, frame):
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    srv.serve_forever()
    srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
