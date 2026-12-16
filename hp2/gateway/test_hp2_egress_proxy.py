#!/usr/bin/env python3
"""Unit & loopback integration tests for hp2_egress_proxy.py."""
from __future__ import annotations

import hashlib
import http.client
import http.server
import json
import os
import socket
import socketserver
import struct
import tempfile
import threading
import unittest
from pathlib import Path

import hp2_egress_proxy as proxy


def _build_tls_client_hello(hostname: str) -> bytes:
    host_b = hostname.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(host_b)) + host_b
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    exts = struct.pack("!H", len(sni_ext)) + sni_ext
    body = (
        b"\x03\x03"          # TLS 1.2
        + b"\x11" * 32       # random
        + b"\x00"            # session id len 0
        + b"\x00\x02\x13\x01"  # 1 cipher suite
        + b"\x01\x00"        # 1 compression method
        + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _build_dns_query(domain: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    return hdr + qname + struct.pack("!HH", qtype, 1)


def _build_dns_reply(query: bytes, ip_str: str) -> bytes:
    txid = query[:2]
    question = query[12:]
    hdr = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
    ans = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(ip_str)
    return hdr + question + ans


class TestSecurityHelpers(unittest.TestCase):
    def test_is_public_ip_blocks_private_and_metadata(self) -> None:
        blocked = [
            "127.0.0.1",
            "10.20.0.10",
            "10.99.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "::ffff:169.254.169.254",
            "::ffff:10.99.0.1",
            "not-an-ip",
        ]
        for ip in blocked:
            self.assertFalse(proxy.is_public_ip(ip), f"should block {ip}")

    def test_is_public_ip_allows_global(self) -> None:
        for ip in ("1.1.1.1", "8.8.8.8", "93.184.216.34", "194.110.169.141"):
            self.assertTrue(proxy.is_public_ip(ip), f"should allow {ip}")

    def test_tls_sni_extraction(self) -> None:
        hello = _build_tls_client_hello("cdn.attacker.example")
        self.assertEqual(proxy.extract_tls_sni(hello), "cdn.attacker.example")
        self.assertEqual(proxy.extract_tls_sni(b"GET / HTTP/1.1\r\n"), "")

    def test_dns_question_and_answer_parsing(self) -> None:
        q = _build_dns_query("drop.evil.example")
        qname, qtype = proxy.parse_dns_question(q)
        self.assertEqual(qname, "drop.evil.example")
        self.assertEqual(qtype, 1)
        rep = _build_dns_reply(q, "169.254.169.254")
        self.assertEqual(proxy.parse_dns_answer_ips(rep), ["169.254.169.254"])

    def test_magic_detection(self) -> None:
        self.assertEqual(proxy.detect_magic(b"\x7fELF\x02\x01\x01"), "elf")
        self.assertEqual(proxy.detect_magic(b"#!/bin/sh\nwget http://x"), "script")
        self.assertEqual(proxy.detect_magic(b"wget http://x/a && chmod +x a"), "shell_text")


class _StubUpstreamHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:
        if self.path == "/stage2.sh":
            body = b"#!/bin/sh\necho pwned\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/huge.bin":
            body = b"A" * 5000
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()


class TestProxyIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.tmp = Path(self.td.name)
        self.upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _StubUpstreamHandler)
        self.up_port = self.upstream.server_address[1]
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.upstream.shutdown()
        self.upstream.server_close()
        self.td.cleanup()

    def _read_logs(self, log_path: Path) -> list[dict]:
        return [json.loads(line) for line in log_path.read_text().splitlines() if line.strip()]

    def test_http_get_quarantine_post_block_oversize_and_circuit_breaker(self) -> None:
        log_path = self.tmp / "egress.jsonl"
        q_dir = self.tmp / "quarantine"
        cfg = proxy.ProxyConfig(
            bind_host="127.0.0.1",
            http_port=0,
            log_path=log_path,
            quarantine_dir=q_dir,
            rate_bytes_per_sec=0,
            max_response_bytes=1024,
            max_req_per_hour=2,
            max_bytes_per_day=100_000,
            allow_explicit_proxy_target=True,
            allow_private_targets_for_test=True,
        )
        logger = proxy.JsonLogger(log_path)
        quota = proxy.QuotaGuard(cfg)
        qstore = proxy.QuarantineStore(q_dir, cfg.quarantine_max_bytes)
        srv = proxy.ControlledHttpServer(("127.0.0.1", 0), cfg, logger, quota, qstore)
        p_port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            # 1. GET stage2.sh -> 200 + quarantined mode 0400
            c = http.client.HTTPConnection("127.0.0.1", p_port, timeout=5)
            c.request("GET", f"http://127.0.0.1:{self.up_port}/stage2.sh", headers={"User-Agent": "curl/8.0"})
            r = c.getresponse()
            body = r.read()
            c.close()
            self.assertEqual(r.status, 200)
            self.assertEqual(body, b"#!/bin/sh\necho pwned\n")
            sha = hashlib.sha256(body).hexdigest()
            qfile = q_dir / sha
            self.assertTrue(qfile.is_file())
            self.assertEqual(os.stat(qfile).st_mode & 0o777, 0o400)

            # 2. POST -> blocked 403 (does not consume request quota)
            c = http.client.HTTPConnection("127.0.0.1", p_port, timeout=5)
            c.request("POST", f"http://127.0.0.1:{self.up_port}/stage2.sh", body=b"exfil")
            r = c.getresponse()
            r.read()
            c.close()
            self.assertEqual(r.status, 403)

            # 3. Oversized file -> blocked 502 (consumes 2nd hourly request slot)
            c = http.client.HTTPConnection("127.0.0.1", p_port, timeout=5)
            c.request("GET", f"http://127.0.0.1:{self.up_port}/huge.bin")
            r = c.getresponse()
            r.read()
            c.close()
            self.assertEqual(r.status, 502)

            # 4. 3rd allowed-method request -> trips hourly circuit breaker (503)
            c = http.client.HTTPConnection("127.0.0.1", p_port, timeout=5)
            c.request("GET", f"http://127.0.0.1:{self.up_port}/stage2.sh")
            r = c.getresponse()
            r.read()
            c.close()
            self.assertEqual(r.status, 503)

            logs = self._read_logs(log_path)
            evs = [e["event_type"] for e in logs]
            self.assertIn("http_download", evs)
            self.assertIn("proxy_blocked", evs)
            self.assertIn("circuit_breaker_tripped", evs)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_private_destination_blocked_in_production_mode(self) -> None:
        log_path = self.tmp / "egress_prod.jsonl"
        cfg = proxy.ProxyConfig(
            bind_host="127.0.0.1",
            http_port=0,
            log_path=log_path,
            quarantine_dir=self.tmp / "q2",
            allow_explicit_proxy_target=True,
            allow_private_targets_for_test=False,
        )
        srv = proxy.ControlledHttpServer(
            ("127.0.0.1", 0), cfg, proxy.JsonLogger(log_path),
            proxy.QuotaGuard(cfg), proxy.QuarantineStore(cfg.quarantine_dir, cfg.quarantine_max_bytes),
        )
        p_port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            c = http.client.HTTPConnection("127.0.0.1", p_port, timeout=5)
            c.request("GET", "http://169.254.169.254/computeMetadata/v1/")
            r = c.getresponse()
            r.read()
            c.close()
            self.assertEqual(r.status, 403)
            logs = self._read_logs(log_path)
            self.assertEqual(logs[-1]["reason"], "non_public_destination")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_dns_rebinding_private_ip_refused(self) -> None:
        log_path = self.tmp / "dns.jsonl"

        class _FakeUpDns(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                q, sock = self.request
                qname, _ = proxy.parse_dns_question(q)
                ip = "169.254.169.254" if qname == "rebind.evil.example" else "93.184.216.34"
                sock.sendto(_build_dns_reply(q, ip), self.client_address)

        up_dns = socketserver.ThreadingUDPServer(("127.0.0.1", 0), _FakeUpDns)
        up_port = up_dns.server_address[1]
        threading.Thread(target=up_dns.serve_forever, daemon=True).start()

        cfg = proxy.ProxyConfig(
            bind_host="127.0.0.1",
            dns_port=0,
            dns_upstream="127.0.0.1",
            dns_upstream_port=up_port,
            log_path=log_path,
            allow_private_targets_for_test=False,
        )
        dns_srv = proxy.ControlledDnsServer(("127.0.0.1", 0), cfg, proxy.JsonLogger(log_path), proxy.QuotaGuard(cfg))
        d_port = dns_srv.server_address[1]
        threading.Thread(target=dns_srv.serve_forever, daemon=True).start()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(5)
                # Public answer allowed
                s.sendto(_build_dns_query("ok.example"), ("127.0.0.1", d_port))
                rep, _ = s.recvfrom(4096)
                self.assertEqual(proxy.parse_dns_answer_ips(rep), ["93.184.216.34"])
                # Private answer refused
                s.sendto(_build_dns_query("rebind.evil.example"), ("127.0.0.1", d_port))
                rep2, _ = s.recvfrom(4096)
                rcode = struct.unpack("!H", rep2[2:4])[0] & 0x0F
                self.assertEqual(rcode, 5)  # REFUSED
            logs = self._read_logs(log_path)
            self.assertEqual(logs[0]["event_type"], "dns_query")
            self.assertEqual(logs[1]["event_type"], "proxy_blocked")
            self.assertEqual(logs[1]["reason"], "dns_rebind_private_ip")
        finally:
            dns_srv.shutdown()
            dns_srv.server_close()
            up_dns.shutdown()
            up_dns.server_close()

    def test_https_sni_tunnel_and_upload_cap(self) -> None:
        log_path = self.tmp / "https.jsonl"

        class _EchoServer(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                data = self.request.recv(4096)
                if data:
                    self.request.sendall(b"TLS_SERVER_HELLO_OK")

        up_tls = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _EchoServer)
        up_port = up_tls.server_address[1]
        threading.Thread(target=up_tls.serve_forever, daemon=True).start()

        cfg = proxy.ProxyConfig(
            bind_host="127.0.0.1",
            https_port=0,
            log_path=log_path,
            rate_bytes_per_sec=0,
            max_https_up_bytes=4096,
            allow_private_targets_for_test=True,
        )
        https_srv = proxy.ControlledHttpsServer(
            ("127.0.0.1", 0), cfg, proxy.JsonLogger(log_path),
            proxy.QuotaGuard(cfg), test_dst=("127.0.0.1", up_port),
        )
        h_port = https_srv.server_address[1]
        threading.Thread(target=https_srv.serve_forever, daemon=True).start()
        try:
            with socket.create_connection(("127.0.0.1", h_port), timeout=5) as c:
                c.sendall(_build_tls_client_hello("payload.example.net"))
                reply = c.recv(1024)
            self.assertEqual(reply, b"TLS_SERVER_HELLO_OK")
            # wait briefly for handler thread to flush log
            import time
            time.sleep(0.1)
            logs = self._read_logs(log_path)
            self.assertEqual(logs[-1]["event_type"], "https_tunnel")
            self.assertEqual(logs[-1]["sni"], "payload.example.net")
        finally:
            https_srv.shutdown()
            https_srv.server_close()
            up_tls.shutdown()
            up_tls.server_close()

    def test_quarantine_index_and_raw_case_method_not_allowed(self) -> None:
        log_path = self.tmp / "egress_case.jsonl"
        q_dir = self.tmp / "q_case"
        cfg = proxy.ProxyConfig(
            bind_host="127.0.0.1",
            http_port=0,
            log_path=log_path,
            quarantine_dir=q_dir,
            rate_bytes_per_sec=0,
            allow_explicit_proxy_target=True,
            allow_private_targets_for_test=True,
        )
        srv = proxy.ControlledHttpServer(
            ("127.0.0.1", 0), cfg, proxy.JsonLogger(log_path),
            proxy.QuotaGuard(cfg), proxy.QuarantineStore(q_dir, cfg.quarantine_max_bytes),
        )
        p_port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            # 1. GET stage2.sh writes sample + index.jsonl metadata
            c = http.client.HTTPConnection("127.0.0.1", p_port, timeout=5)
            c.request("GET", f"http://127.0.0.1:{self.up_port}/stage2.sh", headers={"User-Agent": "wget/1.21"})
            r = c.getresponse()
            body = r.read()
            c.close()
            self.assertEqual(r.status, 200)
            idx_path = q_dir / "index.jsonl"
            self.assertTrue(idx_path.is_file())
            idx_rows = [json.loads(l) for l in idx_path.read_text().splitlines() if l.strip()]
            self.assertEqual(len(idx_rows), 1)
            self.assertEqual(idx_rows[0]["sha256"], hashlib.sha256(body).hexdigest())
            self.assertEqual(idx_rows[0]["magic"], "script")
            self.assertEqual(idx_rows[0]["ua"], "wget/1.21")

            # 2. Non-HTTP Stratum-like line preserves original mixed case in method_not_allowed log
            mixed = '{"login":"84EfCFBMbnRRAUqJ"}'
            with socket.create_connection(("127.0.0.1", p_port), timeout=5) as s:
                s.sendall(f"{mixed} http://127.0.0.1:{self.up_port}/ HTTP/1.1\r\nHost: x\r\n\r\n".encode())
                resp = s.recv(1024)
            self.assertIn(b"403 Forbidden", resp)
            logs = self._read_logs(log_path)
            self.assertEqual(logs[-1]["reason"], "method_not_allowed")
            self.assertEqual(logs[-1]["method"], mixed)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_decoupled_http_https_and_per_domain_dns_quotas(self) -> None:
        cfg = proxy.ProxyConfig(
            max_req_per_hour=2,
            max_https_req_per_hour=3,
            max_https_per_dst_hour=2,
            max_dns_per_hour=5,
            max_dns_per_domain_hour=2,
        )
        q = proxy.QuotaGuard(cfg)
        # Exhaust one HTTPS pool destination (2/2) -> 3rd blocked by per-dst cap
        self.assertEqual(q.allow_request("https", "107.167.83.34:443"), (True, "", False))
        self.assertEqual(q.allow_request("https", "107.167.83.34:443"), (True, "", False))
        self.assertEqual(q.allow_request("https", "107.167.83.34:443"), (False, "hourly_dst_requests_exceeded", False))
        # A different HTTPS destination still gets the remaining HTTPS slot (3/3), then global HTTPS trips
        self.assertEqual(q.allow_request("https", "216.239.32.174:443"), (True, "", False))
        self.assertEqual(q.allow_request("https", "216.239.34.174:443"), (False, "hourly_https_requests_exceeded", True))
        # HTTP GET quota is completely unaffected by HTTPS saturation
        self.assertEqual(q.allow_request("http", "198.51.100.10:80"), (True, "", False))
        self.assertEqual(q.allow_request("http", "198.51.100.10:80"), (True, "", False))
        self.assertEqual(q.allow_request("http", "198.51.100.10:80"), (False, "hourly_requests_exceeded", True))
        # Exhausting one noisy DNS domain does not starve a new domain
        self.assertEqual(q.allow_dns("pool.supportxmr.com"), (True, ""))
        self.assertEqual(q.allow_dns("pool.supportxmr.com"), (True, ""))
        self.assertEqual(q.allow_dns("pool.supportxmr.com"), (False, "hourly_domain_dns_exceeded"))
        self.assertEqual(q.allow_dns("stage2.attacker.example"), (True, ""))


if __name__ == "__main__":
    unittest.main()
