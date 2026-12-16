#!/usr/bin/env python3
"""Honeypot #2 Phase 2 (H2-02 / H2-03): Controlled egress proxy & DNS forwarder on Gateway.

Runs on hp2-gateway (10.99.0.1) as unprivileged user hp2proxy (0 Linux capabilities).
Gateway keeps net.ipv4.ip_forward=0; nftables redirects policy-routed TCP 80/443 and
UDP/TCP 53 traffic from web01 (10.99.0.2) over wg0 to local ports 18080 / 18443 / 10053.

Security invariants:
- Hard deny all non-public destinations (RFC1918, loopback, link-local / GCP metadata
  169.254.169.254, CGNAT 100.64/10, multicast, reserved, IPv6-mapped private IPs).
- HTTP allows GET and HEAD only (blocks POST/PUT/DELETE/PATCH/CONNECT).
- Strict per-connection bandwidth throttle, per-file byte limit, HTTPS upload cap,
  hourly request cap, and daily download cap with automatic circuit breaker.
- Automatically quarantines downloaded HTTP payloads as mode 0400 under
  /var/lib/hp2-quarantine/<sha256> (never executed, bounded total size).
- Emits single-line JSON events (hp2_proxy=true) for Wazuh rules 100260-100264.
"""
from __future__ import annotations

import argparse
import collections
import dataclasses
import hashlib
import http.client
import ipaddress
import json
import os
import select
import signal
import socket
import socketserver
import struct
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SO_ORIGINAL_DST = 80  # Linux <linux/netfilter_ipv4.h>
ALLOWED_HTTP_METHODS = frozenset({"GET", "HEAD"})
HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "proxy-connection",
})


@dataclasses.dataclass
class ProxyConfig:
    bind_host: str = "10.99.0.1"
    http_port: int = 18080
    https_port: int = 18443
    dns_port: int = 10053
    dns_upstream: str = "8.8.8.8"
    dns_upstream_port: int = 53
    log_path: Path = Path("/var/log/hp2-proxy/egress.jsonl")
    quarantine_dir: Path = Path("/var/lib/hp2-quarantine")
    rate_bytes_per_sec: int = 128 * 1024
    max_response_bytes: int = 4 * 1024 * 1024
    max_https_up_bytes: int = 64 * 1024
    max_https_down_bytes: int = 4 * 1024 * 1024
    max_req_per_hour: int = 30
    max_https_req_per_hour: int = 30
    max_https_per_dst_hour: int = 15
    max_dns_per_hour: int = 300
    max_dns_per_domain_hour: int = 60
    max_bytes_per_day: int = 25 * 1024 * 1024
    quarantine_max_bytes: int = 200 * 1024 * 1024
    socket_timeout: float = 15.0
    https_session_timeout: float = 60.0
    # Test-only knobs (never enabled in production service unit)
    allow_explicit_proxy_target: bool = False
    allow_private_targets_for_test: bool = False


def is_public_ip(ip_str: str) -> bool:
    """Return True strictly for globally routable unicast IPv4/IPv6 addresses."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    # Explicit defense-in-depth checks on top of is_global
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False
    if isinstance(addr, ipaddress.IPv4Address):
        # CGNAT 100.64.0.0/10 and benchmark/doc ranges
        for net in (
            ipaddress.IPv4Network("100.64.0.0/10"),
            ipaddress.IPv4Network("192.0.0.0/24"),
            ipaddress.IPv4Network("198.18.0.0/15"),
            ipaddress.IPv4Network("169.254.0.0/16"),
        ):
            if addr in net:
                return False
    return bool(addr.is_global)


def detect_magic(data: bytes) -> str:
    if not data:
        return "empty"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data.startswith(b"#!"):
        return "script"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"PK\x03\x04"):
        return "zip"
    if data.startswith(b"MZ"):
        return "pe"
    sample = data[:512].lstrip()
    low = sample.lower()
    if low.startswith((b"<!doctype", b"<html", b"<head")):
        return "html"
    if any(tok in low for tok in (b"wget ", b"curl ", b"/bin/sh", b"/bin/bash", b"chmod ")):
        return "shell_text"
    try:
        sample.decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary"


def extract_tls_sni(data: bytes) -> str:
    """Parse SNI hostname from a TLS ClientHello record; return '' if absent/invalid."""
    try:
        if len(data) < 43 or data[0] != 0x16:  # TLS Handshake
            return ""
        rec_len = struct.unpack("!H", data[3:5])[0]
        if len(data) < 5 + min(rec_len, 4) or data[5] != 0x01:  # ClientHello
            return ""
        pos = 5 + 4 + 2 + 32  # record hdr + hs hdr + version + random
        if pos >= len(data):
            return ""
        sess_len = data[pos]
        pos += 1 + sess_len
        if pos + 2 > len(data):
            return ""
        cs_len = struct.unpack("!H", data[pos:pos + 2])[0]
        pos += 2 + cs_len
        if pos + 1 > len(data):
            return ""
        comp_len = data[pos]
        pos += 1 + comp_len
        if pos + 2 > len(data):
            return ""
        ext_end = min(len(data), pos + 2 + struct.unpack("!H", data[pos:pos + 2])[0])
        pos += 2
        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", data[pos:pos + 4])
            pos += 4
            if pos + ext_len > ext_end:
                break
            if ext_type == 0x0000 and ext_len >= 5:  # server_name
                list_len = struct.unpack("!H", data[pos:pos + 2])[0]
                spos = pos + 2
                send = min(pos + 2 + list_len, pos + ext_len)
                while spos + 3 <= send:
                    name_type = data[spos]
                    name_len = struct.unpack("!H", data[spos + 1:spos + 3])[0]
                    spos += 3
                    if name_type == 0 and spos + name_len <= send:
                        return data[spos:spos + name_len].decode("ascii", errors="ignore")[:253]
                    spos += name_len
            pos += ext_len
    except (struct.error, IndexError):
        return ""
    return ""


def _read_dns_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    orig_next = offset
    seen: set[int] = set()
    while offset < len(packet):
        if offset in seen:
            break
        seen.add(offset)
        length = packet[offset]
        if length == 0:
            if not jumped:
                orig_next = offset + 1
            break
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                break
            ptr = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                orig_next = offset + 2
                jumped = True
            offset = ptr
            continue
        offset += 1
        labels.append(packet[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    return ".".join(labels), orig_next


def parse_dns_question(packet: bytes) -> tuple[str, int]:
    if len(packet) < 12:
        return "", 0
    qdcount = struct.unpack("!H", packet[4:6])[0]
    if qdcount < 1:
        return "", 0
    qname, pos = _read_dns_name(packet, 12)
    if pos + 4 > len(packet):
        return qname[:253], 0
    qtype = struct.unpack("!H", packet[pos:pos + 2])[0]
    return qname[:253], qtype


def parse_dns_answer_ips(packet: bytes) -> list[str]:
    if len(packet) < 12:
        return []
    qdcount, ancount = struct.unpack("!HH", packet[4:8])
    pos = 12
    for _ in range(qdcount):
        _, pos = _read_dns_name(packet, pos)
        pos += 4
        if pos > len(packet):
            return []
    ips: list[str] = []
    for _ in range(ancount):
        if pos >= len(packet):
            break
        _, pos = _read_dns_name(packet, pos)
        if pos + 10 > len(packet):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", packet[pos:pos + 10])
        pos += 10
        rdata = packet[pos:pos + rdlen]
        pos += rdlen
        if rtype == 1 and len(rdata) == 4:
            ips.append(socket.inet_ntop(socket.AF_INET, rdata))
        elif rtype == 28 and len(rdata) == 16:
            ips.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return ips


def make_dns_refused(query: bytes) -> bytes:
    if len(query) < 12:
        return b""
    txid = query[:2]
    flags = 0x8185  # QR=1, RD=1, RA=1, RCODE=5 (REFUSED)
    qd = query[12:]
    return txid + struct.pack("!HHHHH", flags, 1, 0, 0, 0) + qd


class JsonLogger:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def write(self, record: dict[str, Any]) -> None:
        rec = {
            "hp2_proxy": True,
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            **record,
        }
        line = json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(line)


class QuarantineStore:
    INDEX_NAME = "index.jsonl"

    def __init__(self, root: Path, max_total_bytes: int) -> None:
        self.root = root
        self.max_total_bytes = max_total_bytes
        self._lock = threading.Lock()

    def _current_size(self) -> int:
        if not self.root.exists():
            return 0
        total = 0
        for entry in self.root.iterdir():
            if entry.is_file() and entry.name != self.INDEX_NAME and not entry.name.startswith("."):
                try:
                    total += entry.stat().st_size
                except OSError:
                    pass
        return total

    def _append_index_locked(self, sha: str, size: int, state: str, meta: dict[str, Any]) -> None:
        rec = {
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sha256": sha,
            "bytes": size,
            "quarantine_state": state,
            "path": str(self.root / sha),
            **meta,
        }
        idx = self.root / self.INDEX_NAME
        line = json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n"
        with idx.open("a", encoding="utf-8") as fh:
            fh.write(line)
        try:
            os.chmod(idx, 0o640)
        except OSError:
            pass

    def save(self, data: bytes, meta: dict[str, Any] | None = None) -> tuple[str, bool, str]:
        sha = hashlib.sha256(data).hexdigest()
        if not data:
            return sha, False, "empty"
        with self._lock:
            self.root.mkdir(parents=True, exist_ok=True)
            dest = self.root / sha
            if dest.exists():
                if meta is not None:
                    self._append_index_locked(sha, len(data), "already_stored", meta)
                return sha, True, "already_stored"
            if self._current_size() + len(data) > self.max_total_bytes:
                return sha, False, "quarantine_full"
            tmp = self.root / f".tmp-{sha}-{threading.get_ident()}"
            try:
                with tmp.open("wb") as fh:
                    fh.write(data)
                os.chmod(tmp, 0o400)
                tmp.replace(dest)
                if meta is not None:
                    self._append_index_locked(sha, len(data), "stored", meta)
                return sha, True, "stored"
            finally:
                if tmp.exists():
                    try:
                        tmp.unlink()
                    except OSError:
                        pass


class QuotaGuard:
    """Thread-safe decoupled HTTP/HTTPS + per-domain DNS + daily byte circuit breaker."""

    def __init__(self, cfg: ProxyConfig) -> None:
        self.cfg = cfg
        self._lock = threading.Lock()
        self._http_req_times: collections.deque[float] = collections.deque()
        self._https_req_times: collections.deque[float] = collections.deque()
        self._https_dst_times: dict[str, collections.deque[float]] = collections.defaultdict(collections.deque)
        self._dns_times: collections.deque[float] = collections.deque()
        self._dns_domain_times: dict[str, collections.deque[float]] = collections.defaultdict(collections.deque)
        self._day_key: str = self._utc_day()
        self._day_bytes: int = 0
        self._tripped_reasons: set[str] = set()

    @staticmethod
    def _utc_day() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")

    @staticmethod
    def _prune_deque(dq: collections.deque[float], now: float) -> None:
        while dq and now - dq[0] > 3600.0:
            dq.popleft()

    def _roll_day_locked(self) -> None:
        today = self._utc_day()
        if today != self._day_key:
            self._day_key = today
            self._day_bytes = 0
            self._tripped_reasons.discard("daily_bytes_exceeded")

    def allow_request(self, proto: str = "http", dst_key: str = "") -> tuple[bool, str, bool]:
        """Return (allowed, reason, newly_tripped). HTTP and HTTPS quotas are decoupled."""
        now = time.monotonic()
        with self._lock:
            self._roll_day_locked()
            if self._day_bytes >= self.cfg.max_bytes_per_day:
                newly = "daily_bytes_exceeded" not in self._tripped_reasons
                self._tripped_reasons.add("daily_bytes_exceeded")
                return False, "daily_bytes_exceeded", newly

            if proto == "https":
                if dst_key and self.cfg.max_https_per_dst_hour > 0:
                    dst_dq = self._https_dst_times[dst_key]
                    self._prune_deque(dst_dq, now)
                    if len(dst_dq) >= self.cfg.max_https_per_dst_hour:
                        return False, "hourly_dst_requests_exceeded", False
                self._prune_deque(self._https_req_times, now)
                if len(self._https_req_times) >= self.cfg.max_https_req_per_hour:
                    newly = "hourly_https_requests_exceeded" not in self._tripped_reasons
                    self._tripped_reasons.add("hourly_https_requests_exceeded")
                    return False, "hourly_https_requests_exceeded", newly
                self._tripped_reasons.discard("hourly_https_requests_exceeded")
                self._https_req_times.append(now)
                if dst_key:
                    self._https_dst_times[dst_key].append(now)
                return True, "", False

            self._prune_deque(self._http_req_times, now)
            if len(self._http_req_times) >= self.cfg.max_req_per_hour:
                newly = "hourly_requests_exceeded" not in self._tripped_reasons
                self._tripped_reasons.add("hourly_requests_exceeded")
                return False, "hourly_requests_exceeded", newly
            self._tripped_reasons.discard("hourly_requests_exceeded")
            self._http_req_times.append(now)
            return True, "", False

    def allow_dns(self, qname: str = "") -> tuple[bool, str]:
        """Return (allowed, block_reason). Per-domain cap prevents one noisy domain from starving others."""
        now = time.monotonic()
        dom = qname.strip().lower().rstrip(".")
        with self._lock:
            if dom and self.cfg.max_dns_per_domain_hour > 0:
                dom_dq = self._dns_domain_times[dom]
                self._prune_deque(dom_dq, now)
                if len(dom_dq) >= self.cfg.max_dns_per_domain_hour:
                    return False, "hourly_domain_dns_exceeded"
            self._prune_deque(self._dns_times, now)
            if len(self._dns_times) >= self.cfg.max_dns_per_hour:
                return False, "hourly_dns_exceeded"
            self._dns_times.append(now)
            if dom:
                self._dns_domain_times[dom].append(now)
            return True, ""

    def add_bytes(self, nbytes: int) -> tuple[bool, bool]:
        """Record downloaded bytes. Return (still_under_limit, newly_tripped)."""
        with self._lock:
            self._roll_day_locked()
            self._day_bytes += max(0, nbytes)
            if self._day_bytes >= self.cfg.max_bytes_per_day:
                newly = "daily_bytes_exceeded" not in self._tripped_reasons
                self._tripped_reasons.add("daily_bytes_exceeded")
                return False, newly
            return True, False


def get_original_dst(conn: socket.socket) -> tuple[str, int] | None:
    if not hasattr(socket, "SOL_IP"):
        return None
    try:
        raw = conn.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        _family, port = struct.unpack("!HH", raw[:4])
        ip = socket.inet_ntoa(raw[4:8])
        return ip, port
    except OSError:
        return None


def _throttle_sleep(sent_bytes: int, start_t: float, rate_bps: int) -> None:
    if rate_bps <= 0 or sent_bytes <= 0:
        return
    expected = sent_bytes / float(rate_bps)
    elapsed = time.monotonic() - start_t
    if expected > elapsed:
        time.sleep(min(expected - elapsed, 1.0))


class ControlledHttpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr: tuple[str, int], cfg: ProxyConfig, logger: JsonLogger,
                 quota: QuotaGuard, quarantine: QuarantineStore) -> None:
        self.cfg = cfg
        self.logger = logger
        self.quota = quota
        self.quarantine = quarantine
        super().__init__(addr, ControlledHttpHandler)


class ControlledHttpHandler(socketserver.StreamRequestHandler):
    def _send_error(self, code: int, reason: str, body: str) -> None:
        payload = (body + "\n").encode("utf-8")
        hdr = (
            f"HTTP/1.1 {code} {reason}\r\n"
            f"Content-Type: text/plain\r\n"
            f"Content-Length: {len(payload)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        try:
            self.wfile.write(hdr + payload)
            self.wfile.flush()
        except OSError:
            pass

    def handle(self) -> None:
        srv: ControlledHttpServer = self.server  # type: ignore[assignment]
        cfg = srv.cfg
        self.connection.settimeout(cfg.socket_timeout)
        srcip = self.client_address[0]
        orig = get_original_dst(self.connection)

        try:
            req_line_b = self.rfile.readline(8192)
        except OSError:
            return
        if not req_line_b:
            return
        try:
            req_line = req_line_b.decode("iso-8859-1").strip()
            raw_method, target, _proto = req_line.split(" ", 2)
        except ValueError:
            self._send_error(400, "Bad Request", "malformed request")
            return
        method = raw_method.upper()

        headers: list[tuple[str, str]] = []
        host_hdr = ""
        ua = ""
        for _ in range(100):
            line_b = self.rfile.readline(8192)
            if not line_b or line_b in (b"\r\n", b"\n"):
                break
            line = line_b.decode("iso-8859-1").strip()
            if ":" in line:
                k, v = line.split(":", 1)
                k_clean, v_clean = k.strip(), v.strip()
                headers.append((k_clean, v_clean))
                kl = k_clean.lower()
                if kl == "host":
                    host_hdr = v_clean
                elif kl == "user-agent":
                    ua = v_clean[:256]

        dst_ip: str = ""
        dst_port: int = 80
        path = target
        if orig and orig != (cfg.bind_host, cfg.http_port):
            dst_ip, dst_port = orig
        elif cfg.allow_explicit_proxy_target and target.startswith("http://"):
            parsed = urllib.parse.urlsplit(target)
            dst_ip = parsed.hostname or ""
            dst_port = parsed.port or 80
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"
            if not host_hdr and parsed.netloc:
                host_hdr = parsed.netloc
        else:
            srv.logger.write({
                "event_type": "proxy_blocked",
                "reason": "no_original_dst",
                "protocol": "tcp",
                "srcip": srcip,
                "dstip": cfg.bind_host,
                "dstport": cfg.http_port,
                "method": method,
                "host": host_hdr[:256],
                "url": target[:512],
                "ua": ua,
            })
            self._send_error(403, "Forbidden", "direct proxy access denied")
            return

        # Resolve if explicit test target was a hostname
        if dst_ip:
            try:
                ipaddress.ip_address(dst_ip)
            except ValueError:
                try:
                    dst_ip = socket.gethostbyname(dst_ip)
                except OSError:
                    self._send_error(502, "Bad Gateway", "dns resolution failed")
                    return

        full_url = f"http://{host_hdr or dst_ip}{path}"[:512]

        if not cfg.allow_private_targets_for_test and not is_public_ip(dst_ip):
            srv.logger.write({
                "event_type": "proxy_blocked",
                "reason": "non_public_destination",
                "protocol": "tcp",
                "srcip": srcip,
                "dstip": dst_ip,
                "dstport": dst_port,
                "method": method,
                "host": host_hdr[:256],
                "url": full_url,
                "ua": ua,
            })
            self._send_error(403, "Forbidden", "destination blocked by policy")
            return

        if method not in ALLOWED_HTTP_METHODS:
            srv.logger.write({
                "event_type": "proxy_blocked",
                "reason": "method_not_allowed",
                "protocol": "tcp",
                "srcip": srcip,
                "dstip": dst_ip,
                "dstport": dst_port,
                "method": raw_method[:512],
                "host": host_hdr[:256],
                "url": full_url,
                "ua": ua,
            })
            self._send_error(403, "Forbidden", "method not allowed")
            return

        allowed, trip_reason, newly_tripped = srv.quota.allow_request(
            proto="http", dst_key=f"{dst_ip}:{dst_port}"
        )
        if not allowed:
            srv.logger.write({
                "event_type": "circuit_breaker_tripped" if newly_tripped else "proxy_blocked",
                "reason": trip_reason,
                "protocol": "tcp",
                "srcip": srcip,
                "dstip": dst_ip,
                "dstport": dst_port,
                "method": method,
                "host": host_hdr[:256],
                "url": full_url,
                "ua": ua,
            })
            self._send_error(503, "Service Unavailable", "egress quota exceeded")
            return

        fwd_headers = {
            k: v for k, v in headers if k.lower() not in HOP_BY_HOP_HEADERS and k.lower() != "host"
        }
        fwd_headers["Host"] = host_hdr or dst_ip
        fwd_headers["Connection"] = "close"

        conn = http.client.HTTPConnection(dst_ip, dst_port, timeout=cfg.socket_timeout)
        try:
            conn.request(method, path, headers=fwd_headers)
            resp = conn.getresponse()
            cl_hdr = resp.getheader("Content-Length")
            if cl_hdr and cl_hdr.isdigit() and int(cl_hdr) > cfg.max_response_bytes:
                srv.logger.write({
                    "event_type": "proxy_blocked",
                    "reason": "response_too_large",
                    "protocol": "tcp",
                    "srcip": srcip,
                    "dstip": dst_ip,
                    "dstport": dst_port,
                    "method": method,
                    "host": host_hdr[:256],
                    "url": full_url,
                    "ua": ua,
                    "status": resp.status,
                    "bytes": int(cl_hdr),
                })
                self._send_error(502, "Bad Gateway", "response exceeds size cap")
                return

            buf = bytearray()
            truncated = False
            start_t = time.monotonic()
            if method != "HEAD":
                while True:
                    chunk = resp.read(16384)
                    if not chunk:
                        break
                    if len(buf) + len(chunk) > cfg.max_response_bytes:
                        truncated = True
                        break
                    buf.extend(chunk)
                    _throttle_sleep(len(buf), start_t, cfg.rate_bytes_per_sec)

            if truncated:
                srv.logger.write({
                    "event_type": "proxy_blocked",
                    "reason": "response_too_large",
                    "protocol": "tcp",
                    "srcip": srcip,
                    "dstip": dst_ip,
                    "dstport": dst_port,
                    "method": method,
                    "host": host_hdr[:256],
                    "url": full_url,
                    "ua": ua,
                    "status": resp.status,
                    "bytes": len(buf),
                })
                self._send_error(502, "Bad Gateway", "response exceeds size cap")
                return

            body = bytes(buf)
            under_limit, newly_tripped = srv.quota.add_bytes(len(body))
            if newly_tripped:
                srv.logger.write({
                    "event_type": "circuit_breaker_tripped",
                    "reason": "daily_bytes_exceeded",
                    "protocol": "tcp",
                    "srcip": srcip,
                    "dstip": dst_ip,
                    "dstport": dst_port,
                    "method": method,
                    "host": host_hdr[:256],
                    "url": full_url,
                    "ua": ua,
                    "bytes": len(body),
                })

            magic = detect_magic(body)
            sha, q_ok, q_state = srv.quarantine.save(
                body,
                meta={
                    "srcip": srcip,
                    "dstip": dst_ip,
                    "dstport": dst_port,
                    "method": method,
                    "host": host_hdr[:256],
                    "url": full_url,
                    "ua": ua,
                    "status": resp.status,
                    "magic": magic,
                },
            )
            srv.logger.write({
                "event_type": "http_download" if (resp.status < 400 and len(body) > 0) else "http_request",
                "protocol": "tcp",
                "srcip": srcip,
                "dstip": dst_ip,
                "dstport": dst_port,
                "method": method,
                "host": host_hdr[:256],
                "url": full_url,
                "ua": ua,
                "status": resp.status,
                "bytes": len(body),
                "sha256": sha if body else "",
                "magic": magic,
                "quarantined": q_ok,
                "quarantine_state": q_state,
            })

            if not under_limit:
                self._send_error(503, "Service Unavailable", "daily egress quota exceeded")
                return

            resp_hdrs = [
                (k, v) for k, v in resp.getheaders()
                if k.lower() not in HOP_BY_HOP_HEADERS and k.lower() != "content-length"
            ]
            out_lines = [f"HTTP/1.1 {resp.status} {resp.reason}"]
            for k, v in resp_hdrs:
                out_lines.append(f"{k}: {v}")
            out_lines.append(f"Content-Length: {len(body)}")
            out_lines.append("Connection: close")
            self.wfile.write(("\r\n".join(out_lines) + "\r\n\r\n").encode("iso-8859-1"))
            if body:
                self.wfile.write(body)
            self.wfile.flush()
        except OSError as exc:
            srv.logger.write({
                "event_type": "http_error",
                "protocol": "tcp",
                "srcip": srcip,
                "dstip": dst_ip,
                "dstport": dst_port,
                "method": method,
                "host": host_hdr[:256],
                "url": full_url,
                "ua": ua,
                "error": str(exc)[:200],
            })
            self._send_error(502, "Bad Gateway", "upstream fetch failed")
        finally:
            conn.close()


class ControlledHttpsServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr: tuple[str, int], cfg: ProxyConfig, logger: JsonLogger,
                 quota: QuotaGuard, test_dst: tuple[str, int] | None = None) -> None:
        self.cfg = cfg
        self.logger = logger
        self.quota = quota
        self.test_dst = test_dst
        super().__init__(addr, ControlledHttpsHandler)


class ControlledHttpsHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        srv: ControlledHttpsServer = self.server  # type: ignore[assignment]
        cfg = srv.cfg
        client: socket.socket = self.request
        client.settimeout(cfg.socket_timeout)
        srcip = self.client_address[0]
        orig = get_original_dst(client)
        if orig and orig != (cfg.bind_host, cfg.https_port):
            dst_ip, dst_port = orig
        elif srv.test_dst is not None:
            dst_ip, dst_port = srv.test_dst
        else:
            srv.logger.write({
                "event_type": "proxy_blocked",
                "reason": "no_original_dst",
                "protocol": "tcp",
                "srcip": srcip,
                "dstip": cfg.bind_host,
                "dstport": cfg.https_port,
            })
            return

        if not cfg.allow_private_targets_for_test and not is_public_ip(dst_ip):
            srv.logger.write({
                "event_type": "proxy_blocked",
                "reason": "non_public_destination",
                "protocol": "tcp",
                "srcip": srcip,
                "dstip": dst_ip,
                "dstport": dst_port,
            })
            return

        allowed, trip_reason, newly_tripped = srv.quota.allow_request(
            proto="https", dst_key=f"{dst_ip}:{dst_port}"
        )
        if not allowed:
            srv.logger.write({
                "event_type": "circuit_breaker_tripped" if newly_tripped else "proxy_blocked",
                "reason": trip_reason,
                "protocol": "tcp",
                "srcip": srcip,
                "dstip": dst_ip,
                "dstport": dst_port,
            })
            return

        try:
            first_chunk = client.recv(4096)
        except OSError:
            return
        if not first_chunk:
            return
        sni = extract_tls_sni(first_chunk)

        try:
            upstream = socket.create_connection((dst_ip, dst_port), timeout=cfg.socket_timeout)
        except OSError as exc:
            srv.logger.write({
                "event_type": "https_error",
                "protocol": "tcp",
                "srcip": srcip,
                "dstip": dst_ip,
                "dstport": dst_port,
                "sni": sni,
                "error": str(exc)[:200],
            })
            return

        bytes_up = len(first_chunk)
        bytes_down = 0
        blocked_reason = ""
        start_t = time.monotonic()
        try:
            upstream.settimeout(cfg.socket_timeout)
            upstream.sendall(first_chunk)
            sockets = [client, upstream]
            while True:
                if time.monotonic() - start_t > cfg.https_session_timeout:
                    blocked_reason = "session_timeout"
                    break
                rlist, _, _ = select.select(sockets, [], [], 2.0)
                if not rlist:
                    continue
                done = False
                for sock in rlist:
                    data = sock.recv(16384)
                    if not data:
                        done = True
                        break
                    if sock is client:
                        bytes_up += len(data)
                        if bytes_up > cfg.max_https_up_bytes:
                            blocked_reason = "https_upload_cap"
                            done = True
                            break
                        upstream.sendall(data)
                    else:
                        bytes_down += len(data)
                        if bytes_down > cfg.max_https_down_bytes:
                            blocked_reason = "response_too_large"
                            done = True
                            break
                        under_limit, newly_tripped = srv.quota.add_bytes(len(data))
                        if newly_tripped:
                            srv.logger.write({
                                "event_type": "circuit_breaker_tripped",
                                "reason": "daily_bytes_exceeded",
                                "protocol": "tcp",
                                "srcip": srcip,
                                "dstip": dst_ip,
                                "dstport": dst_port,
                                "sni": sni,
                                "bytes": bytes_down,
                            })
                        if not under_limit:
                            blocked_reason = "daily_bytes_exceeded"
                            done = True
                            break
                        _throttle_sleep(bytes_down, start_t, cfg.rate_bytes_per_sec)
                        client.sendall(data)
                if done:
                    break
        except OSError:
            pass
        finally:
            upstream.close()

        srv.logger.write({
            "event_type": "proxy_blocked" if blocked_reason else "https_tunnel",
            "reason": blocked_reason,
            "protocol": "tcp",
            "srcip": srcip,
            "dstip": dst_ip,
            "dstport": dst_port,
            "sni": sni,
            "bytes_up": bytes_up,
            "bytes_down": bytes_down,
        })


class ControlledDnsServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr: tuple[str, int], cfg: ProxyConfig, logger: JsonLogger,
                 quota: QuotaGuard) -> None:
        self.cfg = cfg
        self.logger = logger
        self.quota = quota
        super().__init__(addr, ControlledDnsHandler)


class ControlledDnsHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        srv: ControlledDnsServer = self.server  # type: ignore[assignment]
        cfg = srv.cfg
        query: bytes = self.request[0]
        sock: socket.socket = self.request[1]
        srcip = self.client_address[0]
        qname, qtype = parse_dns_question(query)

        dns_ok, dns_reason = srv.quota.allow_dns(qname)
        if not dns_ok:
            srv.logger.write({
                "event_type": "proxy_blocked",
                "reason": dns_reason,
                "protocol": "udp",
                "srcip": srcip,
                "dstip": cfg.dns_upstream,
                "dstport": cfg.dns_upstream_port,
                "qname": qname,
                "qtype": qtype,
            })
            refused = make_dns_refused(query)
            if refused:
                sock.sendto(refused, self.client_address)
            return

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as up:
                up.settimeout(5.0)
                up.sendto(query, (cfg.dns_upstream, cfg.dns_upstream_port))
                reply, _ = up.recvfrom(4096)
        except OSError as exc:
            srv.logger.write({
                "event_type": "dns_error",
                "protocol": "udp",
                "srcip": srcip,
                "dstip": cfg.dns_upstream,
                "dstport": cfg.dns_upstream_port,
                "qname": qname,
                "qtype": qtype,
                "error": str(exc)[:200],
            })
            return

        answers = parse_dns_answer_ips(reply)
        private_hits = [ip for ip in answers if not is_public_ip(ip)]
        if private_hits and not cfg.allow_private_targets_for_test:
            srv.logger.write({
                "event_type": "proxy_blocked",
                "reason": "dns_rebind_private_ip",
                "protocol": "udp",
                "srcip": srcip,
                "dstip": private_hits[0],
                "dstport": 53,
                "qname": qname,
                "qtype": qtype,
                "answers": ",".join(answers)[:256],
            })
            refused = make_dns_refused(query)
            if refused:
                sock.sendto(refused, self.client_address)
            return

        srv.logger.write({
            "event_type": "dns_query",
            "protocol": "udp",
            "srcip": srcip,
            "dstip": answers[0] if answers else cfg.dns_upstream,
            "dstport": 53,
            "qname": qname,
            "qtype": qtype,
            "answers": ",".join(answers)[:256],
        })
        sock.sendto(reply, self.client_address)


def build_config_from_args(argv: list[str] | None = None) -> ProxyConfig:
    ap = argparse.ArgumentParser(description="Honeypot #2 Phase 2 controlled egress proxy")
    ap.add_argument("--bind", default=os.environ.get("HP2_PROXY_BIND", "10.99.0.1"))
    ap.add_argument("--http-port", type=int, default=int(os.environ.get("HP2_PROXY_HTTP_PORT", "18080")))
    ap.add_argument("--https-port", type=int, default=int(os.environ.get("HP2_PROXY_HTTPS_PORT", "18443")))
    ap.add_argument("--dns-port", type=int, default=int(os.environ.get("HP2_PROXY_DNS_PORT", "10053")))
    ap.add_argument("--dns-upstream", default=os.environ.get("HP2_PROXY_DNS_UPSTREAM", "8.8.8.8"))
    ap.add_argument("--log", default=os.environ.get("HP2_PROXY_LOG", "/var/log/hp2-proxy/egress.jsonl"))
    ap.add_argument("--quarantine", default=os.environ.get("HP2_PROXY_QUARANTINE", "/var/lib/hp2-quarantine"))
    ap.add_argument("--rate-bps", type=int, default=int(os.environ.get("HP2_PROXY_RATE_BPS", str(128 * 1024))))
    ap.add_argument("--max-file-bytes", type=int, default=int(os.environ.get("HP2_PROXY_MAX_FILE", str(4 * 1024 * 1024))))
    ap.add_argument("--max-req-hour", type=int, default=int(os.environ.get("HP2_PROXY_MAX_REQ_HOUR", "30")))
    ap.add_argument("--max-day-bytes", type=int, default=int(os.environ.get("HP2_PROXY_MAX_DAY_BYTES", str(25 * 1024 * 1024))))
    a = ap.parse_args(argv)
    return ProxyConfig(
        bind_host=a.bind,
        http_port=a.http_port,
        https_port=a.https_port,
        dns_port=a.dns_port,
        dns_upstream=a.dns_upstream,
        log_path=Path(a.log),
        quarantine_dir=Path(a.quarantine),
        rate_bytes_per_sec=a.rate_bps,
        max_response_bytes=a.max_file_bytes,
        max_req_per_hour=a.max_req_hour,
        max_bytes_per_day=a.max_day_bytes,
    )


def main(argv: list[str] | None = None) -> int:
    cfg = build_config_from_args(argv)
    logger = JsonLogger(cfg.log_path)
    quota = QuotaGuard(cfg)
    quarantine = QuarantineStore(cfg.quarantine_dir, cfg.quarantine_max_bytes)

    http_srv = ControlledHttpServer((cfg.bind_host, cfg.http_port), cfg, logger, quota, quarantine)
    https_srv = ControlledHttpsServer((cfg.bind_host, cfg.https_port), cfg, logger, quota)
    dns_srv = ControlledDnsServer((cfg.bind_host, cfg.dns_port), cfg, logger, quota)
    servers = [http_srv, https_srv, dns_srv]

    def _shutdown(_sig: int, _frame: Any) -> None:
        for s in servers:
            threading.Thread(target=s.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    threads = [
        threading.Thread(target=s.serve_forever, daemon=True)
        for s in servers
    ]
    for t in threads:
        t.start()
    try:
        for t in threads:
            t.join()
    finally:
        for s in servers:
            s.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
