#!/usr/bin/env python3
"""Honeypot #2 Experiment 5: Unauthenticated Docker Remote API (TCP 2375) decoy.

Runs as unprivileged user hp2mon with ZERO Linux capabilities.
Never executes attacker commands, never pulls images, never makes outbound connections.
Logs every request as single-line JSON to /var/log/hp2-docker/requests.jsonl for Wazuh.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


BIND_HOST = os.environ.get("HP2_DOCKER_HOST", "0.0.0.0")
BIND_PORT = int(os.environ.get("HP2_DOCKER_PORT", "2375"))
LOG_PATH = Path(os.environ.get("HP2_DOCKER_LOG", "/var/log/hp2-docker/requests.jsonl"))
MAX_BODY_BYTES = 16384
MAX_LOG_BODY_CHARS = 2048

_LOG_LOCK = threading.Lock()
_VERSION_PREFIX_RE = re.compile(r"^/v\d+\.\d+(?=/|$)")

_FAKE_VERSION = {
    "Platform": {"Name": "Docker Engine - Community"},
    "Components": [
        {
            "Name": "Engine",
            "Version": "26.1.4",
            "Details": {
                "ApiVersion": "1.45",
                "Arch": "amd64",
                "BuildTime": "2024-06-05T11:29:12.000000000+00:00",
                "Experimental": "false",
                "GitCommit": "de5c9cf",
                "GoVersion": "go1.21.11",
                "KernelVersion": "6.1.0-21-cloud-amd64",
                "MinAPIVersion": "1.24",
                "Os": "linux",
            },
        }
    ],
    "Version": "26.1.4",
    "ApiVersion": "1.45",
    "MinAPIVersion": "1.24",
    "GitCommit": "de5c9cf",
    "GoVersion": "go1.21.11",
    "Os": "linux",
    "Arch": "amd64",
    "KernelVersion": "6.1.0-21-cloud-amd64",
}

_FAKE_INFO = {
    "ID": "4A2F:8C1D:9E0B:7721:AA10:BC34:DD90:1122:3344:5566:7788:99AA",
    "Containers": 2,
    "ContainersRunning": 2,
    "ContainersPaused": 0,
    "ContainersStopped": 0,
    "Images": 3,
    "Driver": "overlay2",
    "MemTotal": 4294967296,
    "NCPU": 2,
    "OperatingSystem": "Debian GNU/Linux 12 (bookworm)",
    "OSType": "linux",
    "Architecture": "x86_64",
    "Name": "app-prod-01",
    "ServerVersion": "26.1.4",
}

_FAKE_CONTAINERS = [
    {
        "Id": "8f3c2a1b4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8",
        "Names": ["/nginx-proxy"],
        "Image": "nginx:1.25-alpine",
        "State": "running",
        "Status": "Up 14 days",
    },
    {
        "Id": "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809",
        "Names": ["/redis-cache"],
        "Image": "redis:7.2-alpine",
        "State": "running",
        "Status": "Up 14 days",
    },
]

_FAKE_IMAGES = [
    {
        "Id": "sha256:6b7dfa7e8fdb0c5f6a2d8a1e3c4b5f6a7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a",
        "RepoTags": ["ubuntu:22.04"],
        "Size": 77860000,
    },
    {
        "Id": "sha256:05455a08881ea9cf0e752bc48e61bbd71a34c029bb13df01e40e3e70e0d007bd",
        "RepoTags": ["alpine:latest"],
        "Size": 7380000,
    },
    {
        "Id": "sha256:92b11f67642b62bbb98e7e49169c346b30e20cd3c1c034d31087e46924b9312e",
        "RepoTags": ["nginx:1.25-alpine"],
        "Size": 42600000,
    },
]


def _normalize_path(path: str) -> str:
    clean = _VERSION_PREFIX_RE.sub("", path or "/")
    return clean if clean.startswith("/") else f"/{clean}"


def _fake_id(seed: str) -> str:
    return hashlib.sha256(f"{seed}:{time.time_ns()}".encode("utf-8")).hexdigest()


def _flatten_cmd(val: Any) -> str:
    if isinstance(val, list):
        return " ".join(str(x) for x in val if x is not None)
    if val is None:
        return ""
    return str(val)


def _write_log(record: dict[str, Any]) -> None:
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
    with _LOG_LOCK:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with LOG_PATH.open("a", encoding="utf-8") as fh:
            fh.write(line)


class DockerTrapHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "Docker/26.1.4 (linux)"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_bytes(self, status: int, body: bytes, content_type: str = "application/json") -> None:
        self.send_response(status)
        self.send_header("Api-Version", "1.45")
        self.send_header("Docker-Experimental", "false")
        self.send_header("Ostype", "linux")
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, obj: Any) -> None:
        raw = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
        self._send_bytes(status, raw, "application/json")

    def _read_body(self) -> str:
        raw_len = self.headers.get("Content-Length", "").strip()
        if not raw_len:
            return ""
        try:
            length = max(0, min(int(raw_len), MAX_BODY_BYTES))
        except ValueError:
            return ""
        if length == 0:
            return ""
        return self.rfile.read(length).decode("utf-8", errors="replace")

    def _handle_any(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        norm_path = _normalize_path(parsed.path)
        query_params = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        body_text = self._read_body()
        body_json: dict[str, Any] = {}
        if body_text.strip().startswith("{"):
            try:
                loaded = json.loads(body_text)
                if isinstance(loaded, dict):
                    body_json = loaded
            except json.JSONDecodeError:
                pass

        method = self.command.upper()
        action = "other"
        image = ""
        cmd = ""
        privileged = False
        binds = ""
        host_ns = ""
        status = 404

        if norm_path == "/_ping" and method in ("GET", "HEAD"):
            action = "ping"
            status = 200
            self._send_bytes(200, b"OK", "text/plain; charset=utf-8")
        elif norm_path == "/version" and method == "GET":
            action = "version"
            status = 200
            self._send_json(200, _FAKE_VERSION)
        elif norm_path == "/info" and method == "GET":
            action = "info"
            status = 200
            self._send_json(200, _FAKE_INFO)
        elif norm_path == "/containers/json" and method == "GET":
            action = "containers_list"
            status = 200
            self._send_json(200, _FAKE_CONTAINERS)
        elif norm_path == "/images/json" and method == "GET":
            action = "images_list"
            status = 200
            self._send_json(200, _FAKE_IMAGES)
        elif norm_path == "/images/create" and method == "POST":
            action = "image_pull"
            from_img = (query_params.get("fromImage") or query_params.get("fromSrc") or [""])[0]
            tag = (query_params.get("tag") or [""])[0]
            image = f"{from_img}:{tag}" if (from_img and tag and ":" not in from_img) else from_img
            status = 200
            pull_resp = (
                json.dumps({"status": f"Pulling from {from_img or 'library/alpine'}", "id": tag or "latest"})
                + "\n"
                + json.dumps({"status": f"Status: Image is up to date for {image or 'alpine:latest'}"})
                + "\n"
            ).encode("utf-8")
            self._send_bytes(200, pull_resp, "application/json")
        elif norm_path == "/containers/create" and method == "POST":
            action = "container_create"
            image = str(body_json.get("Image") or "")
            entry = _flatten_cmd(body_json.get("Entrypoint"))
            c_cmd = _flatten_cmd(body_json.get("Cmd"))
            cmd = f"{entry} {c_cmd}".strip() if entry and c_cmd else (entry or c_cmd)
            host_cfg = body_json.get("HostConfig") if isinstance(body_json.get("HostConfig"), dict) else {}
            privileged = bool(host_cfg.get("Privileged", False))
            raw_binds = host_cfg.get("Binds")
            if isinstance(raw_binds, list):
                binds = ", ".join(str(x) for x in raw_binds if x)
            ns_flags: list[str] = []
            for k in ("NetworkMode", "PidMode", "IpcMode", "UTSMode"):
                v = str(host_cfg.get(k) or "").strip().lower()
                if v == "host":
                    ns_flags.append(f"{k}=host")
            host_ns = ",".join(ns_flags)
            cid = _fake_id(f"{self.client_address[0]}:{image}:{cmd}")
            status = 201
            self._send_json(201, {"Id": cid, "Warnings": []})
        elif re.fullmatch(r"/containers/[A-Za-z0-9_.-]+/start", norm_path) and method == "POST":
            action = "container_start"
            status = 204
            self._send_bytes(204, b"", "")
        elif re.fullmatch(r"/containers/[A-Za-z0-9_.-]+/exec", norm_path) and method == "POST":
            action = "container_exec"
            cmd = _flatten_cmd(body_json.get("Cmd"))
            privileged = bool(body_json.get("Privileged", False))
            eid = _fake_id(f"exec:{self.client_address[0]}:{cmd}")
            status = 201
            self._send_json(201, {"Id": eid})
        elif re.fullmatch(r"/exec/[A-Za-z0-9_.-]+/start", norm_path) and method == "POST":
            action = "exec_start"
            status = 200
            self._send_bytes(200, b"", "application/vnd.docker.raw-stream")
        else:
            status = 404
            self._send_json(404, {"message": "page not found"})

        rec = {
            "hp2_docker": True,
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "srcip": self.client_address[0],
            "method": method,
            "path": parsed.path[:512],
            "norm_path": norm_path[:256],
            "query": parsed.query[:512],
            "docker_action": action,
            "image": image[:256],
            "cmd": cmd[:1024],
            "privileged": privileged,
            "binds": binds[:512],
            "host_ns": host_ns[:128],
            "ua": self.headers.get("User-Agent", "")[:256],
            "status": status,
            "body": body_text[:MAX_LOG_BODY_CHARS],
        }
        try:
            _write_log(rec)
        except OSError:
            pass

    do_GET = _handle_any
    do_POST = _handle_any
    do_PUT = _handle_any
    do_DELETE = _handle_any
    do_HEAD = _handle_any
    do_OPTIONS = _handle_any


class _TrapServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def finish_request(self, request: Any, client_address: Any) -> None:
        request.settimeout(10.0)
        super().finish_request(request, client_address)


def main() -> int:
    srv = _TrapServer((BIND_HOST, BIND_PORT), DockerTrapHandler)

    def _shutdown(_signum: int, _frame: Any) -> None:
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
