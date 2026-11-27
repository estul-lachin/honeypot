#!/usr/bin/env python3
"""Honeypot #2 victim: passive log of every command sent to Redis (H2-34, revised 2026-11-27).

Why not redis-cli MONITOR: Redis does not show admin commands (CONFIG, SLAVEOF/REPLICAOF, MODULE,
DEBUG ...) to MONITOR clients, and those are the steps of a Redis attack. This program reads the
client-to-server TCP traffic on port 6379 from a raw socket instead, so it sees every command, and an
attacker cannot see it in CLIENT LIST or kill it.

Output, one line per command, in MONITOR's format (decoder redis-monitor, rules 100219-100224):
    1764268800.123456 [0 203.0.113.7:51234] "CONFIG" "SET" "dir" "/var/spool/cron"

Runs as an unprivileged user with only CAP_NET_RAW (redis-wiretap.service). Everything it reads is
attacker input: it is parsed, never executed, and each argument, command and connection is size-capped.
"""

import os
import socket
import struct
import sys
import time

PORT = 6379
LOG = "/var/log/redis-monitor/monitor.log"
MAX_ARGS = 32            # logged arguments per command (the rest is counted)
MAX_ARG_BYTES = 256      # logged bytes per argument
MAX_BUFFER = 1 << 20     # an unfinished command larger than this drops the connection's state
MAX_FLOWS = 4096
IDLE_SECONDS = 600
ETH_P_IP = 0x0800
PACKET_OUTGOING = 4

_PRINTABLE = set(range(0x20, 0x7F)) - {ord('"'), ord("\\")}
_ESCAPES = {ord('"'): '\\"', ord("\\"): "\\\\", 10: "\\n", 13: "\\r", 9: "\\t", 7: "\\a", 8: "\\b"}


def quote(arg):
    """Like Redis' sdscatrepr: printable ASCII as is, the rest escaped; capped at MAX_ARG_BYTES."""
    out = []
    for b in arg[:MAX_ARG_BYTES]:
        if b in _PRINTABLE:
            out.append(chr(b))
        else:
            out.append(_ESCAPES.get(b, "\\x%02x" % b))
    if len(arg) > MAX_ARG_BYTES:
        out.append("...(%d bytes)" % len(arg))
    return '"' + "".join(out) + '"'


def format_line(ts, ip, port, args):
    shown = " ".join(quote(a) for a in args[:MAX_ARGS])
    if len(args) > MAX_ARGS:
        shown += ' "...(%d more args)"' % (len(args) - MAX_ARGS)
    return "%.6f [0 %s:%d] %s" % (ts, ip, port, shown)


class Incomplete(Exception):
    pass


def _line(buf, pos):
    end = buf.find(b"\r\n", pos)
    if end < 0:
        raise Incomplete
    return buf[pos:end], end + 2


def parse(buf):
    """Return (commands, bytes consumed). A command is a list of byte strings.

    Handles RESP arrays of bulk strings (what clients send) and inline commands (what telnet and
    many scanners send). Raises ValueError on input that is neither; the caller drops the state.
    """
    cmds, pos = [], 0
    while pos < len(buf):
        try:
            if buf[pos:pos + 1] == b"*":
                head, p = _line(buf, pos + 1)
                n = int(head)
                if n < 0 or n > 1_000_000:
                    raise ValueError("bad array length")
                args = []
                for _ in range(n):
                    if buf[p:p + 1] != b"$":
                        if p >= len(buf):
                            raise Incomplete
                        raise ValueError("expected bulk string")
                    size_line, p = _line(buf, p + 1)
                    size = int(size_line)
                    if size < 0 or size > 512 * 1024 * 1024:
                        raise ValueError("bad bulk length")
                    if len(buf) < p + size + 2:
                        raise Incomplete
                    args.append(buf[p:p + size])
                    p += size + 2
                pos = p
                if args:
                    cmds.append(args)
            else:
                end = buf.find(b"\n", pos)
                if end < 0:
                    raise Incomplete
                text = buf[pos:end].rstrip(b"\r")
                pos = end + 1
                args = text.split()
                if args:
                    cmds.append(args)
        except Incomplete:
            break
    return cmds, pos


class Flow:
    __slots__ = ("seq", "buf", "seen")

    def __init__(self, seq):
        self.seq, self.buf, self.seen = seq, b"", time.time()


class Tap:
    def __init__(self, write):
        self.flows = {}
        self.write = write

    def packet(self, frame_ip, now=None):
        """Feed one IPv4 packet (starting at the IP header)."""
        now = now or time.time()
        if len(frame_ip) < 20 or frame_ip[0] >> 4 != 4 or frame_ip[9] != 6:
            return
        ihl = (frame_ip[0] & 0x0F) * 4
        total = struct.unpack("!H", frame_ip[2:4])[0]
        tcp = frame_ip[ihl:total]
        if len(tcp) < 20:
            return
        sport, dport, seq = struct.unpack("!HHI", tcp[:8])
        if dport != PORT:
            return
        flags = tcp[13]
        payload = tcp[(tcp[12] >> 4) * 4:]
        key = (socket.inet_ntoa(frame_ip[12:16]), sport)
        flow = self.flows.get(key)
        if flags & 0x02:                                  # SYN: new connection
            self._new(key, (seq + 1) & 0xFFFFFFFF, now)
            return
        if flags & 0x05:                                  # FIN or RST, maybe with a last command
            if payload:
                self._data(key, flow or self._new(key, seq, now), seq, payload, now)
            self.flows.pop(key, None)
            return
        if not payload:
            return
        if flow is None:                                  # joined mid-connection: start here
            flow = self._new(key, seq, now)
        self._data(key, flow, seq, payload, now)

    def _new(self, key, seq, now):
        if len(self.flows) >= MAX_FLOWS:
            self.expire(now, force=True)
        flow = self.flows[key] = Flow(seq)
        flow.seen = now
        return flow

    def _data(self, key, flow, seq, payload, now):
        flow.seen = now
        diff = (seq - flow.seq) & 0xFFFFFFFF
        start = seq
        if diff >= 0x80000000:                            # starts before what we have: retransmission
            overlap = (flow.seq - seq) & 0xFFFFFFFF
            if overlap >= len(payload):
                return
            payload = payload[overlap:]
            start = flow.seq
        elif diff:                                        # gap (lost or out of order): resynchronise
            flow.buf = b""
        flow.seq = (start + len(payload)) & 0xFFFFFFFF
        flow.buf += payload
        try:
            cmds, used = parse(flow.buf)
        except ValueError:
            self.write(format_line(now, key[0], key[1], [b"<unparsed>", flow.buf[:MAX_ARG_BYTES]]))
            flow.buf = b""
            return
        for args in cmds:
            self.write(format_line(now, key[0], key[1], args))
        flow.buf = flow.buf[used:]
        if len(flow.buf) > MAX_BUFFER:
            self.write(format_line(now, key[0], key[1], [b"<oversized command dropped>", flow.buf[:MAX_ARG_BYTES]]))
            flow.buf = b""

    def expire(self, now, force=False):
        idle = 0 if force else IDLE_SECONDS
        for key in [k for k, f in self.flows.items() if now - f.seen > idle]:
            del self.flows[key]
            if force and len(self.flows) < MAX_FLOWS // 2:
                break


def main():
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_IP))
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    out = open(LOG, "a", buffering=1, encoding="ascii", errors="replace")
    tap = Tap(lambda line: out.write(line + "\n"))
    last_expire = time.time()
    print("redis-wiretap: listening for TCP to port %d, writing %s" % (PORT, LOG), file=sys.stderr)
    while True:
        data, addr = sock.recvfrom(65535)
        if addr[2] == PACKET_OUTGOING:                    # loopback shows each packet twice
            continue
        tap.packet(data)
        now = time.time()
        if now - last_expire > 60:
            tap.expire(now)
            last_expire = now


if __name__ == "__main__":
    if os.environ.get("REDIS_WIRETAP_TEST"):
        sys.exit(0)
    main()
