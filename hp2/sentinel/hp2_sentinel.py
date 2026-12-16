#!/usr/bin/env python3
"""把 Honeypot #2 的 Wazuh 告警发送到 Microsoft Sentinel（Azure Monitor Logs Ingestion API）。

运行在 Gateway 上，由 hp2-sentinel.timer 每 10 分钟触发一次，跑完即退出。
结构沿用 uig-honeypot/vps/sentinel.py（断点续传、分批 gzip、重试），区别有三处：

1. 轮转：Wazuh 在 UTC 午夜把 alerts.json 移到 YYYY/Mon/ossec-alerts-DD.json，随后压缩成 .gz，
   压缩后 inode 会变，无法按 inode 跟踪。这里改为记录文件开头若干字节的哈希（head），
   发现 inode 变化时，在最近几天的轮转文件里找 head 相同的那个，从上次的位置读完。
2. 每日上限（H2-04 / 预算）：攻击者可以制造大量告警。每个 UTC 日最多发送 HP2_DAILY_BYTES 字节
   （默认 20 MB），超出部分不再发送但照常推进读取位置，并在 stderr 写警告（进入 journald）。
   原始告警仍完整保存在 Gateway 归档中。
   H2-30：级别 >= PRIORITY_LEVEL（10）的告警不受上限约束，永远发送（只计入用量），
   这样噪音再多也挤不掉 100210/100211/100212 这类关键告警。
4. 去重（H2-30）：NOISE_RULES 里的规则（100201 出站被拦）按（目标 IP, 端口）去重，
   同一组合在 DEDUP_SECONDS（1 小时，按告警自身时间）内只发送第一条，其余只留在 Gateway 归档。
   新目标仍会立刻上报。
5. 已知良性命令（H2-38）：受害机上 google-guest-agent 以 root 身份每隔几秒执行 `getconf CLK_TCK`
   和三种固定的 `ip route list table local ...`，auditd 每次都产生 80792，一天约 42 MB，占上传量的 84%，
   把 Redis 记录挤出了每日预算。KNOWN_BENIGN 里的命令不上传，但只有同时满足以下条件才算：
   规则 80792、级别 < PRIORITY_LEVEL、uid=0、auid 未设置（4294967295，系统服务而非登录会话）、
   exe 一致、并且从 full_log 的 EXECVE 记录里解析出的完整参数与清单逐字相同。
   参数解析不出来（例如被截断，或者含空格而被 auditd 编成十六进制）时照常上传。
   Gateway 归档不受影响。
3. 字段：Wazuh 告警是嵌套 JSON，这里展平成 Hp2Wazuh_CL 的列（规则、MITRE、来源、auditd 命令行、
   FIM 路径与操作者），full_log 截断到 2000 字符。

凭据来自环境变量 HP2_AZ_TENANT / HP2_AZ_CLIENT_ID / HP2_AZ_CLIENT_SECRET / HP2_AZ_DCE / HP2_AZ_DCR。
缺任何一个就什么也不做。对应的服务主体只在 dcr-uig-hp2 这一个 DCR 上有写入权限，与 #1 互不影响。
"""

import argparse
import datetime
import glob
import gzip
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

STREAM = "Custom-Hp2WazuhRaw"
BATCH_BYTES = 800_000            # API 单次上限 1 MB
DEFAULT_DAILY_BYTES = 20_000_000  # 每个 UTC 日最多发送 20 MB
MAX_READ_BYTES = 8_000_000       # 每次运行每个文件最多读 8 MB，剩下的下次再读（控制内存）
FULL_LOG_MAX = 2000
DIFF_MAX = 1000
HEAD_BYTES = 256
ROTATED_LOOKBACK_DAYS = 3
PRIORITY_LEVEL = 10              # 级别 >= 10 不受每日上限约束
NOISE_RULES = {100201, 100262, 100265, 100266}  # 需要按小时去重的高频规则（100261/100263/100210-100213 永不去重）
DEDUP_SECONDS = 3600             # 同一（规则, 维度, 目标 IP, 端口）每小时最多发送一条
_DST_RE = re.compile(r"DST=(\S+).*?DPT=(\d+)")
_PROXY_REASON_RE = re.compile(r'"reason"\s*:\s*"([^"]+)"')
_SURI_SID_RE = re.compile(r'"signature_id"\s*:\s*(\d+)')
# H2-38：google-guest-agent 的固定命令（exe, 完整参数）。只在 rule 80792 + uid 0 + auid 未设置时生效。
BENIGN_RULE = 80792
AUID_UNSET = "4294967295"
KNOWN_BENIGN = {
    ("/usr/bin/getconf", ("getconf", "CLK_TCK")),
    ("/usr/bin/ip", ("ip", "route", "list", "table", "local", "type", "local", "dev", "ens4")),
    ("/usr/bin/ip", ("ip", "route", "list", "table", "local", "type", "local", "proto", "66", "dev", "ens4")),
    ("/usr/bin/ip", ("ip", "route", "list", "table", "local", "scope", "host", "type", "local", "dev", "ens4")),
}
_EXECVE_RE = re.compile(r'type=EXECVE msg=audit\([^)]*\): argc=(\d+)((?: a\d+="[^"]*")*)')
_ARG_RE = re.compile(r' a(\d+)="([^"]*)"')
ENV_KEYS = ("HP2_AZ_TENANT", "HP2_AZ_CLIENT_ID", "HP2_AZ_CLIENT_SECRET", "HP2_AZ_DCE", "HP2_AZ_DCR")

# Hp2Wazuh_CL 的列与类型（与 hp2-sentinel.sh 中的列定义保持一致）
FIELDS = {
    "timestamp": str, "alert_id": str, "agent_id": str, "agent_name": str,
    "rule_id": int, "rule_level": int, "rule_description": str, "rule_groups": str,
    "mitre_ids": str, "mitre_tactics": str,
    "src_ip": str, "src_port": int, "dst_ip": str, "dst_port": int, "protocol": str,
    "src_user": str, "dst_user": str,
    "audit_command": str, "audit_exe": str, "audit_auid": str, "audit_uid": str,
    "audit_session": str, "audit_tty": str, "audit_success": str,
    "fim_path": str, "fim_event": str, "fim_user": str, "fim_process": str, "fim_diff": str,
    "location": str, "full_log": str,
}


class Fatal(Exception):
    pass


# ---------------------------------------------------------------- 字段展平

def _get(d, *path):
    for p in path:
        if not isinstance(d, dict):
            return None
        d = d.get(p)
    return d


def _join(v):
    if isinstance(v, list):
        return ",".join(str(x) for x in v) or None
    return v


def _cut(s, n):
    if s is None:
        return None
    s = str(s)
    return s if len(s) <= n else s[:n] + "…[truncated]"


def utc(ts):
    """Wazuh 的 "2026-11-14T00:04:25.123+0000" → "2026-11-14T00:04:25.123000Z"。"""
    t = datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z").astimezone(datetime.timezone.utc)
    return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def audit_command(execve):
    """{"a0": "cat", "a1": "/etc/passwd"} → "cat /etc/passwd"（按参数序号排列）。"""
    if not isinstance(execve, dict):
        return None
    args = []
    for k in sorted((k for k in execve if k[:1] == "a" and k[1:].isdigit()), key=lambda k: int(k[1:])):
        args.append(str(execve[k]))
    return " ".join(args) or None


def shape(alert):
    """一条 Wazuh 告警 → Hp2Wazuh_CL 的一行；无法使用时返回 None。"""
    if not isinstance(alert, dict) or "timestamp" not in alert or not isinstance(alert.get("rule"), dict):
        return None
    try:
        ts = utc(alert["timestamp"])
    except (TypeError, ValueError):
        return None
    rule, data, sc = alert["rule"], alert.get("data") or {}, alert.get("syscheck") or {}
    row = {
        "timestamp": ts,
        "alert_id": alert.get("id"),
        "agent_id": _get(alert, "agent", "id"),
        "agent_name": _get(alert, "agent", "name"),
        "rule_id": rule.get("id"),
        "rule_level": rule.get("level"),
        "rule_description": rule.get("description"),
        "rule_groups": _join(rule.get("groups")),
        "mitre_ids": _join(_get(rule, "mitre", "id")),
        "mitre_tactics": _join(_get(rule, "mitre", "tactic")),
        "src_ip": data.get("srcip") or data.get("src_ip"),
        "src_port": data.get("srcport") or data.get("src_port"),
        "dst_ip": data.get("dstip") or data.get("dest_ip"),
        "dst_port": data.get("dstport") or data.get("dest_port"),
        "protocol": data.get("protocol") or data.get("proto"),
        "src_user": data.get("srcuser"),
        "dst_user": data.get("dstuser"),
        "audit_command": _cut(audit_command(_get(data, "audit", "execve")), FULL_LOG_MAX),
        "audit_exe": _get(data, "audit", "exe"),
        "audit_auid": _get(data, "audit", "auid"),
        "audit_uid": _get(data, "audit", "uid"),
        "audit_session": _get(data, "audit", "session"),
        "audit_tty": _get(data, "audit", "tty"),
        "audit_success": _get(data, "audit", "success"),
        "fim_path": sc.get("path"),
        "fim_event": sc.get("event"),
        "fim_user": _get(sc, "audit", "login_user", "name") or _get(sc, "audit", "user", "name"),
        "fim_process": _get(sc, "audit", "process", "name"),
        "fim_diff": _cut(sc.get("diff"), DIFF_MAX),
        "location": alert.get("location"),
        "full_log": _cut(alert.get("full_log"), FULL_LOG_MAX),
    }
    out = {}
    for k, typ in FIELDS.items():
        v = row.get(k)
        if v is None or v == "":
            continue
        try:
            out[k] = typ(v)
        except (TypeError, ValueError):
            continue
    return out


# ---------------------------------------------------------------- 读取与轮转

def _open(path):
    return (gzip.open if path.endswith(".gz") else open)(path, "rb")


def head(path, offset):
    """文件开头（最多 256 字节，且不超过 offset）的哈希。gz 文件按解压后的内容计算。"""
    with _open(path) as fh:
        return hashlib.sha256(fh.read(min(offset, HEAD_BYTES))).hexdigest()


def read_from(path, offset, limit=MAX_READ_BYTES):
    """从 offset 开始读取完整的行（最多约 limit 字节）。返回 ([(row, 行尾位置)], 新 offset)。"""
    with _open(path) as fh:
        fh.seek(offset)
        data = fh.read(limit)
    end = data.rfind(b"\n") + 1
    rows, pos = [], offset
    for line in data[:end].splitlines(keepends=True):
        pos += len(line)
        try:
            row = shape(json.loads(line))
        except ValueError:
            row = None
        if row:
            rows.append((row, pos))
    return rows, offset + end


def rotated_candidates(logs, now):
    """最近几天的轮转文件：YYYY/Mon/ossec-alerts-DD.json 或 .json.gz。"""
    out = []
    for d in range(ROTATED_LOOKBACK_DAYS + 1):
        day = now - datetime.timedelta(days=d)
        base = os.path.join(logs, day.strftime("%Y"), day.strftime("%b"), f"ossec-alerts-{day:%d}.json")
        out += [p for p in (base, base + ".gz") if os.path.exists(p)]
    return out


def find_rotated(logs, state, now):
    """在轮转文件里找到我们之前在读的那个（用 head 哈希识别）。"""
    off, want = state.get("offset", 0), state.get("head")
    if not want:
        return None
    for p in rotated_candidates(logs, now):
        try:
            if head(p, off) == want:
                return p
        except (OSError, EOFError):
            continue
    return None


def plan(logs, state, now):
    """返回 [(path, 起始 offset, 是否 live 文件)]，按先后顺序。"""
    live = os.path.join(logs, "alerts.json")
    live_ino = os.stat(live).st_ino if os.path.exists(live) else None
    work = []
    continue_live = False
    if state and state.get("inode") is not None:
        off = state.get("offset", 0)
        same_file = (state.get("inode") == live_ino and os.path.getsize(live) >= off
                     and (not off or head(live, off) == state.get("head")))
        if same_file:
            continue_live = True
        else:
            # inode 变了，或者 inode 被新文件复用但开头内容不同：旧文件已被轮转
            rotated = find_rotated(logs, state, now)
            if rotated:
                work.append((rotated, off, False))
            elif off:
                print("warning: rotated file for previous alerts.json not found; "
                      "up to the last 10 minutes before rotation may be missing", file=sys.stderr)
    if live_ino is not None:
        start = state.get("offset", 0) if continue_live else 0
        work.append((live, start, True))
    return work, live_ino


# ---------------------------------------------------------------- 发送

class Client:
    def __init__(self, env, opener=urllib.request.urlopen):
        self.env, self.open, self.token, self.expires = env, opener, None, 0

    def _token(self):
        if self.token and time.time() < self.expires - 300:
            return self.token
        body = urllib.parse.urlencode({
            "grant_type": "client_credentials", "client_id": self.env["HP2_AZ_CLIENT_ID"],
            "client_secret": self.env["HP2_AZ_CLIENT_SECRET"], "scope": "https://monitor.azure.com//.default",
        }).encode()
        url = f"https://login.microsoftonline.com/{self.env['HP2_AZ_TENANT']}/oauth2/v2.0/token"
        with self.open(urllib.request.Request(url, data=body), timeout=30) as r:
            tok = json.load(r)
        self.token, self.expires = tok["access_token"], time.time() + int(tok.get("expires_in", 3600))
        return self.token

    def post(self, rows):
        url = (f"{self.env['HP2_AZ_DCE'].rstrip('/')}/dataCollectionRules/{self.env['HP2_AZ_DCR']}"
               f"/streams/{STREAM}?api-version=2023-01-01")
        body = gzip.compress(json.dumps(rows, separators=(",", ":")).encode())
        for attempt in range(4):
            req = urllib.request.Request(url, data=body, method="POST", headers={
                "Authorization": f"Bearer {self._token()}", "Content-Type": "application/json",
                "Content-Encoding": "gzip"})
            try:
                with self.open(req, timeout=60) as r:
                    if r.status in (200, 204):
                        return
            except urllib.error.HTTPError as e:
                if e.code in (401, 403):
                    raise Fatal(f"ingestion refused ({e.code}): check the secret and the DCR role") from e
                if e.code not in (429, 500, 502, 503, 504):
                    raise Fatal(f"ingestion failed ({e.code}): {e.read()[:300]!r}") from e
                wait = int(e.headers.get("Retry-After", 0) or 0) or 5 * 2 ** attempt
            except (urllib.error.URLError, TimeoutError, OSError):
                wait = 5 * 2 ** attempt
            time.sleep(min(wait, 60))
        raise Fatal("ingestion failed after retries")


def size_of(row):
    return len(json.dumps(row, separators=(",", ":"))) + 1


def batches(rows):
    batch, size = [], 2
    for row, pos in rows:
        n = size_of(row)
        if batch and size + n > BATCH_BYTES:
            yield batch
            batch, size = [], 2
        batch.append((row, pos))
        size += n
    if batch:
        yield batch


# ---------------------------------------------------------------- 状态

def load_state(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return None


def save_state(path, state):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh)
    os.replace(tmp, path)


def _epoch(ts):
    """shape() 产生的 UTC 时间字符串 → 秒；无法解析时返回 None。"""
    try:
        return datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(
            tzinfo=datetime.timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def noise_key(row):
    """高频规则的去重键；不是去重规则返回 None（100261/100263/100210-100213 永不去重）。"""
    rid = row.get("rule_id")
    if rid not in NOISE_RULES:
        return None
    dst, port = row.get("dst_ip"), row.get("dst_port")
    full_log = row.get("full_log") or ""
    if not dst or not port:
        m = _DST_RE.search(full_log)
        if m:
            dst, port = m.group(1), m.group(2)
    if rid == 100262:
        rm = _PROXY_REASON_RE.search(full_log)
        dim = rm.group(1) if rm else (row.get("rule_description") or "")
        return f"{rid}|{dim}|{dst}|{port}"
    if rid in (100265, 100266):
        sm = _SURI_SID_RE.search(full_log)
        dim = sm.group(1) if sm else (row.get("rule_description") or "")
        return f"{rid}|{dim}|{dst}|{port}"
    return f"{rid}|{dst}|{port}"


def execve_args(full_log):
    """从 auditd 原始记录里取出 EXECVE 的完整参数（元组）；记录不完整或参数被十六进制编码时返回 None。"""
    m = _EXECVE_RE.search(full_log or "")
    if not m:
        return None
    argc = int(m.group(1))
    args = _ARG_RE.findall(m.group(2))
    if len(args) != argc or [int(i) for i, _ in args] != list(range(argc)):
        return None
    return tuple(v for _, v in args)


def known_benign(row):
    """H2-38：是不是 google-guest-agent 的已知固定命令。条件见文件开头第 5 条。"""
    if row.get("rule_id") != BENIGN_RULE or (row.get("rule_level") or 0) >= PRIORITY_LEVEL:
        return False
    if row.get("audit_uid") != "0" or row.get("audit_auid") != AUID_UNSET:
        return False
    args = execve_args(row.get("full_log"))
    return args is not None and (row.get("audit_exe"), args) in KNOWN_BENIGN


def triage(rows, state, daily_bytes, warn):
    """决定每一行是发送、因上限丢弃、作为重复噪音抑制，还是作为已知良性命令跳过。
    返回（发送列表, 丢弃数, 抑制数, 良性数）。"""
    allowed, dropped, suppressed, benign = [], 0, 0, 0
    used = state["sent_today"]
    seen = state.setdefault("seen", {})
    for row, pos in rows:
        if known_benign(row):
            benign += 1
            continue
        key = noise_key(row)
        t = _epoch(row.get("timestamp"))
        if key is not None and t is not None:
            last = seen.get(key)
            if last is not None and 0 <= t - last < DEDUP_SECONDS:
                suppressed += 1
                continue
        n = size_of(row)
        priority = (row.get("rule_level") or 0) >= PRIORITY_LEVEL
        if not priority and used + n > daily_bytes:
            dropped += 1
            warn()
            continue
        if key is not None and t is not None:
            seen[key] = t
        allowed.append((row, pos))
        used += n
    return allowed, dropped, suppressed, benign


def _prune(seen, now):
    cutoff = now.timestamp() - 2 * DEDUP_SECONDS
    for k in [k for k, v in seen.items() if v < cutoff]:
        del seen[k]


def run(logs, state_path, client, now, daily_bytes=DEFAULT_DAILY_BYTES):
    """返回（发送数, 因上限丢弃数, 去重抑制数, 已知良性跳过数）。"""
    state = load_state(state_path) or {}
    today = now.strftime("%Y-%m-%d")
    if state.get("day") != today:
        state["day"], state["sent_today"], state["dropped_today"] = today, 0, 0
        state["suppressed_today"] = 0
        state["benign_today"] = 0
    state.setdefault("suppressed_today", 0)
    state.setdefault("benign_today", 0)
    warned = [state.get("sent_today", 0) >= daily_bytes]

    def warn():
        if not warned[0]:
            print(f"warning: daily Sentinel budget of {daily_bytes} bytes reached; low-level alerts "
                  f"today stay only in the Gateway archive (level >= {PRIORITY_LEVEL} still sent)",
                  file=sys.stderr)
            warned[0] = True

    work, live_ino = plan(logs, state if "offset" in state else None, now)
    sent = dropped = suppressed = benign = 0
    for path, start, is_live in work:
        rows, end = read_from(path, start)
        file_ino = live_ino if is_live else state.get("inode")
        # 逐条判断：优先级告警永远发送；其余受每日上限约束；噪音规则先去重。
        # 读取位置照常推进，被丢弃/抑制的行不会在第二天补发。
        allowed, d, sup, ben = triage(rows, state, daily_bytes, warn)
        dropped += d
        suppressed += sup
        benign += ben
        state["dropped_today"] += d
        state["suppressed_today"] += sup
        state["benign_today"] += ben
        for batch in batches(allowed):
            client.post([r for r, _ in batch])
            sent += len(batch)
            state["sent_today"] += sum(size_of(r) for r, _ in batch)
            pos = batch[-1][1]
            state.update({"inode": file_ino, "offset": pos, "head": head(path, pos)})
            save_state(state_path, state)
        if is_live:
            state.update({"inode": live_ino, "offset": end, "head": head(path, end) if end else None})
        else:
            # 轮转文件读完了，接下来从 live 文件开头开始
            state.update({"inode": live_ino, "offset": 0, "head": None})
        _prune(state.setdefault("seen", {}), now)
        save_state(state_path, state)
    if live_ino is None and not work:
        save_state(state_path, state)
    return sent, dropped, suppressed, benign


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--logs", default="/var/ossec/logs/alerts", help="Wazuh alerts 目录")
    ap.add_argument("--state", default="/var/lib/hp2-sentinel/state.json", help="状态文件")
    a = ap.parse_args(argv)
    env = {k: os.environ.get(k, "").strip() for k in ENV_KEYS}
    if not all(env.values()):
        print("Sentinel settings not set; skipping")
        return 0
    daily = int(os.environ.get("HP2_DAILY_BYTES", DEFAULT_DAILY_BYTES))
    os.makedirs(os.path.dirname(os.path.abspath(a.state)), mode=0o700, exist_ok=True)
    try:
        sent, dropped, suppressed, benign = run(a.logs, a.state, Client(env),
                                        datetime.datetime.now(datetime.timezone.utc), daily)
    except Fatal as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    msg = f"sent {sent} alert(s) to Sentinel"
    if dropped:
        msg += f", {dropped} over the daily budget kept only in the archive"
    if suppressed:
        msg += f", {suppressed} repeated noise alert(s) suppressed"
    if benign:
        msg += f", {benign} known-benign guest-agent command(s) skipped"
    print(msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
