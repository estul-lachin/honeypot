"""hp2_sentinel.py 的 H2-38 测试：python3 -m unittest test_hp2_sentinel（在本目录运行）。"""

import unittest

import hp2_sentinel as h

GETCONF = ('type=SYSCALL msg=audit(1795910407.654:42021): arch=c000003e syscall=59 success=yes exit=0 '
           'ppid=433 pid=45482 auid=4294967295 uid=0 comm="getconf" exe="/usr/bin/getconf" key="audit-wazuh-c"'
           '\x1dARCH=x86_64 SYSCALL=execve AUID="unset" UID="root" '
           'type=EXECVE msg=audit(1795910407.654:42021): argc=2 a0="getconf" a1="CLK_TCK" '
           'type=CWD msg=audit(1795910407.654:42021): cwd="/"')
IP11 = ('type=EXECVE msg=audit(1795910407.700:42022): argc=11 a0="ip" a1="route" a2="list" a3="table" '
        'a4="local" a5="type" a6="local" a7="proto" a8="66" a9="dev" a10="ens4" type=CWD msg=audit(1): cwd="/"')


def row(full_log=GETCONF, exe="/usr/bin/getconf", uid="0", auid="4294967295", rule=80792, level=3):
    return {"timestamp": "2026-11-29T10:00:00.000000Z", "rule_id": rule, "rule_level": level,
            "audit_exe": exe, "audit_uid": uid, "audit_auid": auid, "full_log": full_log}


class ExecveArgs(unittest.TestCase):
    def test_parses_full_argv(self):
        self.assertEqual(h.execve_args(GETCONF), ("getconf", "CLK_TCK"))
        self.assertEqual(len(h.execve_args(IP11)), 11)

    def test_truncated_record_is_none(self):
        cut = IP11.split(' a9=')[0]
        self.assertIsNone(h.execve_args(cut))

    def test_hex_encoded_arg_is_none(self):
        # auditd 把含空格或引号的参数编成不带引号的十六进制
        self.assertIsNone(h.execve_args('type=EXECVE msg=audit(1): argc=2 a0="getconf" a1=434C4B5F54434B'))

    def test_no_execve_record(self):
        self.assertIsNone(h.execve_args("type=SYSCALL msg=audit(1): comm=\"getconf\""))
        self.assertIsNone(h.execve_args(None))


class KnownBenign(unittest.TestCase):
    def test_guest_agent_commands_skipped(self):
        self.assertTrue(h.known_benign(row()))
        self.assertTrue(h.known_benign(row(IP11, exe="/usr/bin/ip")))

    def test_other_user_is_kept(self):
        self.assertFalse(h.known_benign(row(uid="110")))           # redis 用户
        self.assertFalse(h.known_benign(row(auid="1000")))         # 登录会话

    def test_other_args_are_kept(self):
        self.assertFalse(h.known_benign(row(GETCONF.replace('"CLK_TCK"', '"PAGESIZE"'))))
        self.assertFalse(h.known_benign(row(GETCONF.replace('argc=2 a0="getconf" a1="CLK_TCK"',
                                                            'argc=3 a0="getconf" a1="CLK_TCK" a2="x"'))))
        self.assertFalse(h.known_benign(row(IP11.replace('"ens4"', '"wg0"'), exe="/usr/bin/ip")))

    def test_exe_must_match(self):
        self.assertFalse(h.known_benign(row(exe="/tmp/getconf")))

    def test_other_rule_or_high_level_is_kept(self):
        self.assertFalse(h.known_benign(row(rule=80700)))
        self.assertFalse(h.known_benign(row(level=12)))

    def test_unparsable_is_kept(self):
        self.assertFalse(h.known_benign(row("type=SYSCALL comm=\"getconf\"")))


class Triage(unittest.TestCase):
    def test_benign_skipped_before_budget(self):
        other = row(GETCONF.replace('"CLK_TCK"', '"PAGESIZE"'))
        rows = [(row(), 1), (other, 2), (row(IP11, exe="/usr/bin/ip"), 3)]
        state = {"sent_today": 0}
        allowed, dropped, suppressed, benign = h.triage(rows, state, 10_000_000, lambda: None)
        self.assertEqual([p for _, p in allowed], [2])
        self.assertEqual((dropped, suppressed, benign), (0, 0, 2))


class SuricataFields(unittest.TestCase):
    def test_shape_maps_suricata_eve_ip_fields(self):
        alert = {
            "timestamp": "2026-12-15T12:00:07.123+0000",
            "id": "1797000000.1",
            "agent": {"id": "000", "name": "hp2-gateway"},
            "rule": {"id": "100266", "level": 12, "description": "Suricata C2", "groups": ["honeypot2"]},
            "data": {"src_ip": "10.99.0.2", "src_port": 45124, "dest_ip": "198.51.100.7", "dest_port": 80, "proto": "TCP"},
        }
        shaped = h.shape(alert)
        self.assertEqual(shaped["src_ip"], "10.99.0.2")
        self.assertEqual(shaped["dst_ip"], "198.51.100.7")
        self.assertEqual(shaped["dst_port"], 80)
        self.assertEqual(shaped["protocol"], "TCP")


class Phase2NoiseDedup(unittest.TestCase):
    def test_proxy_and_suricata_dedup_by_dimension_and_dst(self):
        r1 = {
            "timestamp": "2026-12-15T20:00:01.000000Z", "rule_id": 100262, "rule_level": 12,
            "dst_ip": "107.167.83.34", "dst_port": 443,
            "full_log": '{"reason":"hourly_requests_exceeded","dstip":"107.167.83.34"}',
        }
        r2 = dict(r1, timestamp="2026-12-15T20:00:05.000000Z")
        r3 = dict(r1, timestamp="2026-12-15T20:00:06.000000Z",
                  full_log='{"reason":"method_not_allowed","dstip":"107.167.83.34"}')
        s1 = {
            "timestamp": "2026-12-15T20:00:10.000000Z", "rule_id": 100266, "rule_level": 12,
            "dst_ip": "8.8.8.8", "dst_port": 53,
            "full_log": '{"alert":{"signature_id":2047928}}',
        }
        s2 = dict(s1, timestamp="2026-12-15T20:00:20.000000Z")
        s3 = dict(s1, timestamp="2026-12-15T20:00:25.000000Z", full_log='{"alert":{"signature_id":2099999}}')
        # 100261 (Stage-2 download) and 100263 (circuit breaker) must NEVER be deduped
        d1 = {"timestamp": "2026-12-15T20:01:00.000000Z", "rule_id": 100261, "rule_level": 12,
              "dst_ip": "198.51.100.1", "dst_port": 80, "full_log": '{"event_type":"http_download"}'}
        d2 = dict(d1, timestamp="2026-12-15T20:01:05.000000Z")
        state = {"sent_today": 0}
        rows = [(r1, 1), (r2, 2), (r3, 3), (s1, 4), (s2, 5), (s3, 6), (d1, 7), (d2, 8)]
        allowed, dropped, suppressed, benign = h.triage(rows, state, 20_000_000, lambda: None)
        self.assertEqual([p for _, p in allowed], [1, 3, 4, 6, 7, 8])
        self.assertEqual((dropped, suppressed, benign), (0, 2, 0))


if __name__ == "__main__":
    unittest.main()
