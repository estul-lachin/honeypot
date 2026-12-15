# Honeypot #2: Wazuh detection rules

Honeypot #2 is a real Debian 12 server (`web01`) on Google Cloud with an unprivileged bait account, next to a gateway (`hp2-gateway`) that
runs the Wazuh manager (4.14.10), a rate-limited transparent egress proxy (`hp2_egress_proxy.py`), and passive Suricata 7 IDS on `wg0`.
The victim's direct internet egress is denied at both the cloud firewall and host `nftables`; in Phase 2, only outbound public HTTP/HTTPS/DNS
is policy-routed through WireGuard to the gateway's proxy and Suricata, while all other outbound traffic is logged and dropped.
Wazuh alerts go to Microsoft Sentinel's `Hp2Wazuh_CL` table. Its first real intrusion is
written up as [INC-001](https://uig.me/writing/inc-001/).

These rules are Wazuh XML, not Sigma, and they sit outside the
[uig-detections](https://github.com/estul-lachin/uig-detections) pipeline. That pipeline reads Honeypot #1's
Cowrie and Suricata logs. Sentinel only gets Wazuh's *alerts* from this host, not the raw sshd and FIM events
these rules match. Most of these rules exist because of a real intrusion, and each one was checked against
real or self-made events, as listed below.

[`wazuh/local_rules.xml`](wazuh/local_rules.xml) is a copy of the gateway's `/var/ossec/etc/rules/local_rules.xml`,
without Wazuh's sample rule. Change it on the gateway, check with `wazuh-logtest`, restart the manager, then
update this copy.

| ID | Level | Fires on | ATT&CK | Verified by |
|---|---|---|---|---|
| 100200 | 12 | The victim probing the gateway through the tunnel (nftables log prefix `VICTIM-`). Triggers isolation. | T1046 | Test at deployment |
| 100201 | 6 | A victim outbound connection dropped by the host nftables tripwire (prefix `HP2-OUT-DROP`) | | Real attack traffic (INC-001) |
| 100202 | 12 | A tripwire drop (100201) to an internal 10.x address: lateral movement. At most one alert per 15 minutes | T1046, T1021.004 | `wazuh-logtest` on a real scan line from INC-002; verified end-to-end in Sentinel during the 2026-11-27 rebuild acceptance check (H2-37) |
| 100210 | 13 | `admin` logs in with `Accepted password` or `Accepted keyboard-interactive`, with or without failures first (`if_sid` 5715) | T1078, T1110.001 | `wazuh-logtest`: both log formats. The first version matched only `Accepted password` and missed the real attack, which used keyboard-interactive. |
| 100211 | 12 | Any add, change or delete under `/var/spool/cron` or `/etc/cron*` (`if_sid` 550/553/554) | T1053.003 | Fired on the attacker's cron writes at 02:41 and 02:43 UTC; self-test with `touch`/`rm` |
| 100212 | 12 | Any file change under `/home/admin/` (FIM with whodata, so the alert names the process and user) | T1105 | Self-test with `touch`/`rm` |
| 100213 | 13 | `admin` logs in with `Accepted publickey`: the attacker's planted key being used | T1098.004, T1078 | `wazuh-logtest` on the real log line: 118[.]36[.]203[.]94 logged in with the key 17 seconds after writing it |
| 100219–100224 | 3–13 | **Experiment 3 (Redis 6379, H2-35):** every Redis command (`100219` L3), `CONFIG SET dir/dbfilename` (`100220` L12), cron/`.ssh`/shell write target (`100221` L13), `SLAVEOF`/`REPLICAOF` external host (`100222` L12), `MODULE LOAD` (`100223` L13), `FLUSHALL`/`FLUSHDB` (`100224` L10) | T1190, T1053.003, T1098.004 | `wazuh-logtest` (11 samples) + live `redis-cli` acceptance; 6-day findings in [Research Note](https://uig.me/writing/unauthenticated-redis-six-days/) |
| 100230–100237 | 3–12 | **Experiment 4 (HTTP 80 decoy, H2-40):** all HTTP requests (`100230` L3), sensitive file probes `.env`/`.git` (`100231` L7), login/admin POST (`100232` L10), RCE/command injection (`100233` L12, tuned after Exp 4 so bare `cmd=version`/`cmd=login` no longer false-positive), LFI/traversal (`100234` L12), SQLi (`100235` L12), WebShell upload (`100236` L12), Node/RSC RCE (`100237` L12) | T1190, T1059, T1595.003, T1505.003 | Real 75-hour capture (871 requests, 5 RCE families) + 10-sample `wazuh-logtest` regression after tuning; findings in [Research Note](https://uig.me/writing/port-80-decoy-three-days/) |
| 100240–100246 | 3–13 | **Experiment 5 (Docker Remote API 2375 decoy, H2-42/H2-44):** all API requests (`100240` L3), API enumeration (`100241` L7), image pull (`100242` L10), container create (`100243` L12), host-escape container config (`privileged:true`, `/` / `/etc` / `/root` / `cron` / `docker.sock` bind, or `host` namespace; `100244` L13), container start / `exec` (`100245` L12), direct container archive upload `PUT /containers/*/archive` (`100246` L12, added after Exp 5) | T1592, T1613, T1610, T1611, T1609, T1105 | `wazuh-logtest` + 8.4-day live capture (548 requests / 79 IPs, 157 high-risk); findings in [Research Note](https://uig.me/writing/docker-api-2375-eight-days/) |
| 100260–100264 | 3–13 | **Experiment 6 / Phase 2 (controlled egress proxy, H2-02/H2-45/H2-48):** victim DNS/HTTPS SNI/HTTP via gateway proxy (`100260` L7), Stage-2 HTTP payload downloaded & quarantined `0400` (`100261` L12), proxy policy block such as POST/private-IP/rate-limit (`100262` L12), daily circuit breaker tripped (`100263` L13), and known-benign GCP Cloud Logging keepalive timeout downgrade (`100264` L3, requires exact `reason=session_timeout` + `sni=logging.googleapis.com` + port `443` + Google first-party GFE IPv4 CIDRs excluding GCP customer VMs) | T1071, T1105, T1048, T1562, T1498 | 9 unit/integration tests (`test_hp2_egress_proxy.py`), `wazuh-logtest` (incl. 9-case H2-48 GFE regression), and live end-to-end Sentinel acceptance on 2026-12-15 |
| 100265–100266 | 10–12 | **Experiment 6 / Phase 2 (Gateway Suricata 7 on `wg0`, H2-16/H2-45):** any ET Open Suricata alert on victim egress (`100265` L10, `if_sid` 86601), escalated to L12 (`100266`) on `ET MALWARE`/`TROJAN`/`EXPLOIT`/`COINMINER`/`CURRENT_EVENTS`/`CINS` | T1071, T1105 | `wazuh-logtest` + live ET Open alert capture on `wg0` ingested into Sentinel on 2026-12-15 |

Rule 100202 was added during [INC-002](https://uig.me/writing/inc-002/), after a scan inside the victim went unalerted. Rules 100210-100213 were added during INC-001 to close the gaps it exposed (see the report's
*Detection improvements*). Rule 40112, which caught the intrusion, fires only when failures come before a
success. An attacker who already has the password produces only rule 5715 at level 3.

## Sentinel

One scheduled analytics rule on `Hp2Wazuh_CL` raises incidents from these alerts. Its query is
[`sentinel/hp2-wazuh-high.kql`](sentinel/hp2-wazuh-high.kql). It runs every 15 minutes on `rule_level >= 12` and
groups each run's alerts by source IP, agent and rule. IP and Host are its entities, and level 13 and above is High. Each run reads what was
*ingested* in its window: `ingestion_time() > ago(15m) and ingestion_time() <= now()`. Both bounds are needed.
Sentinel can start a run up to 5 minutes after its window ends, with `now()` set to the window's end. With only
the lower bound, events ingested in those minutes were alerted twice (uig-detections' README has the details).

Since 2026-11-14 15:36 UTC the gateway's uploader (`hp2_sentinel.py`) sends at most one rule 100201 alert per
destination IP:port per hour, so 100201 counts in Sentinel after that are not attempt counts; the full numbers are in
the gateway's Wazuh alerts (`/var/ossec/logs/alerts/`, rotated daily). Alerts at level 10 or higher are always
uploaded, even after the 20 MB daily budget is used up.

H2-38: the uploader does not send four fixed commands that google-guest-agent runs on the victim as root:
`getconf CLK_TCK` (about every 5 seconds) and three `ip route list table local ... dev ens4` variants. Before
this change their rule 80792 alerts were about 84% of the upload, roughly 42-58 MB a day, and on 2026-11-29 they
used up the budget at 07:27 UTC, so later Redis commands reached only the gateway archive. A row is skipped only
if all of these hold: rule 80792, level below 10, uid 0, auid unset (a system service, not a login session), the
same exe, and an argv parsed from the raw EXECVE record in `full_log` that matches exactly. Anything else is sent,
including the same program run by another user, with other arguments, or with a record that cannot be parsed. The
gateway archive is unchanged, and the journal line reports a count of `known-benign guest-agent command(s) skipped`.
The uploader and its tests are in [`sentinel/`](sentinel/) (`python3 -m unittest test_hp2_sentinel`).

Level 12 is the threshold instead of 10 because rule 2502 (level 10) fires about every 7 minutes from constant
scanning.
