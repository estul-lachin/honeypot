# Honeypot #2: rebuild runbook

How to rebuild the victim (`web01`) from an official Debian image (H2-11), written down during the
experiment 3 rebuild on 2026-11-27. Decisions are referenced by ID (H2-xx); they live in the Honeypot #2
decision register. Commands marked **Mac** run on the Mac (gcloud logged in, project `honeypot2-514618`),
**GW** on the gateway (`gcloud compute ssh hp2-gateway --zone us-west1-b --tunnel-through-iap`),
**V** on the victim.

Never boot or attach an evidence snapshot (H2-12). Every rebuild gives the victim a new WireGuard key
and a new Wazuh agent key, and removes the old peer and agent (H2-11). The setup scripts used for the
first build are in the gateway user's home: `wg-setup.sh` (WireGuard, both sides), `gw-wazuh-manager.sh`,
`gw-archives.sh`, and `hp2/` (the Sentinel uploader).

## 0. Before you start

- The old victim is stopped and its evidence snapshot exists (`gcloud compute snapshots list`).
- Gateway disk below 80 % (`df -h /`).

## 1. Gateway: retire the old victim, load the rules

```sh
# GW
sudo /var/ossec/bin/manage_agents -r 001                      # old web01 agent
sudo wg set wg0 peer <old victim public key> remove            # `sudo wg show` lists it
# /etc/wireguard/wg0.conf: delete the old [Peer] block (the new one is added in step 4).
# The gateway keeps its own key: ~/wg-setup.sh refuses to overwrite it. Only the rebuilt victim gets a
# new key pair (H2-11). Gateway public key: sudo cat /etc/wireguard/public.key
ssh-keygen -R 10.99.0.2                                        # old victim host key
# copy hp2/wazuh/local_rules.xml and local_decoder.xml from this repo to
# /var/ossec/etc/rules/ and /var/ossec/etc/decoders/ (owner wazuh:wazuh, mode 660), then:
sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
```

The gateway does not need Wazuh's vulnerability detection (it filled 1.8 GB of the 10 GB disk): set
`<vulnerability-detection><enabled>no</enabled>` in `/var/ossec/etc/ossec.conf`, restart the manager and
delete `/var/ossec/queue/vd` and the contents of `/var/ossec/tmp`.

## 2. Cloud: new victim, build-only rules

```sh
# Mac. Deleting the old instance also deletes its disk; the evidence snapshot stays.
gcloud compute instances delete web01 --zone us-west1-b
gcloud compute firewall-rules create hp2-build-victim-iap --network hp2-vpc --direction INGRESS \
  --priority 900 --source-ranges 35.235.240.0/20 --allow tcp:22 --target-tags victim
gcloud compute firewall-rules create hp2-build-victim-egress --network hp2-vpc --direction EGRESS \
  --priority 800 --destination-ranges 0.0.0.0/0 --allow tcp:80,tcp:443 --target-tags victim
gcloud compute instances create web01 --zone us-west1-b --machine-type e2-micro \
  --image-family debian-12 --image-project debian-cloud --boot-disk-size 10GB \
  --subnet hp2-subnet --private-network-ip 10.20.0.20 --stack-type IPV4_ONLY \
  --no-service-account --no-scopes --tags victim \
  --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
  --metadata enable-oslogin=TRUE,block-project-ssh-keys=TRUE
```

Until step 8 the victim is reached with `gcloud compute ssh web01 --zone us-west1-b --tunnel-through-iap`.
Its public SSH rule (`hp2-victim-ssh-public`, the old bait) is deleted in step 10, not before.

## 3. Victim: base system

```sh
# V
sudo apt-get update && sudo DEBIAN_FRONTEND=noninteractive apt-get -y full-upgrade
sudo apt-get -y purge 'exim4*'                                  # H2-20
sudo apt-get -y install nftables wireguard-tools auditd redis-server
sudo fallocate -l 1G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile \
  && sudo swapon /swapfile && echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab   # H2-36
sudo apt-get clean
```

## 4. Victim: WireGuard and the management channel (H2-06)

```sh
# V
sudo sh -c 'umask 077; wg genkey > /etc/wireguard/private.key'
sudo wg pubkey < /etc/wireguard/private.key                    # -> victim public key
# /etc/wireguard/wg0.conf = hp2/victim/wg0.conf with the gateway public key from step 1
sudo systemctl enable --now wg-quick@wg0
sudo useradd -m -s /bin/bash hp2admin                           # no password
echo 'hp2admin ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/hp2admin && sudo chmod 440 /etc/sudoers.d/hp2admin
sudo install -d -m 755 /etc/ssh/mgmt_authorized_keys
# put the gateway's ~/.ssh/victim_mgmt.pub in /etc/ssh/mgmt_authorized_keys/hp2admin (mode 644)
# /etc/ssh/sshd_config_mgmt and /etc/systemd/system/sshd-mgmt.service from hp2/victim/
sudo systemctl daemon-reload && sudo systemctl enable --now sshd-mgmt
```

```sh
# GW: add the victim as the WireGuard peer, then test
sudo wg set wg0 peer <victim public key> allowed-ips 10.99.0.2/32   # and add the same [Peer] to wg0.conf
sudo systemctl restart wg-quick@wg0 && sudo wg show
ping -c2 10.99.0.2 && ssh victim true
```

## 5. Victim: Redis (H2-31, H2-32)

```sh
# V
sudo sed -i -e 's/^bind .*/bind 0.0.0.0/' -e 's/^protected-mode .*/protected-mode no/' \
  -e 's/^# *save ""/save ""/' -e '/^save [0-9]/d' \
  -e 's/^# *maxmemory <bytes>/maxmemory 64mb/' -e 's/^# *maxmemory-policy .*/maxmemory-policy allkeys-lru/' \
  -e 's/^enable-module-command .*/enable-module-command yes/' /etc/redis/redis.conf
grep -E '^(bind|protected-mode|save|maxmemory|enable-module-command)' /etc/redis/redis.conf  # = hp2/victim/redis-hp2.conf
sudo systemctl restart redis-server
# command log (H2-34)
sudo useradd -r -s /usr/sbin/nologin hp2mon
sudo install -d -o hp2mon -g hp2mon -m 750 /var/log/redis-monitor
# /etc/systemd/system/redis-monitor.service and /etc/logrotate.d/redis-monitor from hp2/victim/
sudo systemctl daemon-reload && sudo systemctl enable --now redis-monitor
redis-cli PING && tail -1 /var/log/redis-monitor/monitor.log   # a "PING" line
```

Debian's `redis-server.service` is sandboxed (`ProtectSystem=strict`), and Redis runs as `redis` without a
login shell: a `CONFIG SET dir` to cron or `.ssh` paths fails on write. That is the realistic Debian
default and is kept (H2-32); the attempt is still logged (rules 100220-100221).

## 6. Victim: Wazuh agent (H2-04, H2-15)

```sh
# V: same version as the manager (4.14.10)
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' \
  | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update && sudo WAZUH_MANAGER=10.99.0.1 apt-get -y install wazuh-agent=4.14.10-1
sudo apt-mark hold wazuh-agent && sudo rm /etc/apt/sources.list.d/wazuh.list && sudo apt-get clean
# /var/ossec/etc/ossec.conf: replace <client> with the one in hp2/victim/ossec-agent-hp2.conf, append the rest
# /etc/audit/rules.d/hp2.rules from hp2/victim/audit.rules; sudo augenrules --load
```

```sh
# GW: register manually, never through port 1515 (H2-05)
sudo /var/ossec/bin/manage_agents -a 10.99.0.2 -n web01      # note the new ID
sudo /var/ossec/bin/manage_agents -e <ID>                     # key, pasted into the victim:
# V: sudo /var/ossec/bin/manage_agents -i <key>
sudo systemctl restart wazuh-manager                          # GW: required after manage_agents
sudo systemctl enable --now wazuh-agent                       # V
```

## 7. Victim: firewall (H2-03)

```sh
# V: /etc/nftables.conf = hp2/victim/nftables.conf (still with the BUILD blocks). Auto-rollback first:
sudo cp /etc/nftables.conf /root/nftables.good 2>/dev/null; sudo systemd-run --on-active=5m nft flush ruleset
sudo nft -c -f /etc/nftables.conf && sudo nft -f /etc/nftables.conf && sudo systemctl enable nftables
# from a NEW IAP session and from the gateway (ssh victim): still able to log in? then cancel the rollback:
sudo systemctl stop 'run-*.timer'
```

## 8. Management through the tunnel only

```sh
# GW
ssh victim 'sudo systemctl is-active wg-quick@wg0 sshd-mgmt redis-server redis-monitor wazuh-agent auditd'
# Mac: turn off OS Login on the victim (H2-06)
gcloud compute instances add-metadata web01 --zone us-west1-b --metadata enable-oslogin=FALSE
```

## 9. Acceptance (H2-17, H2-37)

Run the checklist in the register's acceptance tab (sections A-G) and the experiment 3 additions, and
write each result there. Nothing is opened until every item passes.

| Check | Command | Expected |
|---|---|---|
| 100202 end to end | V: `timeout 3 bash -c 'echo > /dev/tcp/10.20.0.10/80'` as an unprivileged user | 100201 and 100202 in Sentinel (`Hp2Wazuh_CL`) within 15 min |
| Redis rules | V: `redis-cli CONFIG SET dir /tmp`, `CONFIG SET dir /var/spool/cron`, `SLAVEOF 192.0.2.1 6379`, `SLAVEOF NO ONE`, `MODULE LOAD /nonexistent.so`, `FLUSHALL` | 100220, 100221, 100222 (+100201 for the blocked connection), 100223, 100224 in Sentinel; then `CONFIG SET dir /var/lib/redis` |
| MONITOR cost | V: `redis-benchmark -q -n 20000 -t set,get` with and without redis-monitor | Noted in the register (H2-34) |
| Listeners | V: `sudo ss -tlnp` | only `0.0.0.0:6379` and `10.99.0.2:22` |
| Public SSH closed | after step 10, from the gateway: `timeout 3 bash -c '</dev/tcp/<public IP>/22'` | fails |

## 10. Open the bait

```sh
# V: delete both BUILD-BEGIN..BUILD-END blocks from /etc/nftables.conf, reload; curl -sI https://deb.debian.org fails
# Mac
gcloud compute firewall-rules delete hp2-build-victim-iap hp2-build-victim-egress hp2-victim-ssh-public
gcloud compute firewall-rules create hp2-victim-redis-public --network hp2-vpc --direction INGRESS \
  --priority 1000 --source-ranges 0.0.0.0/0 --allow tcp:6379 --target-tags victim
# GW: reachable from outside (this test's source is the gateway, mark it in the notes)
timeout 3 bash -c '</dev/tcp/<public IP>/6379' && echo open
```

Record the time the bait opened in the register (implementation status).
