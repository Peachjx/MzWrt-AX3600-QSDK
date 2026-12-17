#!/bin/sh
# http2https_setup.sh — persistent setup for the transparent HTTP->HTTPS upgrader.
#
# Goal: make LAN clients never send cleartext HTTP (port 80) to the internet,
# so the campus transparent proxy can never redirect them to sharecnt.asia
# (the "shared-internet detected" captive page). Any LAN cleartext-80 request
# is transparently answered with a 307 redirect to its HTTPS equivalent.
#
# Idempotent: safe to call on boot, on every fw4 reload, and manually.
# Hooks:
#   - /etc/firewall.campus-auth  (runs after every fw4 reload; re-pins rule to top)
#   - /etc/init.d/zz_http2https  (runs after S99ua3f at boot; re-pins above UA3F)
#
# This script ONLY manages the HTTP2HTTPS chain + its own daemon. It never
# touches UA3F, antishare, or any other rules.

PY=/usr/bin/python3
SCRIPT=/usr/libexec/campus-auth/http2https.py
PIDFILE=/var/run/http2https.pid
LOG=/tmp/http2https.log

LAN_SUBNET1=172.31.255.0/24
LAN_SUBNET2=192.168.30.0/24
LINKLOCAL=169.254.0.0/16

log() { logger -t http2https "$*"; }

# 1) Create / flush the HTTP2HTTPS chain (idempotent).
iptables -t nat -N HTTP2HTTPS 2>/dev/null
iptables -t nat -F HTTP2HTTPS 2>/dev/null
# Local HTTP (router admin / LAN servers / APIPA) is returned untouched.
iptables -t nat -A HTTP2HTTPS -d "$LAN_SUBNET1" -j RETURN
iptables -t nat -A HTTP2HTTPS -d "$LAN_SUBNET2" -j RETURN
iptables -t nat -A HTTP2HTTPS -d "$LINKLOCAL" -j RETURN
# Everything else (external cleartext 80) -> local upgrader on :1088.
# Campus ePortal / management subnet is HTTP-only (no HTTPS listener); never
# upgrade it to HTTPS or manual auth from LAN devices fails with
# ERR_CONNECTION_REFUSED. This matches ua3f's UA3F_LAN skip scope.
iptables -t nat -A HTTP2HTTPS -d 172.16.0.0/12 -j RETURN
iptables -t nat -A HTTP2HTTPS -p tcp -j REDIRECT --to-ports 1088

# 2) Pin HTTP2HTTPS at the TOP of PREROUTING for port-80 TCP. Use unscoped
#    insertion: in this fw4/nft-compat env the "-i br-lan" form silently fails
#    during early reload, so we insert unscoped (affects all port-80 egress,
#    which is the intended scope anyway). Idempotent: loop-delete ANY prior
#    HTTP2HTTPS jump (both the br-lan and unscoped forms) before inserting one,
#    so repeated reloads never stack duplicate jumps.
while iptables -t nat -C PREROUTING -i br-lan -p tcp --dport 80 -j HTTP2HTTPS 2>/dev/null; do
  iptables -t nat -D PREROUTING -i br-lan -p tcp --dport 80 -j HTTP2HTTPS 2>/dev/null
done
while iptables -t nat -C PREROUTING -p tcp --dport 80 -j HTTP2HTTPS 2>/dev/null; do
  iptables -t nat -D PREROUTING -p tcp --dport 80 -j HTTP2HTTPS 2>/dev/null
done
iptables -t nat -I PREROUTING 1 -p tcp --dport 80 -j HTTP2HTTPS 2>/dev/null

# 3) Ensure the upgrader daemon is running (guarded against duplicates).
running=0
if [ -f "$PIDFILE" ]; then
  pid=$(cat "$PIDFILE" 2>/dev/null | tr -d ' \n')
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    running=1
  fi
fi
if [ "$running" -eq 0 ] && pgrep -f "http2https.py" >/dev/null 2>&1; then
  running=1
  pgrep -f "http2https.py" | head -1 > "$PIDFILE"
fi
if [ "$running" -eq 0 ]; then
  if [ -x "$PY" ] && [ -f "$SCRIPT" ]; then
    nohup "$PY" "$SCRIPT" >>"$LOG" 2>&1 &
    echo $! > "$PIDFILE"
    log "started upgrader daemon pid $(cat "$PIDFILE")"
  else
    log "WARN: python3 or http2https.py missing, daemon not started"
  fi
fi

exit 0
