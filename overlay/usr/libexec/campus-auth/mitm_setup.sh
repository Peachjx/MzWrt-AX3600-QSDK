#!/bin/sh
# mitm_setup.sh — manage ua3f HTTPS MitM interception (port 443) for campus
# anti multi-device detection.
#
# ua3f already spoofs the User-Agent on cleartext port 80. This extends the
# transparent interception to HTTPS (port 443) so that every LAN client behind
# the router presents a SINGLE, normalized TLS ClientHello (JA3) to the campus
# DPI — defeating the "multiple devices sharing one account" fingerprint check,
# which is exactly what was triggering the www.sharecnt.asia captive page.
#
# Subcommands:
#   rules   - (re)install or remove the iptables rules ONLY. Idempotent and safe
#             to call from /etc/firewall.campus-auth after every fw4 reload.
#             It does NOT restart ua3f (the service persists across reloads).
#   enable  - full enable: configure ua3f mitm in UCI, ensure a CA exists,
#             restart ua3f, then install the rules.
#   disable - full disable: turn off ua3f mitm, restart ua3f, remove the rules.
#
# Clients MUST install the MitM CA (downloaded from the LUCI page) or their
# HTTPS will fail with certificate errors.

CFG="campus_auth.mitm"
UA3F_CHAIN="UA3F_HTTPS"
REDIRECT_PORT=1080
LAN1=172.31.255.0/24
LAN2=192.168.30.0/24
LINKLOCAL=169.254.0.0/16
EPORTAL=172.16.0.0/12
CA_BACKUP="/etc/ua3f/mitm-ca.p12"

log(){ logger -t mitm-setup "$*"; }

# Delete every matching rule (loop, because -D only removes the first match).
ipt_del(){
	while iptables -t "$1" -C $2 2>/dev/null; do
		iptables -t "$1" -D $2 2>/dev/null
	done
}

install_rules(){
	# Build / flush a dedicated chain (mirrors the HTTP2HTTPS pattern).
	iptables -t nat -N "$UA3F_CHAIN" 2>/dev/null
	iptables -t nat -F "$UA3F_CHAIN" 2>/dev/null
	iptables -t nat -A "$UA3F_CHAIN" -d "$LAN1" -j RETURN
	iptables -t nat -A "$UA3F_CHAIN" -d "$LAN2" -j RETURN
	iptables -t nat -A "$UA3F_CHAIN" -d "$LINKLOCAL" -j RETURN
	# Never MitM the campus ePortal / management subnet (HTTP-only, and we must
	# not break campus infra). Same bypass scope as the port-80 ePortal rule.
	iptables -t nat -A "$UA3F_CHAIN" -d "$EPORTAL" -j RETURN
	iptables -t nat -A "$UA3F_CHAIN" -p tcp -j REDIRECT --to-ports "$REDIRECT_PORT"
	# Jump (idempotent): loop-delete any prior jump, then pin to top.
	ipt_del nat "PREROUTING -p tcp --dport 443 -j $UA3F_CHAIN"
	iptables -t nat -I PREROUTING 1 -p tcp --dport 443 -j "$UA3F_CHAIN"
	# QUIC / HTTP3 over UDP 443. UDP traffic never enters the UA3F TCP
	# redirect chain, so dropping it only forces clients back onto TCP/443.
	# Allow it by default (restores HTTP/3); set
	# campus_auth.mitm.block_quic=1 to force TCP through the MitM again.
	block_quic=$(uci -q get $CFG.block_quic 2>/dev/null)
	ipt_del filter "FORWARD -p udp --dport 443 -j DROP"
	if [ "$block_quic" = "1" ]; then
		iptables -I FORWARD 1 -p udp --dport 443 -j DROP
		log "HTTPS MitM rules installed (443 redirect + QUIC block)"
	else
		log "HTTPS MitM rules installed (443 redirect, QUIC/HTTP3 allowed)"
	fi
}

remove_rules(){
	ipt_del nat "PREROUTING -p tcp --dport 443 -j $UA3F_CHAIN"
	iptables -t nat -F "$UA3F_CHAIN" 2>/dev/null
	iptables -t nat -X "$UA3F_CHAIN" 2>/dev/null
	ipt_del filter "FORWARD -p udp --dport 443 -j DROP"
	log "HTTPS MitM rules removed"
}

# Persist the current CA p12 to a backup file so it survives a UCI wipe.
backup_ca(){
	local cur
	cur=$(uci -q get ua3f.main.mitm_ca_p12_base64 2>/dev/null)
		if [ -n "$cur" ]; then
			mkdir -p "$(dirname "$CA_BACKUP")" 2>/dev/null
			echo "$cur" | base64 -d 2>/dev/null > "$CA_BACKUP"
			chmod 600 "$CA_BACKUP" 2>/dev/null   # 含 CA 私钥，仅 root 可读
			log "MitM CA backed up to $CA_BACKUP"
		else
			rm -f "$CA_BACKUP" 2>/dev/null
		fi
}

ensure_ca(){
	local p12
	p12=$(uci -q get ua3f.main.mitm_ca_p12_base64 2>/dev/null)
	if [ -z "$p12" ]; then
		# Restore from persistent backup first (keeps the SAME cert even if UCI
		# was reset), otherwise generate a fresh one.
		if [ -f "$CA_BACKUP" ]; then
			p12=$(base64 "$CA_BACKUP" 2>/dev/null | tr -d '\n')
			log "restored MitM CA from backup"
		fi
		if [ -z "$p12" ]; then
			p12=$(/usr/bin/ua3f cert generate 2>/dev/null | tr -d '\n')
			log "generated new MitM CA"
		fi
		if [ -n "$p12" ]; then
			uci -q set ua3f.main.mitm_ca_p12_base64="$p12"
			uci -q commit ua3f
			chmod 600 /etc/config/ua3f /etc/config/campus_auth 2>/dev/null
		else
			log "WARN: failed to obtain MitM CA (ua3f cert generate returned empty)"
		fi
	fi
	# Always keep the on-disk backup in sync with the active cert.
	backup_ca
}

case "$1" in
	rules)
		en=$(uci -q get $CFG.enabled 2>/dev/null)
		if [ "$en" = "1" ]; then install_rules; else remove_rules; fi
		;;
	enable)
		hn=$(uci -q get $CFG.hostname 2>/dev/null)
		[ -z "$hn" ] && hn='*'
		skip=$(uci -q get $CFG.skip_verify 2>/dev/null)
		uci -q set ua3f.main.mitm_enabled=1
		uci -q set ua3f.main.mitm_hostname="$hn"
		uci -q set ua3f.main.mitm_skip_verify=${skip:-0}
		uci -q set ua3f.enabled.enabled=1
		uci -q commit ua3f
		chmod 600 /etc/config/ua3f /etc/config/campus_auth 2>/dev/null
		ensure_ca
		/etc/init.d/ua3f restart >/dev/null 2>&1
		install_rules
		log "HTTPS MitM ENABLED"
		;;
	disable)
		uci -q set ua3f.main.mitm_enabled=0
		uci -q commit ua3f
		/etc/init.d/ua3f restart >/dev/null 2>&1
		remove_rules
		log "HTTPS MitM DISABLED"
		;;
	*)
		echo "usage: $0 {rules|enable|disable}" >&2
		exit 1
		;;
esac
exit 0
