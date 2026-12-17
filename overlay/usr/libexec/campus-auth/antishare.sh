#!/bin/sh
# /usr/libexec/campus-auth/antishare.sh
# Apply / remove anti multi-device-detection rules based on UCI 'campus_auth.antishare'.
# Offload handling lives in /etc/init.d/campus-auth (it needs a firewall restart);
# this script only manages TTL / timestamp / IPID / UA3F rules so it is safe to call
# from the firewall include after every fw4 reload.

CFG="campus_auth.antishare"
LOGTAG="antishare"
log(){ logger -t "$LOGTAG" "$*"; }

# Derive the LAN subnet in CIDR from lan.ipaddr + lan.netmask (OpenWrt ipcalc.sh).
lan_subnet() {
	local ip="$1" nm="$2" out net pre
	[ -z "$ip" ] && { echo "0.0.0.0/0"; return; }
	out=$(ipcalc.sh "$ip" "$nm" 2>/dev/null)
	net=$(printf '%s\n' "$out" | sed -n 's/^NETWORK=//p')
	pre=$(printf '%s\n' "$out" | sed -n 's/^PREFIX=//p')
	if [ -n "$net" ] && [ -n "$pre" ]; then echo "$net/$pre"; return; fi
	echo "${ip%.*}.0/24"   # fallback: assume /24
}

# Remove every non-icmp TTL-set rule in POSTROUTING (covers value changes /
# duplicates accumulated across config edits) so we never stack stale rules.
flush_main_ttl() {
	local line
	while line=$(iptables -t mangle -S POSTROUTING 2>/dev/null | grep -E ' -j TTL --ttl-set ' | grep -v ' -p icmp ' | head -1); do
		[ -z "$line" ] && break
		iptables -t mangle -D ${line#-A } 2>/dev/null
	done
}
# Remove every icmp TTL-set rule in POSTROUTING (dedupe across re-applies).
flush_icmp_ttl() {
	local line
	while line=$(iptables -t mangle -S POSTROUTING 2>/dev/null | grep -E ' -p icmp -j TTL --ttl-set ' | head -1); do
		[ -z "$line" ] && break
		iptables -t mangle -D ${line#-A } 2>/dev/null
	done
}

apply_ttl() {
	local on="$1" val="$2"
	if [ "$on" = "1" ]; then
		flush_main_ttl
		iptables -t mangle -I POSTROUTING -j TTL --ttl-set "$val"
		log "TTL fixed to $val"
	else
		flush_main_ttl
	fi
}

apply_timestamp() {
	local on="$1"
	if [ "$on" = "1" ]; then
		sysctl -w net.ipv4.tcp_timestamps=0 >/dev/null 2>&1
		log "TCP timestamps disabled"
	else
		sysctl -w net.ipv4.tcp_timestamps=1 >/dev/null 2>&1
	fi
}

apply_ipid() {
	local on="$1"
	if [ "$on" = "1" ]; then
		lsmod 2>/dev/null | grep -q rkp_ipid || insmod rkp-ipid 2>/dev/null
		iptables -t mangle -N IPID_MOD 2>/dev/null
		iptables -t mangle -F IPID_MOD 2>/dev/null
		iptables -t mangle -A IPID_MOD -d 0.0.0.0/8 -j RETURN
		iptables -t mangle -A IPID_MOD -d 127.0.0.0/8 -j RETURN
		iptables -t mangle -A IPID_MOD -d 255.0.0.0/8 -j RETURN
		iptables -t mangle -A IPID_MOD -j MARK --set-xmark 0x10/0x10
		iptables -t mangle -C FORWARD -j IPID_MOD 2>/dev/null || iptables -t mangle -A FORWARD -j IPID_MOD
		iptables -t mangle -C OUTPUT  -j IPID_MOD 2>/dev/null || iptables -t mangle -A OUTPUT  -j IPID_MOD
		log "IPID normalization enabled"
	else
		iptables -t mangle -D FORWARD -j IPID_MOD 2>/dev/null
		iptables -t mangle -D OUTPUT  -j IPID_MOD 2>/dev/null
		iptables -t mangle -F IPID_MOD 2>/dev/null
		iptables -t mangle -X IPID_MOD 2>/dev/null
	fi
}

apply_mss() {
	local on="$1" val="$2"
	if [ "$on" = "1" ]; then
		# Clamp the TCP MSS on forwarded (NAT) traffic so every internal device
		# presents the SAME MSS regardless of its OS default (Windows 1460,
		# Linux 1440/1460, Android/iOS differ). Different MSS values per device
		# are a classic shared-internet fingerprint; a fixed value hides it.
		iptables -t mangle -C FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$val" 2>/dev/null || \
			iptables -t mangle -I FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$val"
		log "TCP MSS clamped to $val on NAT traffic"
	else
		iptables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$val" 2>/dev/null
	fi
}

# Drop LAN broadcast / multicast and the standard LAN discovery protocols in FORWARD
# so internal devices can't "greet" the WAN or leak their presence to the campus DPI.
# Technique from YifanHere/campus-net-nat-bypass (拦截广播/组播 + SSDP/mDNS/SMB/NetBIOS).
apply_discovery() {
	local on="$1"
	if [ "$on" = "1" ]; then
		iptables -C FORWARD -m pkttype --pkt-type broadcast -j DROP 2>/dev/null || \
			iptables -A FORWARD -m pkttype --pkt-type broadcast -j DROP
		iptables -C FORWARD -m pkttype --pkt-type multicast -j DROP 2>/dev/null || \
			iptables -A FORWARD -m pkttype --pkt-type multicast -j DROP
		iptables -C FORWARD -p udp -m multiport --dports 137,138,1900,5353 -j DROP 2>/dev/null || \
			iptables -A FORWARD -p udp -m multiport --dports 137,138,1900,5353 -j DROP
		iptables -C FORWARD -p tcp -m multiport --dports 139,445 -j DROP 2>/dev/null || \
			iptables -A FORWARD -p tcp -m multiport --dports 139,445 -j DROP
		# DHCP must never cross to WAN
		iptables -C FORWARD -p udp --dport 67 -j DROP 2>/dev/null || iptables -A FORWARD -p udp --dport 67 -j DROP
		iptables -C FORWARD -p udp --dport 68 -j DROP 2>/dev/null || iptables -A FORWARD -p udp --dport 68 -j DROP
		log "LAN discovery / broadcast drop enabled"
	else
		iptables -D FORWARD -m pkttype --pkt-type broadcast -j DROP 2>/dev/null
		iptables -D FORWARD -m pkttype --pkt-type multicast -j DROP 2>/dev/null
		iptables -D FORWARD -p udp -m multiport --dports 137,138,1900,5353 -j DROP 2>/dev/null
		iptables -D FORWARD -p tcp -m multiport --dports 139,445 -j DROP 2>/dev/null
		iptables -D FORWARD -p udp --dport 67 -j DROP 2>/dev/null
		iptables -D FORWARD -p udp --dport 68 -j DROP 2>/dev/null
	fi
}

# Normalize ICMP TTL to the same value as TCP so a campus ping-probe cannot tell
# that replies come from a router (different OS default ICMP TTLs would otherwise
# expose multiple internal stacks). Technique from YifanHere/campus-net-nat-bypass
# (统一 ICMP 响应的 TTL).
apply_icmp_ttl() {
	local on="$1" val="$2"
	if [ "$on" = "1" ]; then
		flush_icmp_ttl
		iptables -t mangle -I POSTROUTING -p icmp -j TTL --ttl-set "$val"
		log "ICMP TTL fixed to $val"
	else
		flush_icmp_ttl
	fi
}

# Drop the campus AC's active-probe injected into HTTP responses. The AC embeds
# a reference like  src="http://1.1.1.x/..."  into ACK packets; matching and
# dropping those packets stops the DPI from confirming multiple LAN clients behind
# the NAT (a classic shared-internet probe). Technique from lflmlxy.github.io/posts/openwrt/.
apply_flash() {
	local on="$1"
	local pat='src="http://1.1.1.'
	if [ "$on" = "1" ]; then
		iptables -C FORWARD -p tcp --sport 80 --tcp-flags ACK ACK -m string --algo bm --string "$pat" -j DROP 2>/dev/null || \
			iptables -A FORWARD -p tcp --sport 80 --tcp-flags ACK ACK -m string --algo bm --string "$pat" -j DROP
		log "Flash/active-probe drop enabled"
	else
		iptables -D FORWARD -p tcp --sport 80 --tcp-flags ACK ACK -m string --algo bm --string "$pat" -j DROP 2>/dev/null
	fi
}

# Redirect LAN NTP clients to the router's own NTP service so every device behind
# the NAT reports the SAME clock. The campus clock-offset detection compares
# timestamps across flows; a uniform clock removes the multi-device tell. Complements
# the tcp_timestamps=0 disable. Technique from lflmlxy.github.io/posts/openwrt/.
apply_ntp() {
	local on="$1" gw="$2"
	[ -z "$gw" ] && gw="$(uci -q get network.lan.ipaddr 2>/dev/null)"
	if [ "$on" = "1" ]; then
		[ -z "$gw" ] && { log "NTP redirect skipped (no LAN gateway IP)"; return; }
		local subnet=$(lan_subnet "$gw" "$(uci -q get network.lan.netmask 2>/dev/null)")
		iptables -t nat -N ntp_force_local 2>/dev/null
		iptables -t nat -F ntp_force_local 2>/dev/null
		iptables -t nat -C PREROUTING -p udp --dport 123 -j ntp_force_local 2>/dev/null || \
			iptables -t nat -I PREROUTING -p udp --dport 123 -j ntp_force_local
		iptables -t nat -A ntp_force_local -d 0.0.0.0/8 -j RETURN
		iptables -t nat -A ntp_force_local -d 127.0.0.0/8 -j RETURN
		iptables -t nat -A ntp_force_local -d "$subnet" -j RETURN   # LAN-local NTP not redirected
		iptables -t nat -A ntp_force_local -s "$subnet" -j DNAT --to-destination "$gw"
		log "NTP redirected to gateway ($gw, subnet $subnet) for clock-offset masking"
	else
		iptables -t nat -D PREROUTING -p udp --dport 123 -j ntp_force_local 2>/dev/null
		iptables -t nat -F ntp_force_local 2>/dev/null
		iptables -t nat -X ntp_force_local 2>/dev/null
	fi
}

# JSON-escape a string for embedding in a UA3F header_rewrite rule.
json_escape() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }

# Add the transparent-intercept rule for HTTP (port 80) in PREROUTING only.
# We deliberately do NOT redirect OUTPUT, otherwise UA3F's own outbound
# connections would be caught in a loop / blackholed by the tproxy route.
apply_ua_rules() {
	local port="$1" mode="$2"
	if [ "$mode" = "REDIRECT" ]; then
		iptables -t nat -C PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports "$port" 2>/dev/null || \
			iptables -t nat -I PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports "$port"
	else
		# TPROXY: needs a local route table for the tproxy mark.
		ip rule add fwmark 1 table 100 2>/dev/null
		ip route add local 0.0.0.0/0 dev lo table 100 2>/dev/null
		iptables -t mangle -C PREROUTING -p tcp --dport 80 -j TPROXY --on-port "$port" --tproxy-mark 1 2>/dev/null || \
			iptables -t mangle -I PREROUTING -p tcp --dport 80 -j TPROXY --on-port "$port" --tproxy-mark 1
	fi
}

remove_ua_rules() {
	iptables -t nat -D PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports 1080 2>/dev/null
	iptables -t mangle -D PREROUTING -p tcp --dport 80 -j TPROXY --on-port 1080 --tproxy-mark 1 2>/dev/null
	ip route del local 0.0.0.0/0 dev lo table 100 2>/dev/null
	ip rule del fwmark 1 table 100 2>/dev/null
}

apply_ua() {
	local on="$1" ua="$2" mode="$3" desync="$4"
	if command -v ua3f >/dev/null 2>&1; then
		if [ "$on" = "1" ]; then
			local smode="TPROXY"
			[ "$mode" = "redirect" ] && smode="REDIRECT"
			local ua_esc=$(json_escape "$ua")
			# Rewrite EVERY HTTP request's User-Agent to our uniform string.
			local hr="[{\"enabled\":true,\"type\":\"FINAL\",\"action\":\"REPLACE\",\"rewrite_header\":\"User-Agent\",\"rewrite_value\":\"$ua_esc\"}]"
			uci -q set ua3f.enabled.enabled=1
			uci -q set ua3f.main.server_mode="$smode"
			uci -q set ua3f.main.rewrite_mode="GLOBAL"
			uci -q set ua3f.main.ua="$ua"
			uci -q set ua3f.main.header_rewrite="$hr"
			uci -q set ua3f.main.desync_reorder="$desync"
			uci -q set ua3f.main.desync_inject="$desync"
			uci commit ua3f
			/etc/init.d/ua3f restart >/dev/null 2>&1
			apply_ua_rules 1080 "$smode"
			log "UA3F enabled (mode=$smode, desync=$desync)"
		else
			/etc/init.d/ua3f stop >/dev/null 2>&1
			remove_ua_rules
			uci -q set ua3f.enabled.enabled=0; uci commit ua3f
			log "UA3F disabled"
		fi
	else
		[ "$on" = "1" ] && log "ua3f not installed; UA spoofing skipped (install ua3f first)"
	fi
	return 0
}

cmd="$1"
case "$cmd" in
	apply)
		apply_ttl         "$(uci -q get $CFG.ttl_enabled)"      "$(uci -q get $CFG.ttl_value)"
		apply_timestamp   "$(uci -q get $CFG.timestamp_enabled)"
		apply_ipid        "$(uci -q get $CFG.ipid_enabled)"
		apply_mss         "$(uci -q get $CFG.mss_enabled)"      "$(uci -q get $CFG.mss_value)"
		apply_discovery   "$(uci -q get $CFG.discovery_enabled)"
		apply_icmp_ttl    "$(uci -q get $CFG.icmp_ttl_enabled)" "$(uci -q get $CFG.ttl_value)"
		apply_flash       "$(uci -q get $CFG.flash_enabled)"
		apply_ntp         "$(uci -q get $CFG.ntp_enabled)"
		apply_ua          "$(uci -q get $CFG.ua_enabled)" "$(uci -q get $CFG.ua_string)" "$(uci -q get $CFG.ua_mode)" "$(uci -q get $CFG.dpi_desync)"
		;;
	remove)
		apply_ttl 0 "$(uci -q get $CFG.ttl_value)"
		apply_timestamp 0
		apply_ipid 0
		apply_mss 0 "$(uci -q get $CFG.mss_value)"
		apply_discovery 0
		apply_icmp_ttl 0 "$(uci -q get $CFG.ttl_value)"
		apply_flash 0
		apply_ntp 0
		apply_ua 0 "" "" ""
		;;
	status)
		echo "ttl:$(iptables -t mangle -L POSTROUTING -n 2>/dev/null | grep -c 'TTL set')"
		echo "ts:$(cat /proc/sys/net/ipv4/tcp_timestamps 2>/dev/null)"
		echo "ipid:$(iptables -t mangle -L IPID_MOD -n 2>/dev/null | grep -c MARK)"
		echo "mss:$(iptables -t mangle -L FORWARD -n 2>/dev/null | grep -c 'TCPMSS')"
		echo "disc:$(iptables -S FORWARD 2>/dev/null | grep -c 'multiport.*dports 137')"
		echo "icmp_ttl:$(iptables -t mangle -S POSTROUTING 2>/dev/null | grep -c 'icmp.*TTL')"
		echo "flash:$(iptables -S FORWARD 2>/dev/null | grep -c '1.1.1')"
		echo "ntp:$(iptables -t nat -L ntp_force_local -n 2>/dev/null | grep -c DNAT)"
		echo "offload:$(uci -q get firewall.@defaults[0].flow_offloading)"
		echo "ua3f_run:$(pidof ua3f >/dev/null 2>&1 && echo 1 || echo 0)"
		echo "ua3f_on:$(uci -q get ua3f.enabled.enabled 2>/dev/null)"
		echo "ua_rule:$( (iptables -t nat -C PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports 1080 2>/dev/null && echo R); (iptables -t mangle -C PREROUTING -p tcp --dport 80 -j TPROXY --on-port 1080 --tproxy-mark 1 2>/dev/null && echo T) )"
		;;
	*) echo "usage: $0 {apply|remove|status}"; exit 1;;
esac
exit 0
