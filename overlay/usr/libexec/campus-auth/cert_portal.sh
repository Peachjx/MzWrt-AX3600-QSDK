#!/bin/sh
# /usr/libexec/campus-auth/cert_portal.sh
#
# Optional "CA download portal" for the ua3f HTTPS-MitM feature.
#
# When enabled (campus_auth.mitm.cert_portal == 1 and mitm.enabled == 1), LAN
# port-80 traffic from devices that have NOT yet installed the ua3f CA is
# transparently redirected to a local landing page (served by a dedicated uhttpd
# instance on :1081, see /etc/config/uhttpd 'camitm' section + its error_page).
# On that page a device downloads the CA and — once it has installed/trusted the
# cert — the landing page's JS calls camitm_mark, which adds the device's IP to a
# trusted allow-list (a per-IP RETURN rule in the CAMPORTAL chain) so it
# immediately gets normal internet.
#
# Devices that already trust the CA (their IP is in the allow-list) are never
# redirected. The allow-list is rebuilt from /tmp on every (re)enable and on
# fw4 reload, so it survives firewall reloads (re-derived as devices reconnect).
#
# The redirect deliberately EXCLUDES the router's own LAN IPs so that the
# landing page's absolute links (http://<router-ip>/cgi-bin/luci/camitm/...)
# keep hitting the MAIN uhttpd (LuCI) and are served normally.

CHAIN=CAMPORTAL
TRUSTED_FILE=/tmp/camitm_ok_ips
LAN_IF=br-lan
PORTAL_PORT=1081
PORTAL_DOCROOT=/www/camitm_portal
ROUTER_IP=172.31.255.1
ROUTER_IP2=192.168.30.1

uci_get(){ uci -q get "$1"; }

kill_portal(){
	# Kill any uhttpd instance bound to the portal port (match the unique
	# listen spec so we never touch the main LuCI uhttpd).
	for p in $(ps w 2>/dev/null | grep "0.0.0.0:${PORTAL_PORT}" | grep -v grep | awk '{print $1}'); do
		kill "$p" 2>/dev/null
	done
	sleep 1
}

# Ensure the dedicated portal uhttpd (:1081) is listening AND serving the
# correct landing page. We use a dedicated docroot so /www/index.html (if any)
# can never shadow the captive landing. Restart only if not up or serving the
# wrong content.
ensure_portal_httpd(){
	# Only skip restart if a portal instance is up AND it serves the captive
	# landing for a deep (non-root) path too -- a stale instance with a wrong
	# error_page would pass the root check (index_page) but 404 on deep paths.
	# Use /proc/net/tcp instead of netstat (some firmware images lack netstat).
	port_hex=$(printf '%04X' "$PORTAL_PORT")
	if awk -v p=":$port_hex" '$2 ~ p && $4=="0A" {f=1} END{exit !f}' /proc/net/tcp 2>/dev/null; then
		if curl -s "http://127.0.0.1:${PORTAL_PORT}/__camitm_deeptest__" 2>/dev/null | grep -q "校园网 CA 证书安装"; then
			return 0
		fi
	fi
	kill_portal
	mkdir -p "$PORTAL_DOCROOT"
	cp /www/camitm_landing.html "$PORTAL_DOCROOT/index.html" 2>/dev/null
	uhttpd -f -h "$PORTAL_DOCROOT" -E /index.html -p 0.0.0.0:${PORTAL_PORT} -k 5 >/dev/null 2>&1 &
	sleep 1
}

ensure_chain(){
	iptables -t nat -N "$CHAIN" 2>/dev/null
	iptables -t nat -F "$CHAIN" 2>/dev/null
	# 1) Campus ePortal / management subnet must stay reachable for manual auth.
	iptables -t nat -A "$CHAIN" -d 172.16.0.0/12 -j RETURN
	# 2) The router's own LAN IPs are RETURNed so that the landing page's
	#    absolute links (http://<router>/cgi-bin/luci/camitm/...) keep hitting
	#    the MAIN uhttpd (LuCI) and are served normally instead of being
	#    redirected back to the portal. (Avoids multiple ! -d which nft-iptables
	#    rejects.)
	iptables -t nat -A "$CHAIN" -d "$ROUTER_IP" -j RETURN
	iptables -t nat -A "$CHAIN" -d "$ROUTER_IP2" -j RETURN
	# 3) Trusted (CA-installed) devices get normal internet. Re-added from file
	#    at position 2 (by replay_trusted / mark_ip), ahead of the catch-all.
	# 4) Catch-all: redirect remaining LAN port-80 to the dedicated portal
	#    uhttpd on :1081.
	iptables -t nat -A "$CHAIN" -i "$LAN_IF" -p tcp --dport 80 -j REDIRECT --to-ports "$PORTAL_PORT"
}

add_jump(){
	while iptables -t nat -C PREROUTING -j "$CHAIN" 2>/dev/null; do
		iptables -t nat -D PREROUTING -j "$CHAIN" 2>/dev/null
	done
	iptables -t nat -I PREROUTING 1 -j "$CHAIN"
}

remove_jump(){
	while iptables -t nat -C PREROUTING -j "$CHAIN" 2>/dev/null; do
		iptables -t nat -D PREROUTING -j "$CHAIN" 2>/dev/null
	done
	iptables -t nat -F "$CHAIN" 2>/dev/null
}

replay_trusted(){
	[ -f "$TRUSTED_FILE" ] || return 0
	while read ip; do
		[ -n "$ip" ] || continue
		iptables -t nat -I "$CHAIN" 2 -s "$ip" -j RETURN 2>/dev/null
	done < "$TRUSTED_FILE"
}

mark_ip(){
	ip="$1"
	[ -n "$ip" ] || return 0
	# Never trust loopback or the router's own IPs.
	case "$ip" in
		127.*|172.31.255.1|192.168.30.1|0.0.0.0|"") return 0 ;;
	esac
	case "$ip" in
		*.*.*.*) ;;  # crude IPv4 sanity
		*) return 0 ;;
	esac
	touch "$TRUSTED_FILE" 2>/dev/null
	grep -qxF "$ip" "$TRUSTED_FILE" 2>/dev/null || echo "$ip" >> "$TRUSTED_FILE"
	iptables -t nat -C "$CHAIN" -s "$ip" -j RETURN 2>/dev/null || \
		iptables -t nat -I "$CHAIN" 2 -s "$ip" -j RETURN
}

case "$1" in
	enable)
		ensure_portal_httpd
		ensure_chain
		replay_trusted
		add_jump
		;;
	disable)
		remove_jump
		rm -f "$TRUSTED_FILE"
		kill_portal
		;;
	mark)
		[ -f "$TRUSTED_FILE" ] || touch "$TRUSTED_FILE"
		mark_ip "$2"
		;;
	rules)
		# Called from /etc/firewall.campus-auth on every fw4 reload.
		en=$(uci_get campus_auth.mitm.cert_portal)
		men=$(uci_get campus_auth.mitm.enabled)
		if [ "$en" = "1" ] && [ "$men" = "1" ]; then
			ensure_portal_httpd
			ensure_chain
			replay_trusted
			add_jump
		else
			remove_jump
			rm -f "$TRUSTED_FILE"
			kill_portal
		fi
		;;
	status)
		echo "cert_portal=$(uci_get campus_auth.mitm.cert_portal)"
		echo "mitm_enabled=$(uci_get campus_auth.mitm.enabled)"
		echo "trusted_ips=$(cat "$TRUSTED_FILE" 2>/dev/null | tr '\n' ' ')"
		echo "--- $CHAIN ---"
		iptables -t nat -S "$CHAIN" 2>/dev/null
		echo "--- PREROUTING jump ---"
		iptables -t nat -S PREROUTING 2>/dev/null | grep -n "$CHAIN"
		;;
	*)
		echo "usage: $0 {enable|disable|mark <ip>|rules|status}"
		;;
esac
