#!/bin/sh
# /usr/libexec/campus-auth/macrand.sh
# Randomize / restore the WAN interface MAC address to dodge MAC-based
# shared-internet bans on campus networks.
#
# Usage:
#   macrand.sh status          - show current / override / config state
#   macrand.sh randomize       - pick a MAC per config and bounce the WAN
#   macrand.sh restore         - remove override, bounce back to factory MAC
#
# Config (campus_auth.macrand):
#   enabled   0/1
#   mode      manual | boot | onfail
#   persist   0/1  - reuse the same random MAC across reboots (recommended)
#   fixed_mac ""   - if set, use this exact MAC instead of random
#   last_mac  ""   - internal: last randomized MAC (persisted)

CFG="campus_auth.macrand"
LOGTAG="campus-macrand"
IFACE="wan"
DEV=$(uci -q get network.wan.device 2>/dev/null); [ -z "$DEV" ] && DEV="wan"

log(){ logger -t "$LOGTAG" "$*"; }

# Generate a locally-administered, unicast random MAC (LAA bit set, multicast bit clear).
# Uses $RANDOM (available in busybox ash and bash) - avoids any dependency on od/hexdump.
rand_mac(){
	local b0 b1 b2 b3 b4 b5
	b0=$(( (RANDOM & 0xFE) | 0x02 ))   # set locally-administered, clear multicast
	b1=$(( RANDOM & 0xFF ))
	b2=$(( RANDOM & 0xFF ))
	b3=$(( RANDOM & 0xFF ))
	b4=$(( RANDOM & 0xFF ))
	b5=$(( RANDOM & 0xFF ))
	printf '%02x:%02x:%02x:%02x:%02x:%02x' "$b0" "$b1" "$b2" "$b3" "$b4" "$b5"
}

cur_mac(){ ip link show dev "$DEV" 2>/dev/null | awk '/ether/{print $2; exit}'; }

status(){
	echo "WAN interface : $IFACE (device $DEV)"
	local cur ov en mode persist fixed last
	cur=$(cur_mac)
	ov=$(uci -q get network.wan.macaddr 2>/dev/null)
	echo "Current MAC   : ${cur:-?}"
	[ -n "$ov" ] && echo "Override(uci) : $ov"
	en=$(uci -q get $CFG.enabled 2>/dev/null); [ -z "$en" ] && en=0
	mode=$(uci -q get $CFG.mode 2>/dev/null); [ -z "$mode" ] && mode=manual
	persist=$(uci -q get $CFG.persist 2>/dev/null); [ -z "$persist" ] && persist=1
	fixed=$(uci -q get $CFG.fixed_mac 2>/dev/null)
	last=$(uci -q get $CFG.last_mac 2>/dev/null)
	echo "Randomize     : $en (mode=$mode, persist=$persist)"
	[ -n "$fixed" ] && echo "Fixed MAC     : $fixed"
	[ -n "$last" ]  && echo "Last random   : $last"
}

apply_mac(){
	local mac="$1"
	# Persist at interface level (netifd applies this on ifup / reboot).
	uci -q set network.wan.macaddr="$mac"
	uci commit network
	# On DSA, also reflect the MAC on the device section (if one exists for $DEV)
	# so it survives a full network restart / reboot.
	local ds
	ds=$(uci -q show network 2>/dev/null \
		| sed -n 's/^network\.\([^.]*\)=device$/\1/p' \
		| while read s; do
			[ "$(uci -q get network.$s.name 2>/dev/null)" = "$DEV" ] && { echo "$s"; break; }
		done)
	[ -n "$ds" ] && { uci -q set network.$ds.macaddr="$mac"; uci commit network; }

	log "applying macaddr=$mac to $DEV (device section: ${ds:-none})"

	# Apply directly at the device layer (most reliable on DSA ports).
	ip link set dev "$DEV" down   2>/dev/null
	ip link set dev "$DEV" address "$mac" 2>/dev/null
	ip link set dev "$DEV" up     2>/dev/null
	# Re-run the protocol so the interface re-acquires its IP.
	ifup "$IFACE" >/dev/null 2>&1

	# Wait for the protocol to come back up.
	local i=0
	while [ $i -lt 25 ]; do
		ifstatus "$IFACE" 2>/dev/null | grep -q '"up": true' && break
		sleep 1; i=$((i+1))
	done
	sleep 2

	# Verify the device actually took the new MAC; if not, fall back to a
	# full netifd bounce using the persisted uci value.
	local applied=$(cur_mac)
	if [ "$applied" != "$mac" ]; then
		log "WARN: device MAC $applied != $mac; forcing via netifd ifdown/ifup"
		ifdown "$IFACE" >/dev/null 2>&1; sleep 2; ifup "$IFACE" >/dev/null 2>&1
		sleep 2
	fi

	uci -q set $CFG.last_mac="$mac"
	uci commit campus_auth
	log "wan up, mac=$(cur_mac)"
}

# boot: used at router startup. When persist=1 and a random MAC was already
# chosen before, reuse it so the WAN identity stays STABLE across reboots. Only
# generate a fresh MAC when none is persisted yet.
boot(){
	local en persist last
	en=$(uci -q get $CFG.enabled 2>/dev/null); [ "$en" != "1" ] && { log "macrand disabled"; return 1; }
	persist=$(uci -q get $CFG.persist 2>/dev/null); [ -z "$persist" ] && persist=1
	if [ "$persist" = "1" ]; then
		last=$(uci -q get $CFG.last_mac 2>/dev/null)
		if [ -n "$last" ]; then
			log "reusing persisted MAC $last at boot (stable identity)"
			apply_mac "$last"; return 0
		fi
	fi
	apply_mac "$(rand_mac)"
}

# randomize: generate a BRAND NEW random MAC and apply it. Used when we need a
# fresh WAN identity (e.g. escaping a shared-internet ban). This ALWAYS changes
# the MAC - it must not reuse the persisted value, or rotation would be a no-op.
randomize(){
	local en fixed newmac
	en=$(uci -q get $CFG.enabled 2>/dev/null); [ "$en" != "1" ] && { log "macrand disabled"; return 1; }
	fixed=$(uci -q get $CFG.fixed_mac 2>/dev/null)
	newmac=${fixed:-$(rand_mac)}
	[ -z "$newmac" ] && { log "no MAC determined"; return 1; }
	apply_mac "$newmac"
}

restore(){
	uci -q del network.wan.macaddr
	uci commit network
	ifdown "$IFACE" >/dev/null 2>&1; sleep 2; ifup "$IFACE" >/dev/null 2>&1
	uci -q del $CFG.last_mac; uci commit campus_auth
	log "restored default wan MAC (now $(cur_mac))"
}

case "$1" in
	status)   status;;
	boot)     boot;;
	randomize|renew) randomize;;
	restore)  restore;;
	*) echo "Usage: $0 {status|boot|randomize|restore}"; exit 1;;
esac
