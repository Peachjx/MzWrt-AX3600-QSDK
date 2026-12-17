#!/bin/sh
# /usr/libexec/campus-auth/autologin.sh
# Single portal login attempt based on UCI config 'campus_auth.auth'.
# Usage: autologin.sh [--force]   (--force ignores the connectivity check)

CFG="campus_auth.auth"
LOGTAG="campus-auth"
# Dedicated, human-readable auth log for troubleshooting (timestamped, file + syslog).
CAUTH_LOGDIR=/tmp/log/campus-auth
mkdir -p "$CAUTH_LOGDIR" 2>/dev/null
log(){
	local msg="[$(date '+%Y-%m-%d %H:%M:%S')] [autologin] $*"
	echo "$msg" >> "$CAUTH_LOGDIR/auth.log" 2>/dev/null
	printf '%s\n' "$*" | logger -t "$LOGTAG" 2>/dev/null
}

force=0
[ "$1" = "--force" ] && force=1

enabled=$(uci -q get $CFG.enabled 2>/dev/null)
[ "$enabled" != "1" ] && { log "auth disabled, skip"; exit 0; }
log "--- attempt start (force=$force, pid=$$) ---"

probe=$(uci -q get $CFG.probe_host 2>/dev/null); [ -z "$probe" ] && probe="114.114.114.114"

is_online() {
	local code body rdr
	code=$(curl -s -m 8 -o /tmp/.campus_probe -D /tmp/.campus_hdr -w '%{http_code}' http://example.com 2>/dev/null)
	body=$(cat /tmp/.campus_probe 2>/dev/null)
	rdr=$(grep -iE '^[[:space:]]*location:' /tmp/.campus_hdr 2>/dev/null | tail -1 | sed -E 's/^[[:space:]]*location:[[:space:]]*//I' | tr -d '\r')
	[ "$code" = "200" ] || return 1
	case "$body $rdr" in
		*index.jsp*|*sharecnt.asia*|*selfservice*) return 1;;
		*) return 0;;
	esac
}

# connectivity check (skip when --force)
if [ "$force" != "1" ]; then
	if is_online; then
		log "already online, no login needed"
		exit 0
	fi
	log "not online, attempting login"
fi

# POSIX urlencode: encode everything except unreserved set; '%' encoded first so a
# second pass yields the double-encoding the ePortal queryString expects.
urlencode_once() {
	printf '%s' "$1" | sed -e 's/%/%25/g' -e 's/ /%20/g' -e 's/!/%21/g' \
		-e 's/#/%23/g' -e "s/\$/%24/g" -e 's/&/%26/g' -e "s/'/%27/g" \
		-e 's/(/%28/g' -e 's/)/%29/g' -e 's/\*/%2A/g' -e 's/+/%2B/g' \
		-e 's/,/%2C/g' -e 's|/|%2F|g' -e 's/:/%3A/g' -e 's/;/%3B/g' \
		-e 's/=/%3D/g' -e 's/?/%3F/g' -e 's/@/%40/g' -e 's/\[/%5B/g' -e 's/\]/%5D/g'
}

# Encrypt a plaintext password exactly like the ePortal web page does:
# reverse the string, then RSA PKCS#1 v1.5 with the campus public key
# (see rsa_encrypt.py). Outputs a 256-hex string. Requires python3.
encrypt_password() {
	/usr/libexec/campus-auth/rsa_encrypt.py "$1" 2>/dev/null
}

capture_querystring() {
	# The campus BAS injects the ePortal login URL as a 302 redirect whose
	# Location header carries the portal query string (wlanuserip / wlanacname /
	# nasip / mac, all MD5-encoded). That redirect Location is the ONLY
	# authoritative source of these parameters - they are NOT present in the
	# fetched page body. So we must parse the redirect Location, not grep the
	# body. (Earlier versions grepped the body and silently fell back to an empty
	# queryString, which made the ePortal reject the login and left the router
	# unauthenticated -> HTTPS (e.g. bilibili) got redirected to the portal with
	# a mismatched cert -> browser "隐私错误".)
	# Retry each probe a few times: right after a MAC rotation / link bounce the
	# uplink may not be ready yet and the probe returns empty, which would leave
	# us with an empty queryString (campus then rejects with "设备未注册").
	local probes="http://example.com http://www.baidu.com http://connect.rom.miui.com/generate_204 http://172.16.4.77/eportal/index.jsp"
	local body hdr loc u rawq e1 e2 i p
	for p in $probes; do
		u=""
		for i in 1 2 3; do
			body=$(curl -s -L -m 12 -D /tmp/.cap_hdr "$p" 2>/dev/null)
			hdr=$(cat /tmp/.cap_hdr 2>/dev/null)
			# 1) redirect Location (authoritative portal params)
			loc=$(printf '%s\n' "$hdr" | grep -iE '^[[:space:]]*location:' | tail -1 | sed -E 's/^[[:space:]]*location:[[:space:]]*//I' | tr -d '\r')
			[ -n "$loc" ] && u=$(printf '%s' "$loc" | grep -oE 'index\.jsp\?[^"'"'"' <>]+' | head -1)
			# 2) fallback: embedded link in the body
			[ -z "$u" ] && u=$(printf '%s' "$body" | grep -oE 'index\.jsp\?[^"'"'"' <>]+' | head -1)
			[ -n "$u" ] && break
			sleep 2
		done
		[ -z "$u" ] && continue
		rawq=${u#*\?}
		[ -z "$rawq" ] && continue
		e1=$(urlencode_once "$rawq")
		e2=$(urlencode_once "$e1")   # double-encode, as Ruijie ePortal expects
		echo "$rawq" > /tmp/.campus_qs_raw 2>/dev/null   # single-encoded, for the Referer
		echo "$e2"; return 0
	done
	return 1
}

# Online check: campus blocks ICMP and the ePortal getOnlineUserInfo endpoint keeps
# returning "wait" even when we're actually online, so we probe real egress instead.
# We're online when an external plain-HTTP fetch returns 200 AND neither the body nor
# the redirect Location contains the captive/warning portal (index.jsp / sharecnt /
# selfservice). Note: a shared-internet BAN returns a 302 redirect to sharecnt.asia
# with an empty body, so the redirect Location must also be inspected.

# --- Pasted cURL (priority): parse to extract ePortal login parameters --------
# The user may paste a whole DevTools "copy as cURL (bash)" capture (typically
# from InterFace.do?method=getOnlineUserInfo or method=login). parse_curl.sh pulls
# the ePortal URL, account and (RSA-encrypted) password out of it. If a complete
# login request is found we use it directly; otherwise we fall back to the
# individually-configured fields below.
curl_raw=$(uci -q get $CFG.curl_raw 2>/dev/null)
use_curl=0
if [ -n "$curl_raw" ]; then
	parsed=$(/usr/libexec/campus-auth/parse_curl.sh "$curl_raw" 2>/dev/null)
	[ -n "$parsed" ] && eval "$parsed"
	if [ -n "$CURL_LOGIN_URL" ] && [ -n "$CURL_USERNAME" ] && [ -n "$CURL_PASSWORD_ENC" ]; then
		log "using parsed cURL for login (user=$CURL_USERNAME passwordEncrypt=$CURL_PE)"
		login_url="$CURL_LOGIN_URL"
		username="$CURL_USERNAME"
		pw="$CURL_PASSWORD_ENC"
		pe="$CURL_PE"
		use_curl=1
	else
		log "pasted cURL did not yield a usable login request; falling back to configured fields"
	fi
fi

# --- Otherwise use the individually-configured auth fields --------------------
if [ "$use_curl" != "1" ]; then
	login_url=$(uci -q get $CFG.login_url 2>/dev/null)
	[ -z "$login_url" ] && { log "login_url empty, cannot login"; exit 1; }
	username=$(uci -q get $CFG.username 2>/dev/null)
	[ -z "$username" ] && { log "username empty"; exit 1; }

	# --- Password handling ----------------------------------------------------
	# This campus (Ruijie ePortal) ONLY accepts the RSA-encrypted password
	# (passwordEncrypt=true) - the web page encrypts it client-side, so we do the
	# same on the router. If the user pasted an already-encrypted blob we use it
	# as-is; otherwise we encrypt the plaintext locally (reverse + RSA PKCS#1
	# v1.5). Plaintext submission is rejected by the campus, so we never send it.
	pw_enc=$(uci -q get $CFG.password_enc 2>/dev/null)
	pw_plain=$(uci -q get $CFG.password_plain 2>/dev/null)
	if [ -n "$pw_enc" ]; then
		pw="$pw_enc"
		pe=1
		log "using pre-encrypted password (passwordEncrypt=1)"
	elif [ -n "$pw_plain" ]; then
		pw=$(encrypt_password "$pw_plain")
		if [ -z "$pw" ] || [ "${#pw}" -lt 256 ]; then
			log "ERROR: failed to RSA-encrypt plaintext password; cannot login"
			exit 1
		fi
		pe=1
		log "encrypted plaintext password locally (RSA PKCS#1 v1.5, passwordEncrypt=1)"
	else
		log "password empty (set password_plain or password_enc)"; exit 1
	fi
fi

# --- queryString: prefer parsed cURL, then configured, then auto-capture -----
# The portal params (wlanuserip/wlanacname/nasip/mac) are tied to the current
# WAN MAC / portal session and stay valid until we're online. So we CACHE the
# captured queryString and REUSE it on every re-submit, instead of re-capturing
# each time. Re-capturing mid-session fails (the campus serves an intermediate
# "logging in" page with no redirect), yields an empty queryString, and ePortal
# then rejects the login ("设备未注册") - which resets our progress and prolongs
# the unauthenticated window during which HTTPS (e.g. bilibili) gets redirected
# to the portal with a mismatched cert -> browser "隐私错误".
qs=""
QS_CACHE="/tmp/.campus_qs"
QS_RAW_CACHE="/tmp/.campus_qs_raw"
if [ "$use_curl" = "1" ] && [ -n "$CURL_QUERY_STRING" ]; then
	qs="$CURL_QUERY_STRING"
fi
if [ -z "$qs" ]; then
	qs=$(uci -q get $CFG.query_string 2>/dev/null)
fi
if [ -z "$qs" ]; then
	qs=$(capture_querystring)
	if [ -z "$qs" ]; then
		# Reuse a previously captured QS rather than falling back to empty.
		if [ -s "$QS_CACHE" ]; then
			qs=$(cat "$QS_CACHE" 2>/dev/null)
			[ -n "$qs" ] && log "reusing cached queryString (len=${#qs}) from previous capture"
		fi
	fi
	if [ -z "$qs" ]; then
		log "WARNING: queryString empty (UCI/parse/capture/cache all empty); ePortal replies result=fail 设备未注册 for empty QS"
		qs=""
	else
		echo "$qs" > "$QS_CACHE"
		log "auto-captured queryString (len=${#qs}); login will include portal params"
	fi
fi

# Build a Referer from the portal host + the single-encoded queryString, mirroring
# what a real browser sends when POSTing from the index.jsp page. This improves
# login acceptance on campuses that validate the Referer. (Technique from
# lflmlxy.github.io/posts/openwrt/ - their Python client captures Referer too.)
rawqs=$(cat "$QS_RAW_CACHE" 2>/dev/null)
referer=""
if [ -n "$rawqs" ]; then
	host=$(printf '%s' "$login_url" | sed -E 's#^https?://([^/?]+).*#\1#')
	referer="http://$host/eportal/index.jsp?$rawqs"
fi

service=$(uci -q get $CFG.service 2>/dev/null)
op=$(uci -q get $CFG.operator_pwd 2>/dev/null)
ou=$(uci -q get $CFG.operator_userid 2>/dev/null)
vc=$(uci -q get $CFG.validcode 2>/dev/null)
ua=$(uci -q get $CFG.user_agent 2>/dev/null); [ -z "$ua" ] && ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0"

DATA="userId=${username}&password=${pw}&service=${service}&queryString=${qs}&operatorPwd=${op}&operatorUserId=${ou}&validcode=${vc}&passwordEncrypt=${pe}"

log "submitting login to $login_url"
# NOTE: never build the curl command as one unquoted string. The Content-Type
# value contains ';' and the User-Agent contains spaces; word-splitting would
# make curl POST to those fragments as extra URLs (previously produced a huge
# multi-response blob that was misread as a shared-internet BAN page).
if [ -n "$referer" ]; then
	resp=$(curl -s -i -k -X POST "$login_url" \
		-H "Content-Type: application/x-www-form-urlencoded; charset=UTF-8" \
		-H "User-Agent: $ua" \
		-H "Referer: $referer" \
		--data-raw "$DATA" 2>&1)
	rc=$?
else
	resp=$(curl -s -i -k -X POST "$login_url" \
		-H "Content-Type: application/x-www-form-urlencoded; charset=UTF-8" \
		-H "User-Agent: $ua" \
		--data-raw "$DATA" 2>&1)
	rc=$?
fi
if echo "$resp" | grep -q "设备未注册"; then
	uci -q delete campus_auth.auth.query_string
	uci -q commit campus_auth
	rm -f "$QS_CACHE" "$QS_RAW_CACHE"
	log "queryString REJECTED (设备未注册); cleared UCI + cached QS so a later attempt re-captures it"
fi

# verify we actually got online. The campus session can take ~30-60s to come up
# after a successful login (observed ~50s), so retry the online probe before
# declaring failure (a premature "not online" would trigger a re-login that
# resets the delay and prolongs the unauthenticated window).
if echo "$resp" | grep -q '"result":"success"'; then
	rm -f "$QS_CACHE" "$QS_RAW_CACHE"
	log "login OK, ePortal result=success $(echo "$resp" | grep -oE '"message":"[^"]*"' | head -1)"
elif echo "$resp" | grep -qiE 'sharecnt\.asia|selfservice'; then
	log "login returned a shared-internet BAN redirect; account is penalized, backing off (do not retry in a loop)"
else
	ok=0
	for i in 1 2 3 4 5 6 7 8 9 10; do
		sleep 5
		if is_online; then ok=1; break; fi
	done
	if [ "$ok" = "1" ]; then
		rm -f "$QS_CACHE" "$QS_RAW_CACHE"   # session established; invalidate cached QS
		log "login OK, ePortal reports online (user: $username)"
	else
		log "login submitted (rc=$rc) but ePortal reports not online after 50s; resp head: $(echo "$resp" | head -c 200)"
	fi
fi
exit $rc
