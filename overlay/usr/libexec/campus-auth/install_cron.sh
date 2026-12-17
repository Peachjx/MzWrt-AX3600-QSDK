#!/bin/sh
# Install campus-auth keepalive/multidial crontab entries (idempotent).
# Restored 2026-12-09: original (828B, Sep 17) was lost in firmware restore.
# Called by /etc/init.d/campus-auth start_service and auth.lua on_commit.

CRON=/etc/crontabs/root

[ -f "$CRON" ] || touch "$CRON"

changed=0

add_line() {
    local pattern="$1" line="$2"
    grep -q "$pattern" "$CRON" || {
        echo "$line" >> "$CRON"
        changed=1
    }
}

# campus-auth portal keepalive (auto-relogin when session drops)
add_line 'campus-auth/monitor\.sh' \
    '* * * * * /usr/libexec/campus-auth/monitor.sh'

# multidial tick: rebuilds ip rule / tracks vdial1-5 egress binding
add_line 'campus-auth/multidial\.sh tick' \
    '* * * * * /usr/libexec/campus-auth/multidial.sh tick'

if [ "$changed" -eq 1 ]; then
    /etc/init.d/cron restart >/dev/null 2>&1
    logger -t campus-auth-cron "installed missing cron entries"
fi

exit 0
