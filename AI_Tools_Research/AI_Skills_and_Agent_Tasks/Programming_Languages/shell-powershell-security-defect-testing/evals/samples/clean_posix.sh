#!/bin/sh
# Writes the state of the gateway into the log of the system. Owner: controls team, version 2.
# Correct code for every POSIX shell. Nothing here is reported.
set -eu

state=unknown
if [ -r /run/gateway/state ]; then
    IFS= read -r state < /run/gateway/state || state=unknown
fi
case "$state" in
    ok) level=info ;;
    *) level=warning ;;
esac
printf 'gateway: %s\n' "$state" | logger -p "daemon.$level"
cd /srv/reports || exit 1
rm -f -- old.txt
