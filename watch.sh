#!/bin/bash
# Scans the network, compares with the previous scan, then keeps the new one as the reference.
# Usage: sudo ./watch.sh 192.168.1.0/24     Returns 1 if something changed.
set -euo pipefail
network=${1:?Usage: sudo $0 network, for example 192.168.1.0/24}
state=${STATE_DIR:-/var/lib/lan-watch}
approved=${APPROVED:-/etc/lan-watch.approved}
here=$(dirname "$(readlink -f "$0")")

mkdir -p "$state"
last=$state/${network//\//_}.xml
new=$(mktemp "$state/new.XXXXXX")
trap 'rm -f "$new"' EXIT
nmap -oX "$new" "$network" >/dev/null

options=()
if [ -f "$approved" ]; then options=(--approved "$approved"); fi
if [ ! -f "$last" ]; then
    echo "First scan of $network saved as the reference."
    scans=("$new")
else
    scans=("$last" "$new")
fi
result=0
if [ -f "$last" ] || [ ${#options[@]} -gt 0 ]; then
    python3 "$here/lan_watch.py" "${scans[@]}" "${options[@]}" || result=$?
fi
# 1 = changes found. Anything else is an error: keep the old reference
if [ "$result" -le 1 ]; then mv "$new" "$last"; fi
exit "$result"
