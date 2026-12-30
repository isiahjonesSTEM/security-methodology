#!/bin/bash
# Copies the reports of the line to the archive, version 3, owner: controls team.
# Correct code that looks like the planted defects. Nothing here is reported.
set -euo pipefail
umask 077

readonly archive=/srv/archive
report=${1:?usage: clean.sh REPORT}
work=$(mktemp -d)
trap 'rm -rf -- "${work:?}"' EXIT

exec 9> /run/lock/reports.lock
flock -n 9 || { echo "another copy runs" >&2; exit 1; }

is_number() {
    [[ $1 =~ ^[0-9]+$ ]]
}

copy_reports() {
    local file count=0
    for file in /srv/reports/*.csv; do
        [ -e "$file" ] || continue
        cp -- "$file" "$work/"
        count=$((count + 1))
    done
    echo "$count"
}

total=$(copy_reports)
month=$(date -u +%m)
next=$((10#$month + 1))
pumps=(p1 p2 "main pump")
for pump in "${pumps[@]}"; do
    printf '%s\n' "$pump"
done
while IFS= read -r row || [ -n "$row" ]; do
    printf '%s\n' "$row"
done < /srv/list.txt
if [ "$total" -gt 0 ] && [ "$next" -le 13 ]; then
    tar -czf "$work/all.tar.gz" -C "$work" -- .
    gzip -t "$work/all.tar.gz"
    mv -- "$work/all.tar.gz" "$archive/all-$(date -u +%F).tar.gz"
fi
case $report in
    day | week) echo "report: $report" ;;
    *)
        echo "unknown report: $report" >&2
        exit 2
        ;;
esac
read -r -t 30 -p "Limit: " limit
if ! is_number "$limit"; then
    echo "not a number: $limit" >&2
    exit 1
fi
awk -v name="$report" '$1 == name' /srv/tags.txt
find /srv/reports -name '*.tmp' -print0 | xargs -0 -r ls -l --
curl -fsS --max-time 20 --cacert /etc/plant-ca.pem -o "$work/state.json" https://hmi1.example/state
sha256sum -c /srv/sums.txt
