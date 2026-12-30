#!/bin/bash
# Sample with planted defects, one label for each. It is read by the tests and is never run.
if [ -f /run/collect.lock ]; then                             # EXPECT SH-FIL-01 SH-FIL-03
    exit 1
fi
touch /run/collect.lock
day=$(date -d "1 day ago" +%Y-%m-%d)                          # EXPECT SH-FIL-09
sort /srv/a.txt > "/tmp/sorted.$$"                            # EXPECT SH-FIL-04
list=$(mktemp)                                                # EXPECT SH-FIL-05
for f in /srv/in/*.csv; do                                    # EXPECT SH-FIL-06
    cat "$f" >> "$list"
done
ls /srv/in | grep pump > /srv/pumps.txt                       # EXPECT SH-FIL-07
export_file="/srv/out/levels-$(date +%H%M).csv"               # EXPECT SH-FIL-08
cp /srv/levels.csv "$export_file"
memory=$(free | grep Mem)                                     # EXPECT SH-FIL-10
echo "$memory $day"
while IFS= read -r host; do                                   # EXPECT SH-FIL-13
    ssh -o ConnectTimeout=5 "plant@$host" uptime              # EXPECT SH-FIL-14
done < /srv/hosts.txt
tar -czf /var/www/backup.tar.gz /srv/plant                    # EXPECT SH-FIL-16 SH-FIL-12
cp /srv/plant.tar.gz /mnt/share/plant.tar.gz                  # EXPECT SH-FIL-18
cp /srv/plant/tags.sqlite /srv/backup/tags.sqlite             # EXPECT SH-FIL-19
sort /srv/big.txt > /srv/big.sorted &                         # EXPECT SH-FIL-21
cat /srv/big.sorted
find /srv/in -mtime +1 -exec rm {} +                          # EXPECT SH-FIL-22
while true; do
    uptime >> /var/log/uptime.txt                             # EXPECT SH-FIL-11
    sleep 60
done
