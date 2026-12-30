#!/bin/bash
# Sample with planted defects, one label for each. It is read by the tests and is never run.
base=$(cat /etc/spool.path 2>/dev/null)

clear_all() {
    rm -rf "$base/"*                                          # EXPECT SH-DEL-01
    read -r -p "Report: " name
    rm -f "/srv/reports/$name"                                # EXPECT SH-DEL-02
    folder=$(dirname "$HOME/reports/today")
    rm -r $folder                                             # EXPECT SH-DEL-03
    chown plant *                                             # EXPECT SH-DEL-04
    find -L /srv/reports -name '*.tmp' -exec rm {} +          # EXPECT SH-DEL-05
    find /srv/reports -delete -name '*.tmp'                   # EXPECT SH-DEL-06
    chmod -R 755 /etc                                         # EXPECT SH-DEL-07
}

change() {
    sort /srv/list.txt > /srv/list.txt                        # EXPECT SH-DEL-08
    echo "nameserver 10.0.0.1" > /etc/resolv.conf             # EXPECT SH-DEL-09
    openssl rand -hex 8 > /srv/pump/settings.conf             # EXPECT SH-DEL-17
}

write_card() {
    dd if=/srv/card.img bs=4M of="$1"                         # EXPECT SH-DEL-10
    mkfs.ext4 /dev/sdb1                                       # EXPECT SH-DEL-11
}

rm -f /srv/keep/plant.tgz                                     # EXPECT SH-DEL-12
tar -czf /srv/keep/plant.tgz /srv/plant
find /srv/backup -name '*.tgz' -mtime +30 -delete             # EXPECT SH-DEL-13
tar -xzf "$1" -C /usr/local                                   # EXPECT SH-DEL-14
rsync -a --delete /mnt/share/recipes/ /srv/recipes/           # EXPECT SH-DEL-15
clear_all
change
write_card "$2"
[ $# -eq 2 ]
