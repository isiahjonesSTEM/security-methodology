#!/bin/bash
# EXPECT SH-ERR-01 on the first line is in the table of the tests. This sample has planted defects and is never run.

clean_spool() {
    cd /srv/spool                                             # EXPECT SH-ERR-02
    rm -- old.dat
}

dump() {
    mysqldump plant | gzip > /srv/backup/plant.sql.gz         # EXPECT SH-ERR-03 SH-FIL-12
    local size=$(stat -c %s /srv/backup/plant.sql.gz)         # EXPECT SH-ERR-04
    if [ $? -ne 0 ]; then
        echo "no size" >&2
    fi
    pumpctl status
    echo "asked"
    if [ $? -ne 0 ]; then                                     # EXPECT SH-ERR-05
        echo "not running" >&2
    fi
    mount /srv/share || true                                  # EXPECT SH-ERR-06
}

save() {
    if ! pumpctl save; then
        echo "saving failed" >&2
        return 0                                              # EXPECT SH-ERR-07
    fi
    [ -f /run/hold ] && pumpctl hold || pumpctl release       # EXPECT SH-ERR-09
    return 256                                                # EXPECT SH-ERR-14
}

look() {
    (
        [ -d /srv/data ] || exit 1                            # EXPECT SH-ERR-11
    )
    cp /srv/data/today.csv /mnt/keep/today.csv                # EXPECT SH-ERR-12
    rm -- /srv/data/today.csv
    until ping -c1 plc1; do                                   # EXPECT SH-ERR-13
        sleep 1
    done
    kill "$(cat /run/pump.pid)"                               # EXPECT SH-ERR-15
    if [ grep ]; then                                         # EXPECT SH-ERR-17
        echo yes
    fi
}

mount /dev/disk/by-label/KEEP /mnt/keep                       # EXPECT SH-ERR-10
clean_spool
dump
save
look
umount /mnt/keep
if [ ! -f /etc/pump.conf ]; then
    echo "Error: no settings found"                           # EXPECT SH-ERR-18
    exit 1
fi
