#!/bin/sh
# Sample with planted defects, one label for each. It is read by the tests and is never run.
# It is meant for Linux, FreeBSD and macOS.
if [[ -f /etc/pump.conf ]]; then                              # EXPECT SH-POR-01
    echo -n "found"                                           # EXPECT SH-POR-02
fi
sed -i 's/a/b/' /etc/pump.conf                                # EXPECT SH-POR-03
ifconfig                                                      # EXPECT SH-POR-08
tr 'a-z' 'A-Z' < /etc/pump.conf                               # EXPECT SH-POR-09
cat /dev/ttyUSB0                                              # EXPECT SH-POR-10
if [ -f /etc/a -a -f /etc/b ]; then                           # EXPECT SH-OLD-02
    echo both
fi
telnet hmi1                                                   # EXPECT SH-OLD-03
python2 /srv/convert.py                                       # EXPECT SH-OLD-07
update-rc.d pump defaults                                     # EXPECT SH-OLD-06
