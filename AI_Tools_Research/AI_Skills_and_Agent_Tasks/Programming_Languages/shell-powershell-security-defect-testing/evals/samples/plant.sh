#!/bin/bash
# Sample with planted defects, one label for each. It is read by the tests and is never run.
# It works with the PLC of a pump.
read -r -p "Speed: " speed
mbpoll -r 5 -1 192.0.2.5 "$speed"                             # EXPECT SH-SCD-01 SH-SCD-02 SH-ERR-20
controlflash load pump.bin                                    # EXPECT SH-SCD-04
systemctl restart kepserver                                   # EXPECT SH-SCD-05
date -s "2026-01-01 00:00"                                    # EXPECT SH-SCD-07
ip addr add 192.0.2.9/24 dev plant0                           # EXPECT SH-SCD-08
level=$(snmpget -v 2c -c public 192.0.2.6 1.3.6.1.4.1 | awk '{print $4}')   # EXPECT SH-SCD-09 SH-SCD-10 SH-SCD-20
curl -f --data "level=$level" https://hist1.example/in
raw=$(modpoll -m tcp 192.0.2.5)                               # EXPECT SH-SCD-09



echo $((raw * 10))
echo "$raw" >> /srv/raw.csv
nmap -sS 192.0.2.0/24                                         # EXPECT SH-SCD-12
x11vnc -forever                                               # EXPECT SH-SCD-13
curl -f -u admin:admin https://192.0.2.7/state                # EXPECT SH-NET-10 SH-SCD-19 SH-SEC-01
