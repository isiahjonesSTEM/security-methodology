#!/bin/bash
# Sample with planted defects, one label for each. Backup of the PLC projects. It is never run.
df -h /srv
cp -r /srv/plc-projects /srv/keep/                            # EXPECT SH-SCD-16
tar -czf /srv/keep/plc.tar.gz /srv/plc-projects               # EXPECT SH-FIL-17
