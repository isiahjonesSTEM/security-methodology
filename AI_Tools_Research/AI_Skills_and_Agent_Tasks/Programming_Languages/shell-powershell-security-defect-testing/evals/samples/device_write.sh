#!/bin/bash
# Sample with planted defects, one label for each. It is read by the tests and is never run.
modpoll -m tcp -r 5 192.0.2.5 100                             # EXPECT SH-SCD-01 SH-SCD-03 SH-SCD-15 SH-ERR-20
sleep 5
reboot                                                        # EXPECT SH-SCD-06
