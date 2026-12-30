#!/bin/bash
# Sample with planted defects, one label for each. It is read by the tests and is never run.
cp -f /srv/new/pump.conf /etc/pump.conf                       # EXPECT SH-DEL-16
jq . /etc/pump.json                                           # EXPECT SH-ERR-20
