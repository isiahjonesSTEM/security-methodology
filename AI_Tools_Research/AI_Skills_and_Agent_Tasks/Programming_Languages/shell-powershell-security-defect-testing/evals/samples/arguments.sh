#!/bin/bash
# Sample with planted defects, one label for each. It is read by the tests and is never run.
systemctl restart "$1"                                        # EXPECT SH-VAL-22
IFS=:                                                         # EXPECT SH-VAL-27
for part in $PATH; do
    echo "$part"
done
