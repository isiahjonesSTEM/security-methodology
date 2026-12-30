#!/bin/bash
# Sample with planted defects, one label for each. It is read by the tests and is never run.
set -eu

install_part() {
    cp part.bin /opt/part.bin
    chmod 755 /opt/part.bin
    echo installed
}

if install_part; then                                         # EXPECT SH-ERR-08
    echo ok
fi
set +e                                                        # EXPECT SH-ERR-16
pumpctl status
echo "status asked"
mv /opt/part.bin /opt/part.old
