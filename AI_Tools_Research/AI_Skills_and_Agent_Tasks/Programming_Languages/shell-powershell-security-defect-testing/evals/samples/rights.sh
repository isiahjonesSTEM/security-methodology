#!/bin/bash
# Sample with planted defects, one label for each. It is read by the tests and is never run.
PATH=.:/usr/bin:/bin                                          # EXPECT SH-PRV-05
[ "$EUID" -eq 0 ] || exit 1
chmod 777 /srv/reports                                        # EXPECT SH-PRV-01
echo 'plant ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/plant   # EXPECT SH-PRV-03
/tmp/setup-pump                                               # EXPECT SH-PRV-04
chmod 4755 /usr/local/bin/pumpctl                             # EXPECT SH-PRV-06
echo state > /tmp/pump-state                                  # EXPECT SH-PRV-07
echo "$PLANT_PASS" > /etc/pump/password                       # EXPECT SH-PRV-08
chmod 600 /etc/pump/password
sudo -E pumpctl start                                         # EXPECT SH-PRV-10
setenforce 0                                                  # EXPECT SH-PRV-12
passwd -d operator                                            # EXPECT SH-PRV-13
mount -o umask=000 /dev/sdb1 /media/usb                       # EXPECT SH-PRV-14 SH-POR-10
chown -R operator /home/operator/shared                       # EXPECT SH-PRV-15 SH-QLT-13
usermod -aG docker operator                                   # EXPECT SH-PRV-16
