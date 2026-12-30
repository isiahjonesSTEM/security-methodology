#!/bin/bash

never_used=5                                                  # EXPECT SH-QLT-04
monthly_part() {                                                    # EXPECT SH-QLT-03
    pumpctl help
}
date() {
    date "$1"                                                 # EXPECT SH-QLT-10
}
date +%F
# TODO check the limit before this goes to the plant          EXPECT SH-QLT-06
if [ -f /srv/plant/fast ]; then                               # EXPECT SH-QLT-09
    pumpctl speed 5
else
    pumpctl speed 5
fi
cat /home/peter/plant/notes.txt                               # EXPECT SH-QLT-13
systemctl daemon-reload
chmod 644 /srv/plant/a.txt
chown plant /srv/plant/a.txt
rm -- /srv/plant/b.txt
echo "this is the first line of a longer part of the script that stands here two times"
echo "this is the second line of a longer part of the script that stands here two times"
echo "this is the third line of a longer part of the script that stands here two times"
echo "this is the fourth line of a longer part of the script that stands here two times"
echo "this is the fifth line of a longer part of the script that stands here two times"
echo "this is the sixth line of a longer part of the script that stands here two times"
echo "this is the seventh line of a longer part of the script that stands here two times"
echo "this is the eighth line of a longer part of the script that stands here two times"
echo "this is the ninth line of a longer part of the script that stands here two times"
echo "between the two"
# EXPECT-NEXT SH-QLT-05
echo "this is the first line of a longer part of the script that stands here two times"
echo "this is the second line of a longer part of the script that stands here two times"
echo "this is the third line of a longer part of the script that stands here two times"
echo "this is the fourth line of a longer part of the script that stands here two times"
echo "this is the fifth line of a longer part of the script that stands here two times"
echo "this is the sixth line of a longer part of the script that stands here two times"
echo "this is the seventh line of a longer part of the script that stands here two times"
echo "this is the eighth line of a longer part of the script that stands here two times"
echo "this is the ninth line of a longer part of the script that stands here two times"
#cp /srv/a /srv/b                                             EXPECT SH-QLT-07
#cp /srv/a /srv/c
#cp /srv/a /srv/d
#cp /srv/a /srv/e
#cp /srv/a /srv/f
#cp /srv/a /srv/g
#cp /srv/a /srv/h
#cp /srv/a /srv/i
#cp /srv/a /srv/j
#cp /srv/a /srv/k
#cp /srv/a /srv/l
#cp /srv/a /srv/m
echo done
