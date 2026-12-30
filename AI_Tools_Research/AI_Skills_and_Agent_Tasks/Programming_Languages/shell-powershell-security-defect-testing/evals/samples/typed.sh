#!/bin/bash
# slips of the keyboard that no shell reports
MSMTP=$(command -v msmtp)
if [ -n "$MSMPT" ]; then              # EXPECT SH-VAL-06
  echo "mail is possible: $MSMTP"
fi
devices=("046d:082b", "1908:2310", "0458:708c")    # EXPECT SH-VAL-30
list="tank1 tank2"
for tank in "$list"; do               # EXPECT SH-VAL-31
  echo "$tank ${devices[0]}"
done
for device in "${devices[@]}"; do
  echo "$device"
done
tar –tf backup.tar                    # EXPECT SH-VAL-29
grep -Eo '\d+\.\d+' versions.txt      # EXPECT SH-VAL-32
grep -oP '\d+\.\d+' versions.txt | head -n 1
sudo echo 1 > /etc/plant/on           # EXPECT SH-PRV-17
echo 1 | sudo tee /etc/plant/on
