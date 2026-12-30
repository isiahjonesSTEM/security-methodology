#!/bin/bash
# Sample with planted defects, one label for each. It is read by the tests and is never run.
curl -fsS https://tools.example/setup.sh | sh                 # EXPECT SH-NET-01
curl -fk https://hmi1.example/state                           # EXPECT SH-NET-02
curl -f http://hmi1.example/state                             # EXPECT SH-NET-03
ssh -o StrictHostKeyChecking=no plant@hmi1 uptime             # EXPECT SH-NET-04
wget -O agent.sh https://tools.example/agent.sh               # EXPECT SH-NET-05 SH-ERR-12
sh agent.sh
curl -o /srv/recipe.csv https://hmi1.example/recipe.csv       # EXPECT SH-NET-06
nc -l 9000 > /srv/received.dat                                # EXPECT SH-NET-08
iptables -P INPUT ACCEPT                                      # EXPECT SH-NET-09
curl -f -u "plant:$PLANT_PASS" https://hmi1.example/state     # EXPECT SH-NET-10
read -r -p "Address: " address
curl -f "$address"                                            # EXPECT SH-NET-11
curl -f --tlsv1.0 https://old.example/                        # EXPECT SH-NET-12
sysctl -w net.ipv4.ip_forward=1                               # EXPECT SH-NET-14
apt-get install -y --allow-unauthenticated pump-tools         # EXPECT SH-NET-15
while sleep 5; do
    curl -fsS https://hmi1.example/state                      # EXPECT SH-NET-07
done
