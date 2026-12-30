#!/bin/bash
# Sample with planted defects, one label for each. It is read by the tests and is never run.
db_password="tank4711level"                                   # EXPECT SH-SEC-01
openssl enc -aes-256-cbc -in /srv/a -out /srv/a.enc -k "$db_password"   # EXPECT SH-SEC-02 SH-SEC-08
echo "password is $db_password"                               # EXPECT SH-SEC-03
session_token="$RANDOM$RANDOM"                                # EXPECT SH-SEC-05
md5sum -c pump-tools.tar.gz.md5                               # EXPECT SH-SEC-06
echo "export API_TOKEN=$session_token" >> /etc/profile        # EXPECT SH-SEC-07
ssh-keygen -t ed25519 -N "" -f /srv/key                       # EXPECT SH-SEC-09
