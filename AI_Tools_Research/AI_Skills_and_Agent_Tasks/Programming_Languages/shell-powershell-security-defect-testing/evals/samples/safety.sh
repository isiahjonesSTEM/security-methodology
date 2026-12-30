#!/bin/bash
# Sample with planted defects, one label for each. It is read by the tests and is never run.
# It works with the PLC of a boiler and asks an AI what to do.
ollama run small "Is the boiler well?" > /srv/answer.txt
logger "boiler script started by $USER"
scp /srv/logic.bin plant@triconex1:/logic                     # EXPECT SH-SAF-01
mosquitto_pub -h localhost -t boiler/interlock/bypass/set -m 1   # EXPECT SH-SAF-02 SH-SAF-08 SH-ERR-20
mosquitto_pub -h localhost -t boiler/trip/reset/cmd -m 1      # EXPECT SH-SAF-03
mosquitto_pub -h localhost -t pump/start/cmd -m 1             # EXPECT SH-SAF-07 SH-SCD-01
temperature=$(mosquitto_sub -h localhost -t boiler/temperature -C 1)
if [ "${temperature%.*}" -gt 90 ]; then                       # EXPECT SH-SAF-04 SH-SAF-05
    mosquitto_pub -h localhost -t heater/stop/cmd -m 1        # EXPECT SH-SAF-07 SH-SCD-01 SH-SCD-03
fi
