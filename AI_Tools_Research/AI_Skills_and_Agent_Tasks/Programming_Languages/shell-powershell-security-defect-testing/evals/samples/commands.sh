#!/bin/bash
# Sample with planted defects, one label for each. It is read by the tests and is never run.
read -r -p "What: " what
kind=plain
unit=$(cat /srv/unit.txt)

run_text() {
    eval "pumpctl $what"                                      # EXPECT SH-CMD-01
    eval "level_$kind=5"                                      # EXPECT SH-CMD-02
    ssh plant@hmi1 "pumpctl show $what"                       # EXPECT SH-CMD-03
    "$what" --version                                         # EXPECT SH-CMD-04
    grep -r "$what" /srv/logs                                 # EXPECT SH-CMD-05 SH-VAL-26
    sqlite3 /srv/plant.db "select * from tag where name = '$what'"   # EXPECT SH-CMD-06 SH-ERR-20
    awk "/$what/ { print \$2 }" /srv/tags.txt                 # EXPECT SH-CMD-07
    find /srv -name '*.log' -exec sh -c 'gzip {}' \;          # EXPECT SH-CMD-08
    find /srv -name '*.log' | xargs gzip                      # EXPECT SH-CMD-09
    . /tmp/pump.env                                           # EXPECT SH-CMD-10
    echo $((what + 1))                                        # EXPECT SH-CMD-11
    printf "$what"                                            # EXPECT SH-CMD-12
    echo -e "name: $what"                                     # EXPECT SH-CMD-16
}

work=$(mktemp -d)
trap "rm -r -- $work; pumpctl free $unit" EXIT                # EXPECT SH-CMD-13
run_text
mosquitto_sub -h localhost -t plant/run | sh                  # EXPECT SH-CMD-17
