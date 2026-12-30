#!/bin/bash
# Sample with planted defects, one label for each. It is read by the tests and is never run.
report=$1
declare -a pumps=(p1 p2 p3)
retires=3

copy_report() {
    cp $report /srv/reports/                                  # EXPECT SH-VAL-01
    folder=$(dirname "$HOME/reports/today")
    touch $folder/copied                                      # EXPECT SH-VAL-02
    tar -czf /srv/all.tgz $@                                  # EXPECT SH-VAL-03
    chown plant $(cat /srv/list.txt)                          # EXPECT SH-VAL-04
}

walk() {
    for f in $(ls /srv/reports); do                           # EXPECT SH-VAL-05
        cat "/srv/reports/$f"
    done
    echo "$retries"                                           # EXPECT SH-VAL-06
}

compare() {
    state=$(cat /run/pump/state)
    if [ $state = running ]; then                             # EXPECT SH-VAL-07
        echo yes
    fi
    if [ "$count" > 5 ]; then                                 # EXPECT SH-VAL-08
        echo many
    fi
    count=$(ls -1 /srv | wc -l)
    if [[ $count > 9 ]]; then                                 # EXPECT SH-VAL-09
        echo more than nine
    fi
    if [ "$state" -eq "running" ]; then                       # EXPECT SH-VAL-10
        echo yes
    fi
    if [ "$state"=running ]; then                             # EXPECT SH-VAL-15
        echo always
    fi
    if [ "$state" != "off" ] || [ "$state" != "idle" ]; then  # EXPECT SH-VAL-16
        echo always
    fi
    if [ -n $state ]; then                                    # EXPECT SH-VAL-28
        echo always
    fi
}

calculate() {
    month=$(date +%m)
    echo $((month + 1))                                       # EXPECT SH-VAL-11
    echo $((3 * 1.5))                                         # EXPECT SH-VAL-12
    echo $((count / 100 * 1000))                              # EXPECT SH-VAL-13
    parts=$(cat /srv/parts.txt | wc -l)
    echo $((1000 / parts))                                    # EXPECT SH-VAL-14
}

lose() {
    grep -c pump /srv/log/*.log | while read -r line; do
        total=$((total + 1))                                  # EXPECT SH-VAL-17
    done
    echo "$total"
    echo "first of all: $pumps"                               # EXPECT SH-VAL-18
    options="--name 'main pump' --level 5"                    # EXPECT SH-VAL-19
    pumpctl $options
    while read name; do                                       # EXPECT SH-VAL-20
        echo "$name"
    done < <(cat /srv/names.txt)
}

limits() {
    read -r -p "Limit: " limit
    if [ "$limit" -gt 100 ]; then                             # EXPECT SH-VAL-21
        echo too much
    fi
    echo "tenth: $10"                                         # EXPECT SH-VAL-24
    speed = 5                                                 # EXPECT SH-VAL-25
    read -r -p "Name: " wanted
    if [[ $wanted == $limit ]]; then                          # EXPECT SH-VAL-26
        echo same
    fi
}

case "$report" in                                             # EXPECT SH-VAL-23
    daily) copy_report "$@" ;;
    all) walk; compare; calculate; lose; limits ;;
esac
echo "$retires"
