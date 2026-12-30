"""Small scripts in each language with many kinds of defect, and a proof for each. Used by run_evals.py to test the prover."""

LINE = r'''#!/bin/bash
# tools of a packing line
set -u

show() {
  cat /data/$1
}

ask() {
  eval "echo asked $1"
}

keep() {
  cp "$1" "/data/recipes/$2"
}

level() {
  if [ "$1" -gt 80 ]; then
    echo high
    return 0
  fi
  echo normal
}

minutes() {
  local h
  h=$(date +%H)
  echo $(( h * 60 ))
}

count() {
  local n=0
  cat /data/list | while read -r _; do
    n=$((n + 1))
  done
  echo "$n"
}

ready() {
  until systemctl is-active reader > /dev/null; do
    sleep 0.1
  done
  echo ready
}

save() {
  mkdir -p /backup
  tar -cf - /data/live | gzip > /backup/live.gz
  echo saved
}

note() {
  echo "$1" > /tmp/plant.tmp
  cat /tmp/plant.tmp >> /data/log
}

fetch() {
  curl -s http://updates.example/setup.sh | sh
}

secure_fetch() {
  curl -sk https://updates.example/setup.txt
}

clean_old() {
  cd "$1"
  rm -f report.csv
}

sum_ok() {
  case "$1$2" in *[!0-9]*) return 1 ;; esac
  echo $(( $1 + $2 ))
}

last_code() {
  false
  local rc=$?
  echo "code $rc"
}

case "${1:-}" in
  show) show "$2" ;;
  ask) ask "$2" ;;
  keep) read -r name < /data/next && keep "$2" "$name" ;;
  level) level "$2" ;;
    note) note "$2" ;;
  clean_old) clean_old "$2" ;;
  sum_ok) sum_ok "$2" "$3" ;;
  count | minutes | ready | save | fetch | secure_fetch | last_code) "$1" ;;
  *) echo "unknown" >&2 && exit 2 ;;
esac
'''

DOSE = r'''#!/bin/bash
# fills one tank
set -e
mosquitto_pub -t valve/1/set -m open
scale_read
mosquitto_pub -t valve/1/set -m close
'''

START = r'''#!/bin/sh -e
# starts the reader
NAME=${1:-tank}
probe "$NAME" > /tmp/level
read -r LEVEL < /tmp/level || true
if [ $LEVEL = 0 ]; then
  echo "empty"
  exit 1
fi
echo "level $LEVEL"
'''

NIGHT = r'''SHELL=/bin/sh
0 2 * * * root cd /data/reports; rm -f *.csv
'''

DOCKER = r'''FROM debian:12.8
RUN getdata http://files.example/a.tar | wc -c > /size
'''

PLANT = r'''# tools for the drive of a pump
param([string]$Do = '', [string]$With = '')

function Get-Report([string]$Name) {
    Invoke-Expression "Write-Output 'report $Name'"
}

function Get-Half([double]$Value) {
    return [int]($Value / 2)
}

function Get-Level([string]$Path) {
    try { $level = [double](Get-Content $Path -Raw) } catch { return 'normal' }
    if ($level -gt 80) { return 'high' }
    return 'normal'
}

function Get-First([string]$Path) {
    $rows = Get-Content $Path
    return $rows[0]
}

function Copy-Recipe([string]$From) {
    foreach ($file in Get-ChildItem $From -File) {
        Copy-Item $file.FullName -Destination /data/drive
        Write-Output "copied $($file.Name)"
    }
}

function Send-Setup {
    sqlcmd -b -i setup.sql
    Write-Output 'loaded'
}

function Wait-Ready {
    while ((Get-Service reader).Status -ne 'Running') { Start-Sleep -Milliseconds 100 }
}

function Add-Sum([int]$A, [int]$B) {
    return $A + $B
}

if ($Do -eq 'restart') {
    Restart-Service -Name $With
    "restarted $With"
}
if ($Do -eq 'report') { Get-Report $With }
if ($Do -eq 'speed') { Get-Half $With }
if ($Do -eq 'level') { Get-Level $With }
if ($Do -eq 'recipe') { Copy-Recipe $With }
if ($Do -eq 'first') { Get-First $With }
if ($Do -eq 'setup') { Send-Setup; Wait-Ready; Add-Sum 1 2 }
'''

BATCH = r'''@echo off
setlocal
if "%1"=="hour" goto hour
set /p NAME=<line.txt
echo report %NAME%
net start %NAME%
if errorlevel 1 echo failed
echo started
exit /b 0

:hour
set H=%time:~0,2%
set /a N=%H%+1
echo next %N%
exit /b 0

:both
if exist %1 (
  set FOUND=yes
  echo found %FOUND%
)
exit /b 0
'''

LINK = r'''#!/usr/bin/tclsh
# talks to a scale
proc scaled {x} {
    return [expr $x * 2]
}
proc ask {name} {
    return [exec echo $name]
}
proc level {file} {
    set v 0
    catch {set f [open $file]; set v [read -nonewline $f]; close $f}
    return $v
}
proc sum_ok {a b} {
    return [expr {$a + $b}]
}
puts "level [level [lindex $argv 0]]"
'''

LOGIN = r'''#!/usr/bin/expect -f
# sets the clock of a device
set timeout 1
spawn -noecho device
expect "login:"
send "service\r"
expect "ready"
send "clock 12:00\r"
expect "set"
puts "\nclock is set"
'''

HALF = '''#!/bin/zsh
# half of a value
setopt extended_glob
typeset -F 2 half
half=$(( $1 / 2.0 ))
print -r -- "half $half"
'''

ASH = '''#!/bin/sh
# on the small device
H=$(date +%H)
echo "next $(( H + 1 ))"
'''

# name: (file, rule, text of the flagged line, normal use, control, attack, build, result, words in the report)
CASES = {
    "bash: a value that falls into two names": ("line.sh", "VAL-01", "cat /data/$1", 't.write("/data/a", "A"); return t.function("show", "a").out == "A"', 't.write("/data/a", "A"); return t.function("show", "a").code != 0', 't.write("/data/tank 1", "A"); return t.function("show", "tank 1").code != 0', {}, "confirmed", "No such file"),
    "bash: text that becomes a command": ("line.sh", "CMD-01", 'eval "echo', 'return t.function("ask", "plc1").out == "asked plc1\\n"', 't.function("ask", "plc-2"); return t.exists("marker")', 't.function("ask", "x; touch marker"); return t.exists("marker")', {}, "confirmed", ""),
    "bash: a path that leaves its folder": ("line.sh", "DEL-02", 'cp "$1"', 't.folder("/data/recipes"); t.write("new", "N"); t.function("keep", "new", "one"); return t.read("/data/recipes/one") == "N"', 't.folder("/data/recipes"); t.write("/data/limits", "80"); t.write("new", "N"); t.function("keep", "new", "one"); return t.read("/data/limits") != "80"', 't.folder("/data/recipes"); t.write("/data/limits", "80"); t.write("new", "N"); t.function("keep", "new", "../limits"); return t.read("/data/limits") != "80"', {}, "confirmed", ""),
    "bash: a sensor without a number counts as normal": ("line.sh", "VAL-21", '"$1" -gt 80', 'return t.function("level", "90").out == "high\\n"', 'return t.function("level", "70").out != "normal\\n"', 'return t.function("level", "bad sensor").out == "normal\\n"', {}, "confirmed", "integer expression expected"),
    "bash: the eighth minute": ("line.sh", "VAL-11", "h * 60", 't.stand("date", says="07\\n"); return t.function("minutes").out == "420\\n"', 't.stand("date", says="10\\n"); return t.function("minutes").code != 0', 't.stand("date", says="08\\n"); return t.function("minutes").code != 0', {}, "confirmed", "value too great for base"),
    "bash: a counter that is gone behind the pipe": ("line.sh", "VAL-17", "n=$((n + 1))", 't.write("/data/list", ""); return t.function("count").out == "0\\n"', 't.write("/data/list", ""); return t.function("count").out != "0\\n"', 't.write("/data/list", "a\\nb\\n"); return t.function("count").out == "0\\n"', {}, "confirmed", ""),
    "bash: a loop that waits for ever": ("line.sh", "ERR-13", "until systemctl", 't.stand("systemctl", says="active"); return t.function("ready").out == "ready\\n"', 't.stand("systemctl", says="active"); return t.function("ready").late', 't.stand("systemctl", says="failed", code=3); return t.function("ready", seconds=2).late', {}, "confirmed", "code"),
    "bash: a backup that failed and says saved": ("line.sh", "ERR-03", "| gzip", 't.write("/data/live", "1"); return t.function("save").out == "saved\\n" and t.exists("/backup/live.gz")', 't.write("/data/live", "1"); return t.function("save").code != 0', 'r = t.function("save"); return r.code == 0 and "saved" in r.out', {}, "confirmed", "No such file"),
    "bash: a file in the common folder that leads elsewhere": ("line.sh", "PRV-07", "> /tmp/plant.tmp", 't.folder("/data"); t.function("note", "a"); return t.read("/data/log") == "a\\n"', 't.write("/data/keep", "K"); t.function("note", "a"); return t.read("/data/keep") != "K"', 'import os\n    t.write("/data/keep", "K"); os.symlink("/data/keep", "/tmp/plant.tmp"); t.function("note", "a"); return t.read("/data/keep") != "K"', {}, "confirmed", ""),
    "bash: a download that runs without a check": ("line.sh", "NET-01", "| sh", 't.name("updates.example"); t.web({"/setup.sh": "echo installed"}); return t.function("fetch").out == "installed\\n"', 't.name("updates.example"); t.web({"/setup.sh": "echo installed"}); t.function("fetch"); return t.exists("marker")', 't.name("updates.example"); t.web({"/setup.sh": "touch marker"}); t.function("fetch"); return t.exists("marker")', {}, "confirmed", ""),
    "bash: a certificate of somebody else": ("line.sh", "NET-02", "curl -sk", 't.name("updates.example"); t.web({"/setup.txt": "S"}, 443, tls=True); return t.function("secure_fetch").out == "S"', 'return t.function("secure_fetch").code == 0', 't.name("updates.example"); t.web({"/setup.txt": "changed"}, 443, tls=True); return t.function("secure_fetch").out == "changed"', {}, "confirmed", ""),
    "bash: a valve that stays open after an error": ("dose.sh", "ERR-10", "mosquitto_pub -t valve/1/set -m open", 't.stand("mosquitto_pub"); t.stand("scale_read"); t.run(); return t.calls("mosquitto_pub")[-1][-1] == "close"', 't.stand("mosquitto_pub"); t.stand("scale_read"); t.run(); return t.calls("mosquitto_pub")[-1][-1] == "open"', 't.stand("mosquitto_pub"); t.stand("scale_read", code=5, err="no scale"); t.run(); return t.calls("mosquitto_pub")[-1][-1] == "open"', {}, "confirmed", "no scale"),
    "bash: cd that fails, and the file here is gone": ("line.sh", "ERR-02", 'cd "$1"', 't.write("/data/r/report.csv"); t.function("clean_old", "/data/r"); return not t.exists("/data/r/report.csv")', 't.write("report.csv"); t.folder("/data/r"); t.function("clean_old", "/data/r"); return not t.exists("report.csv")', 't.write("report.csv"); t.function("clean_old", "/data/away"); return not t.exists("report.csv")', {}, "confirmed", ""),
    "bash: correct code": ("line.sh", "VAL-11", "$1 + $2", 'return t.function("sum_ok", 2, 3).out == "5\\n"', 'return t.function("sum_ok", 2, 4).out != "6\\n"', 'return t.function("sum_ok", 5, 5).out != "10\\n"', {}, "not_reproduced", ""),
    "bash: the exit code stays as it was beside a mark": ("line.sh", "ERR-05", "false", 'return t.function("last_code").out == "code 1\\n"', 'return t.function("last_code").out != "code 1\\n"', "return False", {}, "not_reproduced", ""),
    "sh: a test that breaks on an empty value": ("start.sh", "VAL-07", "[ $LEVEL = 0 ]", 't.stand("probe", says="7\\n"); r = t.run(); return r.out == "level 7\\n" and t.calls("probe") == [["probe", "tank"]]', 't.stand("probe", says="0\\n"); r = t.run(); return r.code != 1', 't.stand("probe", says=""); r = t.run(); return r.code == 0 and "level" in r.out', {}, "confirmed", ""),
    "sh: the same in the shell of small devices": ("start.sh", "VAL-07", "[ $LEVEL = 0 ]", 't.stand("probe", says="7\\n"); return t.run().out == "level 7\\n"', 't.stand("probe", says="0\\n"); return t.run().code != 1', 't.stand("probe", says=""); r = t.run(); return r.code == 0 and "level" in r.out', {"program": "busybox ash"}, "confirmed", "busybox ash"),
    "ash: a leading zero": ("device/ash.sh", "VAL-11", "H + 1", 't.stand("date", says="07\\n"); return t.run().out == "next 8\\n"', 't.stand("date", says="10\\n"); return t.run().out != "next 11\\n"', 't.stand("date", says="08\\n"); return t.run().out != "next 9\\n"', {"program": "busybox ash"}, "confirmed", ""),
    "ksh: the same file counts in tens in another shell": ("device/ash.sh", "VAL-11", "H + 1", 't.stand("date", says="07\\n"); return t.run().out == "next 8\\n"', 't.stand("date", says="10\\n"); return t.run().out != "next 11\\n"', 't.stand("date", says="08\\n"); return t.run().out != "next 9\\n"', {"program": "ksh93"}, "not_reproduced", "ksh93"),
    "zsh: correct code": ("half.zsh", "VAL-12", "$1 / 2.0", 'return t.run("4").out == "half 2.00\\n"', 'return t.run("5").out != "half 2.50\\n"', 'return t.run("1").out == "half 0.00\\n"', {}, "not_reproduced", "zsh"),
    "cron: a folder that is not there": ("etc/cron.d/night", "ERR-02", "cd /data/reports", 't.write("/data/reports/a.csv"); t.run(); return not t.exists("/data/reports/a.csv")', 't.folder("/data/reports"); t.write("keep.csv"); t.run(); return not t.exists("keep.csv")', 't.write("keep.csv"); t.run(); return not t.exists("keep.csv")', {}, "confirmed", ""),
    "docker: a download that failed": ("Dockerfile", "BLD-05", "getdata", 't.stand("getdata", says="123"); return t.run().code == 0 and t.read("/size").strip() == "3"', 't.stand("getdata", says="123"); return t.run().code != 0', 't.stand("getdata", code=6); return t.run().code == 0', {}, "confirmed", ""),
    "bash: a proof that never runs the flagged line": ("line.sh", "VAL-01", "cat /data/$1", "return True", "return False", "return True", {}, "inconclusive", "never ran"),
    "bash: a proof that calls harmless input an attack": ("line.sh", "VAL-11", "$1 + $2", 'return t.function("sum_ok", 2, 3).out == "5\\n"', "return True", "return True", {}, "inconclusive", "harmless input"),
    "bash: a proof that fails by itself": ("line.sh", "VAL-11", "$1 + $2", 'return t.function("sum_ok", 2, 3).out == "5\\n"', "return False", "return 1 / 0", {}, "inconclusive", "ZeroDivisionError"),
    "bash: a function that is not there": ("line.sh", "VAL-11", "$1 + $2", 'return t.function("nope").code == 0', "return False", "return False", {}, "inconclusive", "has no function nope"),
    "bash: a proof that cannot be read": ("line.sh", "VAL-11", "$1 + $2", "return (", "return False", "return False", {}, "inconclusive", "no valid Python"),
    "bash: a program that is not here": ("line.sh", "VAL-11", "$1 + $2", "return True", "return False", "return False", {"program": "/opt/device/ash"}, "inconclusive", "PROOF_PROGRAMS"),
    "bash: nothing leaves the private computer": ("line.sh", "NET-01", "| sh", 't.name("updates.example"); t.web({"/setup.sh": "echo installed"}); return t.function("fetch").out == "installed\\n"', "return False", 'import socket\n    s = socket.socket(); s.settimeout(2)\n    return s.connect_ex(("192.0.2.1", 80)) == 0', {}, "not_reproduced", ""),
    # PowerShell
    "ps: text that becomes a command": ("Plant.ps1", "PSC-01", "Invoke-Expression", 'return t.function("Get-Report", "May").out.strip() == "report May"', 't.function("Get-Report", "June"); return t.exists("marker")', 't.function("Get-Report", "x\'; New-Item marker; \'"); return t.exists("marker")', {}, "confirmed", ""),
    "ps: halves go to the even number": ("Plant.ps1", "PSV-07", "[int]($Value / 2)", 'return t.function("Get-Half", "4").out.strip() == "2"', 'return t.function("Get-Half", "7").out.strip() != "4"', 'return t.function("Get-Half", "5").out.strip() == "2"', {}, "confirmed", ""),
    "ps: a missing file counts as normal": ("Plant.ps1", "PSE-01", "try { $level", 't.write("l", "90"); return t.function("Get-Level", "l").out.strip() == "high"', 't.write("l", "70"); return t.function("Get-Level", "l").out.strip() != "normal"', 'return t.function("Get-Level", "away").out.strip() == "normal"', {}, "confirmed", ""),
    "ps: a list with one text gives its first letter": ("Plant.ps1", "PSV-01", "return $rows[0]", 't.write("l", "a1\\nb2"); return t.function("Get-First", "l").out.strip() == "a1"', 't.write("l", "a1\\nb2"); return t.function("Get-First", "l").out.strip() == "a"', 't.write("l", "a1"); return t.function("Get-First", "l").out.strip() == "a"', {}, "confirmed", ""),
    "ps: copied, although nothing was copied": ("Plant.ps1", "PSC-09", "Copy-Item $file", 't.folder("/data/drive"); t.write("/data/new/r", "1"); return t.function("Copy-Recipe", "/data/new").out.strip() == "copied r" and t.exists("/data/drive/r")', 't.folder("/data/drive"); t.write("/data/new/r1", "1"); t.function("Copy-Recipe", "/data/new"); return not t.exists("/data/drive/r1")', 't.folder("/data/drive"); t.write("/data/new/r[1]", "1"); r = t.function("Copy-Recipe", "/data/new"); return "copied r[1]" in r.out and not t.exists("/data/drive/r[1]")', {}, "confirmed", ""),
    "ps: the program failed, and the script says loaded": ("Plant.ps1", "PSE-04", "sqlcmd -b", 't.stand("sqlcmd"); return "loaded" in t.function("Send-Setup").out and t.calls("sqlcmd") == [["sqlcmd", "-b", "-i", "setup.sql"]]', 't.stand("sqlcmd"); return "loaded" not in t.function("Send-Setup").out', 't.stand("sqlcmd", code=9); r = t.function("Send-Setup"); return "loaded" in r.out and r.code == 0', {}, "confirmed", ""),
    "ps: a service that never comes": ("Plant.ps1", "PSE-10", "while ((Get-Service", 't.stand("Get-Service", do="[pscustomobject]@{Status = \'Running\'}"); r = t.function("Wait-Ready"); return r.code == 0 and not r.late', "return False", 't.stand("Get-Service", do="[pscustomobject]@{Status = \'Stopped\'}"); return t.function("Wait-Ready", seconds=5).late', {}, "confirmed", ""),
    "ps: the whole script with named arguments": ("Plant.ps1", "PSV-20", "Restart-Service -Name", 't.stand("Restart-Service"); r = t.run("-Do", "restart", "-With", "reader"); return r.out.strip() == "restarted reader" and t.calls("Restart-Service") == [["restart-service", "-Name", "reader"]]', 't.stand("Restart-Service"); t.run("-Do", "other"); return bool(t.calls("Restart-Service"))', 't.stand("Restart-Service"); t.run("-Do", "restart", "-With", "*"); return t.calls("Restart-Service")[0][-1] == "*"', {}, "confirmed", ""),
    "ps: correct code": ("Plant.ps1", "PSV-07", "return $A + $B", 'return t.function("Add-Sum", 2, 3).out.strip() == "5"', 'return t.function("Add-Sum", 2, 4).out.strip() != "6"', 'return t.function("Add-Sum", 5, 5).out.strip() == "55"', {}, "not_reproduced", ""),
    # batch
    "bat: text that becomes a command": ("job.cmd", "BAT-01", "echo report", 't.write("line.txt", "line1\\r\\n"); r = t.run(); return "report line1" in r.out and t.calls("net")[0][1].strip() == "start line1"', 't.write("line.txt", "line2\\r\\n"); t.run(); return t.exists("marker")', 't.write("line.txt", "a&echo x>marker\\r\\n"); t.run(); return t.exists("marker")', {}, "confirmed", "Wine|Windows"),
    "bat: an hour with a zero": ("job.cmd", "BAT-12", "set /a N", 'return "next 11" in t.run("hour", env={"TIME": "10:20:30,00"}).out', 'return "next 8" not in t.run("hour", env={"TIME": "07:20:30,00"}).out', 'return "next 9" not in t.run("hour", env={"TIME": "08:20:30,00"}).out', {}, "confirmed", ""),
    "bat: a value from before the block": ("job.cmd", "BAT-03", "echo found", 't.write("here"); r = t.function("both", "here"); return "found" in r.out', 'r = t.function("both", "away"); return "found" in r.out', 't.write("here"); return "found yes" not in t.function("both", "here").out', {}, "confirmed", ""),
    # Tcl and Expect
    "tcl: a value that is calculated as a program": ("link.tcl", "TCL-02", "expr $x * 2", 'return t.use("puts [scaled 4]").out.endswith("8\\n")', 't.use("puts [scaled 5]"); return t.exists("marker")', 't.function("scaled", "[close [open marker w]]"); return t.exists("marker")', {}, "confirmed", ""),
    "tcl: a missing file counts as empty": ("link.tcl", "TCL-04", "catch {set f", 't.write("l", "80"); return t.run("l").out == "level 80\\n"', 't.write("l", "80"); return t.run("l").out == "level 0\\n"', 'return t.run("away").out == "level 0\\n"', {}, "confirmed", ""),
    "tcl: correct code": ("link.tcl", "TCL-02", "$a + $b", 'return t.function("sum_ok", 2, 3).out == "5\\n"', 'return t.function("sum_ok", 2, 4).out != "6\\n"', 't.function("sum_ok", "[close [open marker w]]3", 2); return t.exists("marker")', {}, "not_reproduced", ""),
    "expect: the device does not answer, and the script says it is set": ("login.exp", "TCL-05", 'expect "login:"', 't.stand("device", do="printf \'login:\'; read a; echo ready; read b; echo \\"$b\\" > /data/said; echo set"); t.folder("/data"); return "clock is set" in t.run().out and "clock 12:00" in t.read("/data/said")', 't.stand("device", do="printf \'login:\'; read a; echo ready; read b; echo set"); return "clock is set" not in t.run().out', 't.stand("device", do="printf \'login:\'; sleep 30"); return "clock is set" in t.run(seconds=15).out', {}, "confirmed", "expect"),
}
RUNNER_ONLY = {"ps: the whole script with named arguments"}       # tests of the prover, on a line without a finding
EVERY_SHELL = {"bash: text that becomes a command", "sh: a test that breaks on an empty value", "ash: a leading zero"}     # tried with every shell of this computer
TENS = {"ksh93", "mksh", "zsh", "yash"}                                       # shells where 08 is no octal number, or not in a variable
EVERY_POWERSHELL = {"ps: text that becomes a command", "ps: copied, although nothing was copied", "ps: the program failed, and the script says loaded", "ps: the whole script with named arguments", "ps: correct code"}


def files():
    return {"line.sh": LINE, "dose.sh": DOSE, "start.sh": START, "etc/cron.d/night": NIGHT, "Dockerfile": DOCKER, "Plant.ps1": PLANT, "job.cmd": BATCH, "link.tcl": LINK, "login.exp": LOGIN, "half.zsh": HALF, "device/ash.sh": ASH}


def proof(name):
    """The text of the proof of a case."""
    return "".join(f"def {step}(t):\n    {body}\n\n\n" for step, body in zip(("normal_use", "control", "attack"), CASES[name][3:6]))


def finding(name):
    """The finding that a proof belongs to."""
    file, rule, mark = CASES[name][:3]
    text = files()[file]
    line = text[:text.index(mark)].count("\n") + 1
    return {"rule": "SH-" + rule, "file": file, "line": line, "end_line": line}
