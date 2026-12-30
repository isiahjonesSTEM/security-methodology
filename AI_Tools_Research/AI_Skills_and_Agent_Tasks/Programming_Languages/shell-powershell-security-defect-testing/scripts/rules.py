#!/usr/bin/env python3
"""Every check in one table: weakness, how to prove it, how to repair it, and how serious it is by nature.

  python3 rules.py            list the checks
  python3 rules.py --write    rebuild references/checks.md and references/coding-standards.md from this table

kind: run      outside input here can take over the machine, or do something it must not do
      expose   a security control or data is weak
      rely     reliability, logic or portability
proof: T = needs a test (prove.py), I = settled by reading the line, the unit file, the build or the setting
The last column names the nearest rule of ShellCheck (SC), hadolint (DL) or PSScriptAnalyzer (PS), where there is one.
"""
import os
import re
import sys

GROUPS = {"VAL": "Values in shell scripts", "ERR": "Errors in shell scripts", "DEL": "Deleting and overwriting", "CMD": "Commands and code made from text", "PRV": "Rights", "FIL": "Files, time and running twice",
          "NET": "Network and downloads", "SEC": "Secrets", "SVC": "Services, timers and startup", "BLD": "Containers, builds and pipelines", "POR": "Shells and systems that differ", "OLD": "Legacy backlog",
          "PSV": "PowerShell: values", "PSE": "PowerShell: errors", "PSC": "PowerShell: code and commands made from text", "PSF": "PowerShell: files and objects", "PSN": "PowerShell: network and certificates",
          "PSR": "PowerShell: rights, remote sessions, endpoints and settings", "PSO": "PowerShell: versions and systems", "BAT": "Batch files", "TCL": "Tcl and Expect", "SCD": "Scripts in plants",
          "SAF": "Functional safety and control behavior", "QLT": "Quality and maintainability", "ANA": "Other analyzers"}
TABLE = r"""
VAL-01|CWE-78|run|T|Value from outside used without double quotes; spaces split it into more arguments, and * becomes file names|Pass "a b" and "*"|"$x"|SC2086
VAL-02|CWE-88|rely|T|Path or file name used without double quotes; a space in it makes two arguments|Use a folder with a space in its name|"$x"|SC2086
VAL-03|CWE-628|rely|T|$@ or $* handed on without quotes, or "$*" where each argument must stay whole|Pass two arguments, one with a space|"$@"|SC2068
VAL-04|CWE-88|rely|T|Result of a command used without quotes; blanks and line ends in it are lost, and * is replaced|Let the command return "a  b" and "*"|"$(command)"|SC2046
VAL-05|CWE-20|rely|T|Loop over the lines of ls, find or cat with for; names with spaces fall apart|Make a file "a b.txt" in the folder|for f in ./*, or find ... -exec, or while IFS= read -r|SC2044
VAL-06|CWE-457|rely|T|Variable is read and never set in this file; it counts as empty|Run it with an empty environment|Set it, take it from outside on purpose with ${x:?}, or correct its name|SC2154
VAL-07|CWE-697|rely|T|[ $x = y ] without quotes; an empty value makes a wrong test, and the script goes on as if the answer were no|Leave the value empty|[ "$x" = y ]|SC2086
VAL-08|CWE-480|rely|T|Number compared with < or > in [ ]; that writes or reads a file named like the number|Run it and look into the folder|-lt and -gt, or (( ))|SC2071
VAL-09|CWE-697|rely|T|Numbers compared as text in [[ a < b ]]; "10" is smaller than "9"|Compare 10 with 9|-lt and -gt, or (( ))|SC2071
VAL-10|CWE-697|rely|T|Text compared with -eq; the test stops with an error in [ ], and a word counts as 0 in [[ ]]|Compare a word with another word|= for texts|SC2170
VAL-11|CWE-682|rely|T|Number with a leading zero in a calculation counts as octal; 08 and 09 are errors|Run it with 08, such as the month or hour|$((10#$x)), or ${x#0}|SC2080
VAL-12|CWE-682|rely|T|Decimal numbers in $(( )) or expr; the shell knows only whole numbers|Pass 1.5|awk or bc, or whole numbers in a smaller unit|SC2079
VAL-13|CWE-682|rely|T|Division cuts the rest off before it is multiplied: 5 / 100 * 1000 is 0|Pass 5|Multiply first|SC2017
VAL-14|CWE-369|rely|T|Division by a value that can be zero or empty|Pass 0 and nothing|Check it first|
VAL-15|CWE-571|rely|T|Condition is always the same because a text without blanks stands in [ ]: [ $a=b ]|Run both cases|Blanks around the operator|SC2077
VAL-16|CWE-571|rely|T|x != a or x != b is always true|Pass a, b and c|and instead of or|SC2055
VAL-17|CWE-665|rely|T|Variable set in a pipe or in ( ) is gone after it: cmd \| while read x; do n=1; done|Print the value after the loop|while read ... done < <(cmd), or lastpipe, or a file|SC2031
VAL-18|CWE-704|rely|T|Array used like one value; only the first member is taken|Give the array two members|"${a[@]}"|SC2128
VAL-19|CWE-665|rely|T|Quotes kept inside of a text that is used as options later; they do not hold the words together|Put a name with a space into it|An array, and "${a[@]}"|SC2089
VAL-20|CWE-687|rely|T|read without -r; a backslash in the text is lost|Read C:\new|read -r|SC2162
VAL-21|CWE-20|rely|T|Value from outside used as a number in a test without a check; other text stops the test, and the script takes that for no|Pass "abc" and nothing|Accept digits only, with case or [[ =~ ^[0-9]+$ ]]|
VAL-22|CWE-233|rely|T|Script uses $1 or further arguments and never checks that they are there|Start it without arguments|${1:?usage}, or check $# first|
VAL-23|CWE-478|rely|T|case for a value from outside without a branch for the rest|Pass a word that is not in the list|*) with a message and an exit code that says so|SC2249
VAL-24|CWE-628|rely|T|$10 is $1 followed by 0|Pass ten arguments|${10}|SC1037
VAL-25|CWE-480|rely|T|$x=value at the start of a line, or blanks around =; the line does not set the variable|Run the line|x=value, without $ and blanks|SC2281
VAL-26|CWE-838|rely|T|Pattern of [[ == ]] or grep is a value without quotes or -F; the signs in it are read as a pattern|Pass "*" and "."|Quotes around it, or grep -F --|SC2053
VAL-27|CWE-665|rely|T|IFS is changed for the whole script and not set back; every later line splits words another way|Run the lines after it with a value that has a colon|IFS=... in front of read only, or set it back|
VAL-28|CWE-697|rely|T|[ -n $x ] without quotes is true when x is empty|Leave the value empty|[ -n "$x" ]|SC2070
VAL-29|CWE-1007|rely|T|Dash or quote of a text program (– — “ ” ‘ ’) in a command; the shell does not take it for - or for a quote|Run the line|- and " typed in an editor for code|SC1100
VAL-30|CWE-480|rely|T|Comma between the members of an array; it becomes a part of the member|Print each member|Blanks only: (a b c)|SC2054
VAL-31|CWE-670|rely|T|for x in "$list" runs once, with the whole list as one value|Give it two members|for x in $list, or better an array and "${list[@]}"|SC2066
VAL-32|CWE-625|rely|T|\d in a pattern of grep -E, sed or awk; they look for the letter d|Feed it a line with a number|[0-9]|
ERR-01|CWE-252|rely|I|Script that changes things does not stop when a command fails: no set -e and no check|Inspection. Read the first lines and the checks|set -eu, set -o pipefail where the shell knows it, and \|\| for what may fail|
ERR-02|CWE-390|rely|T|cd without a check; when it fails, the next commands run in the wrong folder|Take the folder away|cd "$x" \|\| exit 1|SC2164
ERR-03|CWE-252|rely|T|Exit code of a pipe is that of its last part; the failure of the first part is lost|Let the first part fail|set -o pipefail, or a file between them|
ERR-04|CWE-252|rely|T|local, export or readonly x=$(command) hides the exit code of the command|Let the command fail|Two lines: local x, then x=$(command)|SC2155
ERR-05|CWE-394|rely|T|$? is asked after another command has already changed it|Let the first command fail|Keep it at once: rc=$?|SC2319
ERR-06|CWE-390|rely|T|Failure is thrown away with \|\| true for a command whose result matters|Let the command fail|Write it down, and decide what happens then|
ERR-07|CWE-393|rely|T|Script or function reports success after a failure: exit 0 or return 0 in a branch for errors|Take the branch for errors, and look at $?|exit 1|
ERR-08|CWE-391|rely|T|set -e does nothing here: the function is called in if, &&, \|\| or !, so it goes on after an error|Let a command inside of the function fail|Check inside of the function, or call it on a line of its own|SC2310
ERR-09|CWE-754|rely|T|a && b \|\| c is no if: c runs also when b fails|Let b fail|if a; then b; else c; fi|SC2015
ERR-10|CWE-460|rely|T|Machine, service or mount stays in a changed state when the script is ended in between; there is no trap|End it in the middle|trap restore EXIT|
ERR-11|CWE-394|rely|T|exit in ( ) or behind a pipe ends only that part, and the script goes on|Take that branch|{ } in place of ( ), or check the result behind it|
ERR-12|CWE-252|rely|T|Result of mount, cp, mv, tar, dd or a transfer is not looked at, and the next line depends on it|Let the command fail|cmd \|\| { echo "..." >&2; exit 1; }|
ERR-13|CWE-835|rely|T|Loop repeats a failing command without a limit or without a pause|Let the command always fail|A number of tries, and a longer pause each time|
ERR-14|CWE-393|rely|T|exit or return with a number above 255 or below 0; 256 becomes 0, which means success|Look at $?|0 to 125|SC2242
ERR-15|CWE-754|rely|T|kill with a process number from a file or a search that is empty or belongs to another program by now|Use an old number, and none|Check that it is the right program|
ERR-16|CWE-705|rely|I|set +e switches the stop at errors off, and it stays off|Inspection. Read to the end|set -e again right after the command|
ERR-17|CWE-697|rely|T|if [ command ] or if [ $(command) ] tests a text and not the success of the command|Let the command fail|if command; then|SC2243
ERR-18|CWE-778|rely|I|Error message goes to the normal output, so a log or a caller takes it for a result|Inspection. Read the line|echo "..." >&2|
ERR-19|CWE-1322|rely|T|Job without a person starts a command that asks a question: apt without -y, rm -i, ssh with a password, read|Give no answer|-y, BatchMode=yes, or read -t|
ERR-20|CWE-754|rely|I|Program that is not part of the system is used without a check that it is there|Inspection. Compare with the systems it is meant for|command -v ... at the start|
ERR-21|CWE-1164|rely|I|The file is no valid script of its shell; the shell stops at this line|Inspection. sh -n, bash -n or the parser of PowerShell|Correct the line|SC1072
DEL-01|CWE-73|run|T|Recursive delete with a variable that can be empty; the path then begins at the top of the file system|Leave the variable empty; the proof writes the command down and does not run it|"${DIR:?}"/..., and a check of the path|SC2115
DEL-02|CWE-73|run|T|Path from outside decides what is deleted, moved or overwritten|Pass a path outside of the folder|Take the real path, and compare it with the allowed folder|
DEL-03|CWE-73|run|T|rm with a path without quotes; "/data/old logs" deletes /data/old and logs|Use a name with a space|rm -- "$x"|SC2086
DEL-04|CWE-88|run|T|Wildcard without ./ or -- in front of it; a file whose name begins with - is taken for an option|Make a file named -r|rm -- *, or ./*|SC2035
DEL-05|CWE-367|run|T|find ... -delete or -exec rm in a folder where others can write, or with -L; links lead outside|Put a link into the folder|A folder of its own, -xdev, no -L|
DEL-06|CWE-710|rely|T|-delete in front of the conditions of find; everything is deleted|Run it with the stand-in|-delete at the end|SC2146
DEL-07|CWE-732|run|I|Wide delete, or chmod and chown -R, on a folder of the system such as /etc, /usr or /var|Inspection. Read the line|Only the files that belong to the script|SC2114
DEL-08|CWE-404|rely|T|File is overwritten while it is read, such as sort f > f; it is empty then|Run it on a copy|A new file, then mv|SC2094
DEL-09|CWE-662|rely|T|Configuration or data file is written in place; a power loss leaves half a file|End it in the middle|Write a new file beside it, sync, then mv|
DEL-10|CWE-73|run|T|dd, mkfs, fdisk, parted or wipefs on a device from a variable that is not checked|Pass another device to the stand-in|Check the device: size, label, not mounted, and a question|
DEL-11|CWE-73|run|I|dd, mkfs or wipefs on a fixed device name such as /dev/sda; the names change between starts and machines|Inspection. Read the line|/dev/disk/by-id, and a check|
DEL-12|CWE-1188|rely|T|Old backup is deleted before the new one is made and proven good|Let the new backup fail|Make and check the new one first|
DEL-13|CWE-1188|rely|I|Old files are deleted by age, and nothing makes sure that enough are left when no new ones come|Inspection. Think of a month without new files|Keep a least number|
DEL-14|CWE-59|run|T|tar, unzip or cpio of a file from outside into a folder of the system; it can write outside of the folder|Unpack a file with ../ in a name|An empty folder, a check of the list, no rights of root|
DEL-15|CWE-73|run|T|rsync --delete with a source that can be empty or not mounted; the target is emptied|Use an empty source|Check for a known file in the source, --max-delete|
DEL-16|CWE-459|rely|T|mv or cp -f over the only copy of a configuration, without a backup|Run it twice|-b, or a copy with a date|
DEL-17|CWE-404|rely|T|> empties the file before the command has worked|Let the command fail|A new file, then mv when the command worked|SC2024
CMD-01|CWE-95|run|T|eval with a text that comes from outside|Pass ; and a harmless mark|An array, a case, or declare -n|SC2086
CMD-02|CWE-95|rely|T|eval where none is needed; a sign in the value is run as code|Put a quote and ; into the value|An array or ${!name}|
CMD-03|CWE-78|run|T|Value from outside inside of the text of sh -c, bash -c, su -c or ssh; it is read as code there|Pass ; and a harmless mark|sh -c '... "$1"' sh "$x", and printf %q for ssh|SC2029
CMD-04|CWE-78|run|T|Value from outside decides which program runs|Pass another program|A fixed list with case|
CMD-05|CWE-88|run|T|Value from outside can begin with - and is taken for an option|Pass --help|-- in front of it, or a check|
CMD-06|CWE-89|run|T|SQL text built from a value for sqlite3, mysql, psql, sqlcmd or isql|Pass a quote|Variables of the tool, or a check of the value|
CMD-07|CWE-94|run|T|Value placed in the program text of awk, sed, perl, python or jq|Pass a quote, / or a harmless mark|awk -v, ENVIRON, jq --arg, sys.argv|
CMD-08|CWE-78|run|T|{} inside of the text of sh -c, with find -exec or xargs; a file name is run as code|Make a file with ; in its name|sh -c '... "$@"' sh {} +|SC2156
CMD-09|CWE-88|run|T|xargs without -0 or -d; blanks and quotes in names make wrong arguments|Make a file "a b"|find -print0 \| xargs -0, or -exec ... +|SC2038
CMD-10|CWE-94|run|T|File is read with . or source, and others can write it, or its place comes from outside|Put a harmless line into it|Read name=value by hand, and check owner and rights|
CMD-11|CWE-94|run|T|Value from outside in a calculation; Bash runs a command inside of a[...]|Pass a[...] with a harmless mark|Accept digits only, before the calculation|
CMD-12|CWE-134|run|T|Value as the format of printf|Pass %s%s and \n|printf '%s\n' "$x"|SC2059
CMD-13|CWE-426|run|T|trap or alias with a text in double quotes; the value is filled in too early, and later it is code|Change the value before the trap runs, and put a quote into it|Single quotes, and "$x" inside|SC2064
CMD-14|CWE-78|run|T|Web program (CGI) uses the text of the request without a check|Send ; and a harmless mark|Accept known values only|
CMD-15|CWE-77|run|T|Text of a commit, branch, title or comment is placed in a script of a build pipeline|Use a name with a harmless mark|An environment variable, used in quotes|
CMD-16|CWE-150|rely|T|Text from outside is written with echo -e or to a log with its control signs|Pass a line end and an escape sign|printf '%q', or tr -d '[:cntrl:]'|
CMD-17|CWE-94|run|I|Script takes commands from a queue, message, file or port and runs them|Inspection. Read what it runs|Fixed commands with checked values|
PRV-01|CWE-732|expose|I|chmod 777, 666 or a+w; everybody on the machine can change the file|Inspection. Read the line|The rights that the program needs|
PRV-03|CWE-269|run|I|sudoers entry with NOPASSWD: ALL, or for a program that can start others|Inspection. Read the entry|The exact command with its arguments|
PRV-04|CWE-732|run|T|root runs or reads a script that lies in a folder where another user can write|Change the file as that user|Owner root, and not writable for others, up to the top|
PRV-05|CWE-426|run|T|PATH holds . or a folder that others can write, or a script for root sets it that way|Put a program with the same name into the folder|PATH=/usr/sbin:/usr/bin:/sbin:/bin at the start|
PRV-06|CWE-250|run|I|setuid or setgid set on a script, a shell or a copied program|Inspection. Read the line|sudo with one exact command|
PRV-07|CWE-377|run|T|Fixed name in /tmp or /var/tmp; another user can make the file or link first|Make a link with that name|mktemp, or /run/<service>|
PRV-08|CWE-276|expose|T|File with secrets is made with the usual rights before chmod; others can read it for a moment|Look at the rights right after the line|umask 077 first, or install -m 600|
PRV-10|CWE-269|run|I|sudo keeps or takes environment values: -E, env_keep with LD_PRELOAD, PATH or similar|Inspection. Read the line|sudo with a clean environment|
PRV-12|CWE-250|expose|I|Protection of the system is switched off: setenforce 0, SELINUX=disabled, AppArmor, firewall stopped|Inspection. Read the line|A rule for the one program that needs it|
PRV-13|CWE-287|expose|I|Account without a password, or root login or empty passwords allowed over SSH|Inspection. Read the line|Keys, and one account for each person|
PRV-14|CWE-732|expose|I|Mount of a stick or share without nosuid,nodev, or with umask=000|Inspection. Read the line|nosuid,nodev,noexec where it fits|
PRV-15|CWE-250|run|I|chown -R to a user of a folder that this user can change; a link leads to a file of the system|Inspection. Read who owns the folder|chown -h, and set the owner only when the folder is made|
PRV-16|CWE-269|run|I|User is added to a group that means root: docker, sudo, wheel, disk, lxd|Inspection. Read the line|Only for named people, and written down|
PRV-17|CWE-250|rely|T|sudo echo x > file; only echo gets the rights, and the file is opened without them|Run it as a usual user|echo x \| sudo tee file > /dev/null|SC2024
FIL-01|CWE-367|run|T|Lock made with a test and then a file; two copies can both pass the test|Start two copies at once|flock, or mkdir as lock|
FIL-02|CWE-362|rely|T|Job of a timer writes files or a device and has no protection against running twice|Start it twice|flock -n|
FIL-03|CWE-667|rely|T|Lock or process file stays behind after a crash, and the job never runs again|End it hard, and start it again|flock, which the system frees|
FIL-04|CWE-377|rely|T|Work file with $$ or the date in its name in a folder for all; it can be guessed, and two starts can meet|Make the file first|mktemp|
FIL-05|CWE-459|rely|I|mktemp without a later delete|Inspection. Read to the end|trap with rm of "$tmp" at EXIT|
FIL-06|CWE-20|rely|T|Loop over *.x when nothing fits; the pattern itself is taken for a file name|Use an empty folder|[ -e "$f" ] \|\| continue, or nullglob|SC2045
FIL-07|CWE-20|rely|T|Output of ls is read as data|Make a file with a line end or a space in its name|The shell pattern, find or stat|SC2012
FIL-08|CWE-1339|rely|T|Local time in the names of files or in records; an hour is missing or doubled when summer time changes|Run it with TZ on the days of the change|date -u, or date with its zone|
FIL-09|CWE-682|rely|T|Day or duration calculated with 86400 seconds or with "1 day ago"; it is wrong around the change of summer time|Run it on the days of the change|date -d "yesterday 12:00", or whole days in UTC|
FIL-10|CWE-1339|rely|T|Date or words of a program are cut out, and they depend on the language of the system|Run it with another LANG|LC_ALL=C, and %F or %Y-%m-%d|
FIL-11|CWE-400|rely|I|Log or data file grows without an end|Inspection. Read who shortens it|logrotate, or a largest size|
FIL-12|CWE-400|rely|T|Free space is not checked before a backup or a large copy, and a full disk stops the machine|Give the test a small disk|df before it, and a limit|
FIL-13|CWE-20|rely|T|Last line of a file without line end is lost with while read|Read a file whose last line has no line end|while IFS= read -r x \|\| [ -n "$x" ]|
FIL-14|CWE-20|rely|T|Command in a while read loop reads the rest of the list, such as ssh or ffmpeg; the loop ends after the first line|Use a list with three lines|ssh -n, or < /dev/null|SC2095
FIL-16|CWE-552|expose|I|Backup or work file is put where the web server or everybody can read it|Inspection. Read the path|A folder with its own rights|
FIL-17|CWE-354|rely|I|Backup is never checked: no test of the archive, no compare, no restore|Inspection. Read what comes after it|Test the file, and restore it on a spare from time to time|
FIL-18|CWE-1188|rely|T|Copy to a share or stick whose mount is not checked; the data fills the disk of the system|Run it without the mount|mountpoint -q ... \|\| exit 1|
FIL-19|CWE-662|rely|T|Database, historian or project file is copied while its program writes it|Compare after the copy|The backup command of the program, or stop it first|
FIL-21|CWE-362|rely|T|Processes in the background, and nobody waits for them before their result is used|Let one of them take longer|wait, and a file for each|
FIL-22|CWE-682|rely|T|find -mtime +1 means older than two days, and +0 older than one|Make files with 25 and 49 hours|-mmin, or the right number|
NET-01|CWE-494|run|I|Script from the network is run at once: curl ... \| sh|Inspection. Read the address|Keep the file, check its signature or hash, read it, then run it|
NET-02|CWE-295|expose|T|Certificate check is off: curl -k, wget --no-check-certificate, git sslVerify false|Answer with a certificate of its own|The certificate of the plant's own authority with --cacert|
NET-03|CWE-319|expose|I|Data or program goes over http or ftp without protection|Inspection. Read the address|https, sftp or ssh|
NET-04|CWE-322|expose|I|SSH does not check the key of the other machine: StrictHostKeyChecking=no, UserKnownHostsFile=/dev/null, blind ssh-keyscan|Inspection. Read the line|Keep the known key in known_hosts|
NET-05|CWE-494|run|I|Program is downloaded and used without a check of its hash or signature|Inspection. Read what follows|sha256sum -c with a value from the vendor, or a signature|
NET-06|CWE-1188|rely|T|curl without -f; the error page of the server is taken for the file|Answer with 404|curl -f, and check the result|
NET-07|CWE-1322|rely|T|curl, wget, ssh or nc without a time limit|Give no answer|--max-time, --timeout, ConnectTimeout|
NET-08|CWE-306|run|I|Listener without a login: nc -l, socat, python -m http.server on all addresses|Inspection. Read the address|127.0.0.1, or a service with a login|
NET-09|CWE-284|expose|I|Firewall is opened or emptied: -P INPUT ACCEPT, iptables -F, ufw disable|Inspection. Read the rule|Only the known addresses and ports|
NET-10|CWE-319|expose|I|Password in the address or in the arguments of curl, wget, mount, mysql or sshpass|Inspection. The list of processes shows it|A file with rights 600, or standard input|
NET-11|CWE-918|run|T|Address from outside is called|Pass another address|A list of allowed hosts|
NET-12|CWE-326|expose|I|Old protection forced: --sslv3, --tlsv1.0, SECLEVEL=0, ssh-rsa or diffie-hellman-group1|Inspection. Read the line|TLS 1.2 or later; put the old device behind a gateway|
NET-14|CWE-1327|expose|I|Forwarding of packets or a tunnel past the border of a zone: ip_forward=1, ssh -R, -g, -w|Inspection. Read the line|Only through the firewall of the zone, and written down|
NET-15|CWE-829|run|I|Package source without signature check: --allow-unauthenticated, --nogpgcheck, trusted=yes, --no-gpg-check|Inspection. Read the line|Signed sources with signed-by|
SEC-01|CWE-798|expose|I|Password, key or token in the script|Inspection. Replace it first|A file with rights 600, a vault, or systemd LoadCredential|
SEC-02|CWE-214|expose|I|Secret as argument of a program; everybody sees it with ps|Inspection. Look at the list of processes|Standard input, a file, or an environment value|
SEC-03|CWE-532|expose|T|Secret is written to a log or the screen, or set -x shows it|Run it and read the output|set +x around it, and leave it out of the output|
SEC-05|CWE-338|expose|T|$RANDOM or the date used for a password, token or key|Make 100 of them and compare|openssl rand, or /dev/urandom|
SEC-06|CWE-328|expose|I|md5sum or sha1sum protects a password or proves that a file is genuine|Inspection. Read the line|sha256sum and a signature; for passwords a slow function|
SEC-07|CWE-526|expose|I|Secret in the environment for all programs: /etc/environment, .bashrc, profile|Inspection. Read the line|Only for the one program that needs it|
SEC-08|CWE-326|expose|I|Weak encryption of a file: openssl enc without -pbkdf2, des, rc4, zip -P|Inspection. Read the line|gpg or age with a key, openssl with -pbkdf2 and a file|
SEC-09|CWE-260|expose|I|Private key without a passphrase is made: ssh-keygen -N ""|Inspection. Read what the key may do|Limit it with command= and from=, and keep it at 600|
SVC-01|CWE-250|expose|I|systemd service without User=; it runs as root|Inspection. Read the unit|User= and Group= of its own, or DynamicUser=yes|
SVC-02|CWE-693|expose|I|systemd service without the protections that cost nothing: NoNewPrivileges, ProtectSystem, PrivateTmp|Inspection. systemd-analyze security|Add them one by one, and test|
SVC-03|CWE-754|rely|I|Service that must always run has no Restart=, or starts again without a pause|Inspection. Read the unit|Restart=on-failure, RestartSec and StartLimit|
SVC-04|CWE-696|rely|I|Service needs the network, a mount or a database and does not wait for it|Inspection. Read After=, Wants= and Requires=|After= and Wants= of what it needs|
SVC-05|CWE-428|run|T|ExecStart with signs that only a shell knows (\|, >, &&, *); systemd gives them to the program as text|Read what systemd starts|A script, or sh -c with quotes|
SVC-06|CWE-732|run|I|Service, timer or cron job runs a file in /home, /tmp or another place that a user can write|Inspection. Read the path|/usr/local/sbin with owner root|
SVC-07|CWE-662|rely|T|Cron line with % without backslash; the rest is cut off and given to the command as input|Run the line as cron does|\%|
SVC-08|CWE-426|rely|T|Cron job uses a command or file without a full path; cron has a short PATH and starts in the home folder|Run it with the environment of cron|Full paths, or PATH= at the top|
SVC-09|CWE-778|expose|I|Output and errors of a cron job are thrown away|Inspection. Read the end of the line|A log with date, or logger|
SVC-10|CWE-1339|rely|I|Job at a time between 1 and 3 in local time; it runs twice or not at all when summer time changes|Inspection. Read the time|Another hour, or UTC|
SVC-11|CWE-362|rely|I|Job starts every minute and has no lock, so it can overtake itself|Inspection. Measure how long it runs|flock -n|
SVC-12|CWE-697|rely|I|Cron line with both day of month and day of week; it runs when either one fits|Inspection. Read the line|One of them, and a check in the script|
SVC-13|CWE-269|run|I|udev rule starts a program with values of the device that was plugged in, or mounts every stick|Inspection. Read the rule|systemd unit with fixed values, and a list of allowed devices|
SVC-14|CWE-78|run|T|Script on a USB stick or share is run by itself|Use a stick with a harmless script|Signed files only|
SVC-15|CWE-705|rely|T|Startup script waits forever when something is missing|Take the device or server away|A time limit, and go on|
SVC-16|CWE-1188|expose|I|Service without protection, or a console without login, is switched on at start: telnetd, ftpd, getty with autologin|Inspection. Read the line|Off, or a login for each person|
BLD-01|CWE-1357|rely|I|Base image without a fixed version: :latest, or no version|Inspection. Read the line|A version, and the digest for what goes to a plant|DL3007
BLD-02|CWE-250|expose|I|Container runs as root, because USER is missing|Inspection. Read the file|USER with a number of its own|DL3002
BLD-03|CWE-250|run|I|Container with --privileged, the socket of Docker, the network of the host or the whole file system|Inspection. Read the line|Only the one device or capability that it needs|
BLD-04|CWE-522|expose|I|Secret in ARG, ENV or COPY; it stays in the layers of the image|Inspection. docker history|--mount=type=secret|
BLD-05|CWE-252|rely|T|RUN with a pipe; a failure of the first part does not stop the build|Let the first part fail|SHELL with pipefail|DL4006
BLD-06|CWE-494|run|I|ADD with an address; nothing checks what comes|Inspection. Read the line|--checksum, or curl with a check|DL3020
BLD-07|CWE-754|rely|I|Shell form of CMD or ENTRYPOINT; the program does not get the signal to stop, and is ended hard|Inspection. Read the line|The form with [ ]|DL3025
BLD-08|CWE-829|run|I|Action or script of a pipeline is taken by a name that can change: @main, @v1, a branch|Inspection. Read the line|The full commit number|
BLD-09|CWE-269|run|I|Pipeline with write rights for everything, or pull_request_target that builds foreign code|Inspection. Read the rights|permissions: read, and no build of foreign code with secrets|
BLD-10|CWE-252|rely|T|Recipe of make hides failures: - or \|\| true in front of a step that matters|Let the step fail|Leave it out|
BLD-11|CWE-665|rely|T|Recipe of make expects cd or a variable to hold on the next line; every line has its own shell|Run the recipe|&& on one line, or .ONESHELL|
BLD-12|CWE-665|rely|T|$x in a recipe of make means $(x); $$x is needed|Run the recipe|$$x|
BLD-13|CWE-73|run|T|clean or install deletes with a variable of make that can be empty|Leave it empty, with the stand-in|A check, and a fixed part in the path|
POR-01|CWE-758|rely|T|Form of Bash in a script for sh: [[ ]], arrays, ==, <<<, function, source; dash and BusyBox stop there|Run it with dash and with sh of BusyBox|#!/bin/bash, or the form of sh|SC3010
POR-02|CWE-758|rely|T|echo with -n, -e or a backslash in a script for sh; each shell prints something else|Run it with bash, dash and ksh|printf|SC3037
POR-03|CWE-758|rely|I|Option that only GNU tools know: sed -i, date -d, readlink -f, grep -P, stat -c; it fails on FreeBSD, macOS or BusyBox|Inspection. Compare with the systems it is meant for|The form of POSIX, or a check of the system|
POR-04|CWE-758|rely|I|First line is missing in a script that is started, or names a place that not every system has|Inspection. Read the first line|#!/bin/sh or #!/usr/bin/env bash|SC2148
POR-05|CWE-838|rely|T|Shell script has line ends of Windows or a mark at its start; the system does not find its shell|Start it|LF only, without a mark|SC1017
POR-06|CWE-758|rely|T|Form that needs a newer Bash than the file says: declare -A, ${x,,}, mapfile (4.0), local -n (4.3), ${x@Q} (4.4), EPOCHSECONDS (5.0)|Run it with the Bash of the target|Check BASH_VERSINFO, or an older form|
POR-07|CWE-758|rely|T|Difference between shells that changes the result: arrays begin at 1 in Zsh, and words are not split there|Run it in each shell|One shell, named in the first line|
POR-08|CWE-758|rely|I|Command that is not everywhere, or was replaced: ifconfig, netstat, route, which, egrep|Inspection. Compare with the target|ip, ss, command -v, grep -E|SC2230
POR-09|CWE-758|rely|T|[a-z], sort or comm depends on the language of the system|Run it with LC_ALL=C and en_US.UTF-8|LC_ALL=C, or [[:lower:]]|SC2018
POR-10|CWE-758|rely|I|Name of a device that changes: /dev/ttyUSB0, /dev/sdb1, eth0|Inspection. Compare with the target|/dev/serial/by-id, /dev/disk/by-id, names by rule|
OLD-01|CWE-1104|run|I|Bash before the repairs of September 2014 is named, shipped or needed; it runs code from the environment (CVE-2014-6271 and its follow-ups)|Inspection. bash --version|An update, or no path from the network to it|
OLD-02|CWE-477|rely|I|Old forms: $[ ], -a and -o in [ ], expr|Inspection. Read the line|$(( )), and && between two [ ]|SC2007
OLD-03|CWE-477|expose|I|Old service or tool: telnet, rsh, rlogin, rexec, rcp, tftp|Inspection. Read the line|ssh, sftp, or a list of the devices that need it with an end date|
OLD-04|CWE-477|rely|I|C shell script; errors, redirection and quoting do not work well enough for programs|Inspection. Read the first line|A script for sh, with tests|SC1071
OLD-05|CWE-1104|expose|I|System or release without support is named or needed|Inspection. Read the version|A plan for the change|
OLD-06|CWE-477|rely|I|Startup by old means: inittab, rc.local or /etc/init.d|Inspection. Read which one the system runs|A unit|
OLD-07|CWE-477|rely|I|Python 2 or another program without support is called|Inspection. Read the line|python3, and a test|
PSV-01|CWE-704|rely|T|Result of one item is no list: .Count, [0] or += work another way than with two items|Return no, one and two items|@( ... )|
PSV-02|CWE-476|rely|T|Result can be empty, and its property or method is used|Return nothing|if ($null -ne $x)|
PSV-03|CWE-697|rely|T|$x -eq $null; with a list on the left it returns a list|Pass a list with a null in it|$null -eq $x|PSPossibleIncorrectComparisonWithNull
PSV-04|CWE-697|rely|T|List compared with -eq or -ne in if; -ne is true as soon as one member differs|Pass a list|-contains, or a loop|
PSV-05|CWE-480|rely|T|= in place of -eq, or > in place of -gt; the value is changed or a file is written|Run both cases|-eq, -gt|PSPossibleIncorrectUsageOfAssignmentOperator
PSV-06|CWE-704|rely|T|Text and number compared; the left side decides: "10" -gt 9 compares texts|Compare "10" with 9 and 9 with "10"|[int]$x -gt 9|
PSV-07|CWE-682|rely|T|[int] rounds, and halves go to the even number; [int]2.5 is 2|Convert 0.5, 1.5 and 2.5|[math]::Floor, or a rule for halves|
PSV-08|CWE-628|rely|T|Function called like in other languages: F(1, 2) passes one list|Look at the first parameter|F 1 2, or F -A 1 -B 2|
PSV-09|CWE-394|rely|T|Function returns more than its result: every value that is not taken is part of the output|Look at what comes back|$null = ..., or [void]|
PSV-10|CWE-665|rely|T|Variable is changed in a function or job and read outside of it, where it still has the old value|Print it afterwards|A result, or $script: on purpose|PSUseDeclaredVarsMoreThanAssignments
PSV-11|CWE-457|rely|T|Variable of the outside is used in a remote block, job or -Parallel without $using:|Run it|$using:x, or -ArgumentList|PSUseUsingScopeModifierInNewRunspaces
PSV-12|CWE-457|rely|T|Variable is read and never set in this file; it counts as $null|Run it with Set-StrictMode|Set it, or correct its name|
PSV-13|CWE-628|rely|T|"$x.Name" in quotes prints the object and the text .Name; "$x:" loses a part|Print the text|"$($x.Name)", "${x}:"|
PSV-14|CWE-697|rely|T|-contains used for a part of a text, or -like without *|Pass such texts|-like "*$x*", or .Contains()|
PSV-15|CWE-571|rely|T|Text "False" is true: a text is used as a truth value|Pass "False" and "0"|$x -eq 'True', or [bool]::Parse|
PSV-16|CWE-1339|rely|T|Date or decimal number read or written in the form of the country|Run it with another culture|[cultureinfo]::InvariantCulture, -Format o|
PSV-17|CWE-190|rely|T|[int] ends at 2147483647; sizes, bytes and ticks go above it|Pass 3000000000|[long]|
PSV-18|CWE-1050|rely|I|+= on a list in a loop copies the whole list each time|Inspection. Measure it with 50000 items|$x = foreach ..., or a List|
PSV-19|CWE-478|rely|T|switch for a value from outside without default|Pass a value that fits none|default|
PSV-20|CWE-233|rely|T|Parameter that decides what is deleted, stopped or written is not marked: no Mandatory, no Validate, no check|Leave it out|[Parameter(Mandatory)], [ValidateSet], [ValidateRange]|
PSV-21|CWE-628|rely|T|Default value for a parameter that is Mandatory, or [switch] with $true|Leave the parameter out|One of the two|PSAvoidDefaultValueForMandatoryParameter
PSV-22|CWE-665|rely|I|Name of an automatic variable is set: $input, $args, $matches, $error, $host, $pid, $home|Inspection. Read the line|Another name|PSAvoidAssignmentToAutomaticVariable
PSV-23|CWE-628|rely|T|[Type]::Name( ) as an argument without ( ) around it; the command gets the text of it and not the result|Print what the command receives|Command ([Type]::Name(...))|
PSE-01|CWE-391|rely|T|Cmdlet in try reports its error and goes on; catch does not see it|Let the cmdlet fail|-ErrorAction Stop, or $ErrorActionPreference = 'Stop'|
PSE-02|CWE-390|rely|T|Empty catch; the script goes on as if all were well|Let the block fail|throw, or a decision|PSAvoidUsingEmptyCatchBlock
PSE-03|CWE-390|rely|T|SilentlyContinue for the whole script or for a step that matters|Let the step fail|Stop, and catch what may fail|
PSE-04|CWE-252|rely|T|Result of a program (.exe) is not looked at; try does not see it either|Let the program fail|if ($LASTEXITCODE -ne 0) { throw }|
PSE-05|CWE-394|rely|T|$? or $LASTEXITCODE is asked too late, or after a cmdlet that does not set it|Let the first command fail|Ask at once|
PSE-06|CWE-393|rely|T|Script ends with 0 after an error; the scheduler or pipeline sees success|Let it fail, and look at the exit code|exit 1 in catch, or throw|
PSE-07|CWE-754|rely|T|Order of catch blocks: the general one comes first, and the exact one is never reached|Let that error come|The exact type first|
PSE-08|CWE-705|rely|I|$ErrorActionPreference is changed in the middle and not set back|Inspection. Read to the end|Set it back in finally|
PSE-09|CWE-404|rely|T|Session, file or database is not closed when an error comes|Let the step in the middle fail|finally|
PSE-10|CWE-835|rely|T|Loop repeats a failing step without a limit or a pause|Let the step always fail|A number of tries, and a longer pause each time|
PSE-11|CWE-1322|rely|T|Wait for a job, service or process without a time limit|Give no answer|-Timeout|
PSE-12|CWE-252|rely|I|Script that changes things works without $ErrorActionPreference = 'Stop' and without -ErrorAction or try|Inspection. Read the first lines|$ErrorActionPreference = 'Stop', Set-StrictMode|
PSC-01|CWE-95|run|T|Invoke-Expression with a text that comes from outside|Pass ; and a harmless mark|A hashtable and &, or a switch|PSAvoidUsingInvokeExpression
PSC-02|CWE-95|rely|T|Invoke-Expression where none is needed|Put a quote and ; into the value|& $command @arguments|PSAvoidUsingInvokeExpression
PSC-03|CWE-94|run|T|[scriptblock]::Create, NewScriptBlock, Add-Type or ExpandString with a value in the text|Pass a harmless mark|param() and -ArgumentList|
PSC-04|CWE-78|run|T|Value from outside in the arguments of Start-Process, cmd /c or powershell -Command|Pass & and a harmless mark|& program @arguments, with checked values|
PSC-05|CWE-89|run|T|SQL text built from a value for Invoke-Sqlcmd or a SqlCommand|Pass a quote|Parameters.Add|
PSC-06|CWE-94|run|I|Program code from the network is run at once|Inspection. Read the address|Keep the file, check its signature, then run it|
PSC-07|CWE-502|run|T|Import-Clixml, BinaryFormatter or Unblock-File for a file that others can write|Use a file with a harmless mark|JSON, or Import-PowerShellDataFile|
PSC-08|CWE-90|run|T|LDAP, WMI or XPath filter built from a value|Pass * and a quote|Escape it, or compare after reading|
PSC-09|CWE-88|run|T|Path from outside or from a list of files used with -Path; [ ] and * in it are read as a pattern|Use a file named a[1].txt|-LiteralPath|
PSC-10|CWE-506|run|I|Code that hides itself: -EncodedCommand, or text turned back into code|Inspection. Read what it holds, without running it|Find out who made it, before anything else|
PSF-01|CWE-73|run|T|Remove-Item -Recurse with a path that can be empty or comes from outside|Leave the value empty, with the stand-in|Check the full path first; -WhatIf in the test|
PSF-02|CWE-404|rely|T|File is read and written in the same pipe; it is in use or empty|Run it on a copy|( Get-Content f ) \| ..., or a new file|
PSF-03|CWE-838|rely|T|File is written without -Encoding; Windows PowerShell and PowerShell 7 write different bytes|Write a letter with two dots with both and compare the bytes|-Encoding utf8, written down for the reader|
PSF-04|CWE-1284|rely|T|ConvertTo-Json without -Depth; deeper parts become text|Pass four levels|-Depth 10|
PSF-06|CWE-377|rely|T|Fixed name in $env:TEMP or C:\Temp|Make the file first|New-TemporaryFile, or a folder with its own rights|
PSF-07|CWE-20|rely|T|Export-Csv without -NoTypeInformation in Windows PowerShell; the first line is no header|Read the first line|-NoTypeInformation|
PSF-08|CWE-1050|rely|I|Everything is read and then filtered with Where-Object: Get-ADUser -Filter *, Get-ChildItem -Recurse, Get-EventLog|Inspection. Measure time and memory|-Filter, -FilterHashtable|
PSF-09|CWE-1339|rely|T|Format-Table or Format-List in front of Export, Out-File or Where-Object; the data is gone|Look at the file|Select-Object|
PSF-10|CWE-779|rely|I|Old files are deleted by age, and nothing makes sure that enough are left|Inspection. Think of a month without new files|Keep a least number|
PSN-01|CWE-295|expose|T|Certificate check is off: -SkipCertificateCheck, a callback that is always true, TrustServerCertificate|Answer with a certificate of its own|The certificate of the plant's own authority|
PSN-02|CWE-326|expose|I|Old TLS forced: Ssl3, Tls, Tls11|Inspection. Read the line|Leave it to the system, or Tls12 and Tls13|
PSN-03|CWE-319|expose|I|http, ftp, or -AllowUnencryptedAuthentication|Inspection. Read the address|https|
PSN-04|CWE-494|run|I|Program is downloaded and started without a check|Inspection. Read what follows|Get-FileHash and Get-AuthenticodeSignature|
PSN-05|CWE-1322|rely|T|Web request without a time limit in Windows PowerShell or a job|Give no answer|-TimeoutSec|
PSN-06|CWE-1427|rely|T|Invoke-WebRequest without -UseBasicParsing; Windows PowerShell then runs the page in the old browser part, or asks a question|Run it for an account that never logged in|-UseBasicParsing|
PSN-07|CWE-322|expose|I|Key of the other machine is not checked: plink with an echo y, GiveUpSecurityAndAcceptAnySshHostKey, -AcceptKey|Inspection. Read the line|The known key|
PSN-08|CWE-284|expose|I|Firewall is off or open: Set-NetFirewallProfile -Enabled False, netsh ... off|Inspection. Read the line|Only the known addresses and ports|
PSR-01|CWE-693|expose|I|Execution policy Bypass or Unrestricted for the machine|Inspection. Read the line|AllSigned or RemoteSigned, and signed scripts. It is no security border by itself|
PSR-02|CWE-798|expose|I|Password in the script: ConvertTo-SecureString -AsPlainText with a text, or a text in -Password|Inspection. Replace it first|A managed account, SecretManagement, or Get-Credential|PSAvoidUsingConvertToSecureStringWithPlainText
PSR-03|CWE-312|expose|I|Password as [string] parameter, or a SecureString turned back into text|Inspection. Read the line|[pscredential]|PSAvoidUsingPlainTextForPassword
PSR-04|CWE-321|expose|I|Key for ConvertFrom-SecureString -Key stands in the script or beside the file|Inspection. Read the line|The protection of Windows for one account, or a certificate|
PSR-05|CWE-287|expose|I|Remote access is opened wide: TrustedHosts *, AllowUnencrypted, Basic, CredSSP|Inspection. Read the line|HTTPS or Kerberos, and named machines|
PSR-06|CWE-269|run|I|Endpoint (JEA) that lets too much through: Invoke-Expression, Start-Process, * or FullLanguage|Inspection. Read the .pssc and .psrc files|Only the needed cmdlets with ValidateSet|
PSR-07|CWE-250|expose|I|Scheduled task with the highest rights or as SYSTEM, whose script lies where a user can write|Inspection. Read the path and its rights|An account of its own, and a protected folder|
PSR-08|CWE-693|expose|I|Protection is switched off: Set-MpPreference -Disable..., an exclusion, script block logging|Inspection. Read the line|One exact exclusion, written down with an end date|
PSR-09|CWE-732|expose|I|Rights for Everyone or Users with FullControl or Modify|Inspection. Read the line|Only the account that needs it|
PSR-11|CWE-532|expose|I|Password is written to the screen, a transcript or a log|Inspection. Read what is written|Leave secrets out, and limit the rights|
PSR-12|CWE-829|run|I|Module is installed without a version|Inspection. Read the line|-RequiredVersion and a gallery of the plant|
PSR-14|CWE-1188|expose|I|DSC with a password in plain text: PSDscAllowPlainTextPassword|Inspection. Read the configuration data|A certificate for the credentials|
PSR-15|CWE-250|rely|I|Script changes services, the registry of the machine or the firewall and does not ask for the rights it needs|Inspection. Read the first lines|#Requires -RunAsAdministrator|
PSR-16|CWE-1295|rely|I|Function that deletes, stops or sets something without SupportsShouldProcess; nobody can try it with -WhatIf|Inspection. Read the function|[CmdletBinding(SupportsShouldProcess)]|PSUseShouldProcessForStateChangingFunctions
PSO-01|CWE-1104|expose|I|PowerShell 2.0 is asked for or installed; it has no logging, and current Windows left it out|Inspection. Read the line|5.1 or 7|
PSO-02|CWE-477|rely|I|Cmdlet or part that PowerShell 7 does not have: Get-WmiObject, workflow, Get-EventLog, New-WebServiceProxy, Add-PSSnapin|Inspection. Run it with 7|Get-CimInstance, Get-WinEvent, and #Requires -PSEdition|PSAvoidUsingWMICmdlet
PSO-03|CWE-758|rely|T|Form of PowerShell 7 in a script that says it is for 5.1: ?:, ??, ?., &&, -Parallel, clean|Run it with 5.1|#Requires -Version 7, or the older form|PSUseCompatibleSyntax
PSO-04|CWE-477|rely|I|curl, wget, ls, rm, cat, cp, sort and similar names; they mean another program on Linux and in newer versions|Inspection. Read the line|The full name of the cmdlet|PSAvoidUsingCmdletAliases
PSO-05|CWE-477|rely|I|PowerShell version without support is named or needed|Inspection. Read the version|A supported version|
PSO-07|CWE-838|rely|I|Letters above ASCII in a file without a mark (BOM); Windows PowerShell 5.1 reads them wrong|Inspection. Read the first bytes|UTF-8 with BOM, or only ASCII|PSUseBOMForUnicodeEncodedFile
BAT-01|CWE-78|run|T|Value from outside in a command line without quotes, or read with set /p; & and \| in it start another command|Pass a&echo with a harmless mark|"%~1", and a check with findstr|
BAT-02|CWE-73|run|T|del, rd /s or format with a variable that can be empty; the path then begins at the top of the drive|Leave it empty, with the stand-in|if not defined DIR exit /b 1, and a check of the path|
BAT-03|CWE-665|rely|T|%x% inside of ( ) is filled in before the block runs; it holds the old value|Print it inside of the block|setlocal enabledelayedexpansion, and !x!|
BAT-04|CWE-252|rely|T|Result of a command is not checked with errorlevel, and the next step depends on it|Let the command fail|if errorlevel 1 exit /b 1|
BAT-05|CWE-697|rely|T|if errorlevel 0 is true for every result that is not negative|Let the command fail|if %errorlevel% neq 0|
BAT-06|CWE-393|rely|T|File ends with exit /b 0 behind steps that can fail; the caller sees success|Let a step fail, and look at %errorlevel%|exit /b with the kept result|
BAT-07|CWE-665|rely|T|Another batch file is started without call; the rest of this file never runs|Run it|call other.cmd|
BAT-08|CWE-1339|rely|T|%date% and %time% cut by position; the form depends on the settings of the country and on the hour before 10|Run it with another region and before 10 o'clock|PowerShell Get-Date -Format|
BAT-09|CWE-88|rely|T|Path without quotes; a space or ( ) in it splits or ends the command|Use C:\Program Files (x86)|"%x%"|
BAT-10|CWE-697|rely|T|if %x%==y without quotes; an empty value is a syntax error and ends the file|Leave it empty|if "%x%"=="y"|
BAT-11|CWE-480|rely|T|set x = 1 makes a variable named "x " with the value " 1"|Print %x%|set "x=1"|
BAT-12|CWE-682|rely|T|set /a with 08 or 09 counts as octal|Pass 08|Cut the zero, or 1%x%-100|
BAT-13|CWE-705|rely|T|goto or call to a label that is not there, or code that runs into a subroutine because exit /b is missing|Run to the end|exit /b in front of the first label|
BAT-14|CWE-835|rely|T|Loop with goto without a limit or a pause|Let the condition never come|A counter, and timeout /t|
BAT-15|CWE-390|rely|T|Errors are thrown away with >nul 2>&1 for a step that matters|Let the step fail|Write it to a log, and check errorlevel|
BAT-16|CWE-256|expose|I|Password in the file: net use, net user, schtasks /rp, sqlcmd -P, psexec -p|Inspection. Replace it first|A managed account, or the Credential Manager|
BAT-17|CWE-250|run|I|Task or service with /ru SYSTEM or /rl highest runs a file that a user can change|Inspection. Read the path|A protected folder, and an account of its own|
BAT-18|CWE-427|run|T|Program is started without its path in a file that runs with high rights; the current folder is searched first|Put a program with that name into the folder|"%SystemRoot%\System32\..."|
BAT-19|CWE-693|expose|I|Protection is switched off: netsh advfirewall ... off, sc stop WinDefend, reg add ... EnableLUA 0|Inspection. Read the line|One exact exception|
BAT-20|CWE-494|run|I|Program is downloaded with certutil, bitsadmin, curl or powershell and used without a check|Inspection. Read the line|A signed package from a server of the plant|
BAT-21|CWE-477|rely|I|Command that Windows left out or will leave out: wmic, at, net send, xcacls, cacls|Inspection. Compare with the target|PowerShell, schtasks, icacls|
BAT-22|CWE-665|rely|T|Changes of set or cd reach the caller, because setlocal is missing|Look at the variables after the call|setlocal|
BAT-23|CWE-838|rely|T|for /f over lines of a file without delims=; it splits at blanks and drops lines that begin with ;|Read a file with such lines|"usebackq eol= delims="|
BAT-24|CWE-754|rely|T|pause, choice or set /p waits in a job without a person|Run it from the task scheduler|Leave it out, or /t with a default|
BAT-25|CWE-672|rely|T|taskkill /f ends a program that must save its state|Run it with a stand-in that writes a file|Ask it to end first, and wait|
BAT-26|CWE-1339|rely|T|Fixed wait until a program or service is ready|Let the program take longer|Ask for its state in a loop with a limit|
BAT-27|CWE-73|rely|T|Relative path; the file works only when it is started from its own folder, and a task starts in System32|Start it from another folder|cd /d "%~dp0", or full paths|
BAT-28|CWE-1188|rely|T|robocopy /mir or /purge with a source that is not checked empties the target; and its results 1 to 7 are no errors|Use an empty source|Check the source, and errorlevel 8|
BAT-29|CWE-150|rely|T|Delayed expansion is on, and a file name with ! loses it|Use a file named a!b.txt|Switch it on only where it is needed|
BAT-30|CWE-284|expose|I|Share or folder is opened for everybody: net share /grant:everyone,full, icacls Everyone:F|Inspection. Read the line|Named accounts|
BAT-31|CWE-457|rely|T|!x! without setlocal enabledelayedexpansion; the text !x! itself is used|Print the value|setlocal enabledelayedexpansion, or %x% outside of ( )|
BAT-32|CWE-1164|rely|T|Comment with :: inside of ( ); it is a label there and can end the file with an error|Run the block|rem|
BAT-33|CWE-1164|rely|T|) in the text of echo inside of ( ) ends the block too early|Run the block with a condition that is not true|^)|
TCL-01|CWE-95|run|T|eval, uplevel, subst or after with a text that holds a value|Pass [ and a harmless mark|{*}$list, or list|
TCL-02|CWE-95|run|T|expr, if or while without { }; the value is read twice, and [...] in it runs|Pass [ and a harmless mark|expr {$a + $b}|
TCL-03|CWE-78|run|T|exec or open "\|..." with a value; \|, > and & in it mean something|Pass \| and a harmless mark|Check the value first; a fixed program with -- in front of it|
TCL-04|CWE-390|rely|T|catch without a look at its result|Let the command fail|if {[catch {...} msg]} { ... }|
TCL-05|CWE-1322|rely|T|expect without a branch for timeout or eof; the script goes on as if the answer had come|Give no answer|timeout { exit 1 } eof { exit 1 }|
TCL-06|CWE-835|rely|T|set timeout -1; the script waits forever|Give no answer|A time in seconds|
TCL-07|CWE-798|expose|I|Password in the script: send "secret\r"|Inspection. Replace it first|A key, or a file with rights 600|
TCL-08|CWE-532|expose|I|Password is shown or logged while it is sent: log_user 1, log_file or exp_internal 1|Inspection. Read the order|log_user 0 around it|
TCL-09|CWE-319|expose|I|spawn telnet, ftp or rsh|Inspection. Read the line|ssh|
TCL-10|CWE-322|expose|I|Question about an unknown SSH key is answered with yes by itself|Inspection. Read the pattern|Keep the known key|
TCL-11|CWE-185|rely|T|Pattern of expect that also fits other text: * alone, or one sign for the prompt such as "#"|Answer with a banner that holds the sign|-re with the end of the line, -ex|
TCL-13|CWE-696|rely|T|Several send without expect between them; the device may not be ready|Answer slowly|expect in front of every send|
TCL-14|CWE-459|rely|I|Configuration of a device is changed or erased without a backup before it|Inspection. Read the order|Save it first, compare after it, and confirm later|
TCL-15|CWE-457|rely|T|Variable of the outside used in a proc without global or ::|Call the proc|global x, or a parameter|
TCL-16|CWE-697|rely|T|Texts compared with ==; "1e1" and "10" are the same number|Compare 1e1 with 10|eq and ne|
TCL-17|CWE-404|rely|T|open without close|Run it 2000 times|try ... finally, close|
TCL-18|CWE-478|rely|T|switch for a value without -- ; a value that begins with - is taken for an option|Pass a value that begins with -|switch -- $x { ... default { } }|
TCL-19|CWE-150|run|T|Value from outside is sent to a device; a line end in it starts another command there|Pass a value with \r|Accept known signs only|
TCL-20|CWE-477|rely|I|Form that Tcl 9 changed: numbers such as 010, tilde in a path, puts to a binary file with -encoding binary|Inspection. Compare with the version of the target|0o10, file home, and a test with both|
TCL-21|CWE-94|run|I|source or load from a folder that others can write|Inspection. Read auto_path|A protected folder|
SCD-01|CWE-306|run|T|Script writes to a controller, tag or register, such as with mbpoll, modpoll, mosquitto_pub, snmpset, bacwp or an OPC client|Read what it sends, with the stand-in|Only through the HMI or gateway that checks limits and writes down who did it|
SCD-02|CWE-20|run|T|Value for a controller has no check of its limits|Pass a value far outside|A smallest and largest value from the design|
SCD-03|CWE-252|rely|T|Write to a controller or device is not read back or checked|Answer with an error|Read it back, compare, and report|
SCD-04|CWE-362|run|I|Loads or changes a program or firmware of a controller, drive or RTU from a script|Inspection. Read what it loads|A person starts it at the machine, after a backup and a compare|
SCD-05|CWE-672|run|I|Stops, restarts or ends a service of the plant: HMI, historian, gateway, OPC, soft PLC|Inspection. Read which service|In a window that operations agreed to, with a check that it runs again|
SCD-06|CWE-705|run|I|Reboot, shutdown or poweroff from a script or timer, without a person or a check of what runs|Inspection. Read when it runs|Only by a person, after operations agreed|
SCD-07|CWE-367|rely|I|Clock is set in a jump: date -s, ntpdate, w32tm /resync /force, Set-Date; logs, alarms and trends get gaps|Inspection. Read when it runs|chrony or the time service, slowly, from the clock of the plant|
SCD-08|CWE-284|expose|I|Address, route, switch port or VLAN is changed from a script without a way back|Inspection. Read the line|A change with a plan and a way back|
SCD-09|CWE-1188|rely|T|Old or empty measured value is stored or sent on, because the read failed|Let the read fail|Keep the time and quality with the value, and say that it is old|
SCD-10|CWE-20|rely|T|Text of a device or tag is cut with awk or cut without a check of its form|Give a shorter line|Check the form first, and the unit|
SCD-11|CWE-664|rely|I|Register, scaling or order of bytes stands in the script without a source|Inspection. Compare with the list of registers|A table with its source and version|
SCD-12|CWE-400|rely|I|Scans a network or asks a device without a pause: nmap, masscan, fping, a loop without sleep|Inspection. Read the pause and the range|Passive ways, or the slow and small tests of the vendor|
SCD-13|CWE-284|run|I|Remote access is installed or opened: VNC, TeamViewer, AnyDesk, ngrok, RDP switched on|Inspection. Read the line|The jump host of the plant, with a person who opens it|
SCD-14|CWE-1104|run|I|Updates are installed by themselves by a timer: apt upgrade, Windows Update, docker pull and restart|Inspection. Read when it runs|After a test and the word of the vendor, in a window|
SCD-15|CWE-778|expose|I|Action on the plant leaves no record of who, what and when|Inspection. Read what is written|logger with user, reason, old and new value|
SCD-16|CWE-1188|rely|I|Backup of a controller, HMI or historian is made and its result is not checked|Inspection. Read what follows|Check size, date and compare; restore it on a spare|
SCD-17|CWE-223|rely|I|Alarm, message or watchdog depends on this script, and nobody notices when the script ends|Inspection. Read who watches it|A sign of life that another system checks|
SCD-19|CWE-798|expose|I|Default login of a device or vendor is used|Inspection. Read the line|A login of its own for each device|
SCD-20|CWE-319|expose|I|Protocol without protection is used: MQTT without TLS, OPC UA None, SNMP v1 or v2c with public|Inspection. Read the line|MQTT with TLS, OPC UA SignAndEncrypt, SNMPv3, or a protected network part|
SAF-01|CWE-1263|run|I|Script can reach a safety system: safety controller, burner management, emergency stop, F-CPU, Triconex, SIS|Inspection. Always a finding. Only the functional safety person can accept it, in writing, with an end date|No connection for writing|
SAF-02|CWE-693|run|I|Script sets, clears or keeps a bypass, override, force or inhibit|Inspection. Always a finding. Only the functional safety person can accept it, in writing, with an end date|The procedure of the plant for bypasses|
SAF-03|CWE-1263|run|I|Script resets, acknowledges or silences a trip, alarm or safety device|Inspection. Always a finding. Only the functional safety person can accept it, in writing, with an end date|A person at the machine|
SAF-04|CWE-693|run|I|Script is part of a protection: it watches a limit and stops the machine|Inspection. Read what depends on it|A safety function in a safety controller; the script only reports|
SAF-05|CWE-636|rely|T|When the read fails or gives nothing, the script takes the value for good and lets the machine run|Let the read fail|The safe state, decided by the functional safety person|
SAF-07|CWE-306|run|I|Command that starts or moves a machine is sent from the script|Inspection. Read what moves|A person who sees the machine|
SAF-08|CWE-1263|run|I|An AI, a chat or a web hook can start this script or give it values, and the script acts on the plant|Inspection. Read who can call it|A person releases every action|
QLT-01|CWE-1121|rely|I|Function or script with too many ways through it|Inspection. Count the branches|Split it, or use a language with types|
QLT-02|CWE-1080|rely|I|Script or function is very long|Inspection. Count the lines|Split it, or use a language with types|
QLT-03|CWE-561|rely|I|Code that never runs, or a function that nobody calls|Inspection. Search for the name|Remove it|SC2317
QLT-04|CWE-563|rely|I|Variable is set and never used|Inspection. Search for the name|Remove it, or use it|SC2034
QLT-05|CWE-1041|rely|I|The same lines in several places|Inspection. Compare the places|One function or one file|
QLT-06|CWE-546|rely|I|TODO, FIXME or HACK about security, safety or data in a released script|Inspection. Read the note|Do it, or make an entry in the list of open points|
QLT-07|CWE-1085|rely|I|Large blocks of code that are commented out|Inspection. Read them|Remove them; the version control keeps them|
QLT-08|CWE-1059|rely|I|Script that acts on a machine says nowhere what it does, who owns it and which version it is|Inspection. Read the first lines|Purpose, owner, version, and how to undo it|
QLT-09|CWE-1164|rely|T|Both branches do the same, or the same condition or case is asked twice|Run both cases|Correct the second one|
QLT-10|CWE-674|rely|T|Function that calls itself without an end, such as cd() { cd "$1"; }|Run it|command or builtin in front of the name|SC2264
QLT-13|CWE-1052|rely|I|Path of one person: /home/peter, C:\Users\Peter|Inspection. Read the line|A setting, or $HOME|
ANA-01|CWE-710|rely|I|Finding of another analyzer|See its rule|See its rule|
"""
RULES, KIND, PROOF, REPAIR, NEAREST, INSPECTION = {}, {}, {}, {}, {}, set()
for _row in TABLE.strip().split("\n"):
    _p = [x.replace("\0", "|") for x in _row.replace("\\|", "\0").split("|")]
    if len(_p) != 8:
        raise ValueError(f"row with {len(_p)} parts: {_row[:80]}")
    _rid = "SH-" + _p[0]
    if _rid in RULES:
        raise ValueError(f"{_rid} twice")
    RULES[_rid] = (_p[1], _p[4])
    KIND[_rid], PROOF[_rid], REPAIR[_rid] = _p[2], _p[5], _p[6]
    if _p[7]:
        NEAREST[_rid] = _p[7]
    if _p[3] == "I":
        INSPECTION.add(_rid)


def standards():
    out = ["# Checks and other analyzers", "", "Which rule of ShellCheck (`SC`, for shell scripts), hadolint (`DL`, for Dockerfiles) or PSScriptAnalyzer (`PS`, for PowerShell) covers the same topic as each check. Use it to plan a review, to turn on the matching rule, or to explain a finding to a team that uses these tools.", "",
           "It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule, and the rule finds cases that the check does not.", "",
           "| Check | Defect | Nearest rule |", "|---|---|---|"]
    out += [f"| {k} | {RULES[k][1].replace('|', '&#124;').replace('<', '&lt;')} | {v} |" for k, v in NEAREST.items()]
    out += ["", f"{len(NEAREST)} of {len(RULES)} checks have a close match. The others are about plants, batch files, Tcl, services, rights or age, or have no match that we know of. Names can differ between versions of a tool.", "",
            "This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`."]
    return "\n".join(out) + "\n"


def page():
    def esc(x):
        return x.replace("|", "\\|").replace("<", "&lt;")
    out = ["# Checks", "", f"The {len(RULES)} checks the tools make by themselves. For each one: what is wrong, what to observe in a test, and in which direction to repair it. "
           "\"Inspection\" means the line, the unit file, the build or the setting settles the question and no test is needed.", "",
           "This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.", ""]
    for g, title in GROUPS.items():
        rows = [r for r in RULES if r.split("-")[1] == g]
        out += [f"## {title}", "", "| Check | Defect | How to prove it | Repair direction |", "|---|---|---|---|"]
        out += [f"| {r} | {esc(RULES[r][1])} ({RULES[r][0]}) | {esc(PROOF[r])} | {esc(REPAIR[r])} |" for r in rows]
        out.append("")
    return "\n".join(out)


if __name__ == "__main__":
    if "--write" in sys.argv:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "references", "checks.md")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(page())
        with open(os.path.join(os.path.dirname(path), "coding-standards.md"), "w", encoding="utf-8") as fh:
            fh.write(standards())
    else:
        for r, v in RULES.items():
            print(f"{r}  {v[0]:<9} {KIND[r]:<7} {v[1]}")
    print(f"{len(RULES)} checks, {len(INSPECTION)} settled by reading, {len(RULES) - len(INSPECTION)} need a test")
assert not [g for g in {r.split("-")[1] for r in RULES} if g not in GROUPS] and re
