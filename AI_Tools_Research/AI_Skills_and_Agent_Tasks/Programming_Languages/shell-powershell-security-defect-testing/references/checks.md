# Checks

The 362 checks the tools make by themselves. For each one: what is wrong, what to observe in a test, and in which direction to repair it. "Inspection" means the line, the unit file, the build or the setting settles the question and no test is needed.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.

## Values in shell scripts

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-VAL-01 | Value from outside used without double quotes; spaces split it into more arguments, and * becomes file names (CWE-78) | Pass "a b" and "*" | "$x" |
| SH-VAL-02 | Path or file name used without double quotes; a space in it makes two arguments (CWE-88) | Use a folder with a space in its name | "$x" |
| SH-VAL-03 | $@ or $* handed on without quotes, or "$*" where each argument must stay whole (CWE-628) | Pass two arguments, one with a space | "$@" |
| SH-VAL-04 | Result of a command used without quotes; blanks and line ends in it are lost, and * is replaced (CWE-88) | Let the command return "a  b" and "*" | "$(command)" |
| SH-VAL-05 | Loop over the lines of ls, find or cat with for; names with spaces fall apart (CWE-20) | Make a file "a b.txt" in the folder | for f in ./*, or find ... -exec, or while IFS= read -r |
| SH-VAL-06 | Variable is read and never set in this file; it counts as empty (CWE-457) | Run it with an empty environment | Set it, take it from outside on purpose with ${x:?}, or correct its name |
| SH-VAL-07 | [ $x = y ] without quotes; an empty value makes a wrong test, and the script goes on as if the answer were no (CWE-697) | Leave the value empty | [ "$x" = y ] |
| SH-VAL-08 | Number compared with &lt; or > in [ ]; that writes or reads a file named like the number (CWE-480) | Run it and look into the folder | -lt and -gt, or (( )) |
| SH-VAL-09 | Numbers compared as text in [[ a &lt; b ]]; "10" is smaller than "9" (CWE-697) | Compare 10 with 9 | -lt and -gt, or (( )) |
| SH-VAL-10 | Text compared with -eq; the test stops with an error in [ ], and a word counts as 0 in [[ ]] (CWE-697) | Compare a word with another word | = for texts |
| SH-VAL-11 | Number with a leading zero in a calculation counts as octal; 08 and 09 are errors (CWE-682) | Run it with 08, such as the month or hour | $((10#$x)), or ${x#0} |
| SH-VAL-12 | Decimal numbers in $(( )) or expr; the shell knows only whole numbers (CWE-682) | Pass 1.5 | awk or bc, or whole numbers in a smaller unit |
| SH-VAL-13 | Division cuts the rest off before it is multiplied: 5 / 100 * 1000 is 0 (CWE-682) | Pass 5 | Multiply first |
| SH-VAL-14 | Division by a value that can be zero or empty (CWE-369) | Pass 0 and nothing | Check it first |
| SH-VAL-15 | Condition is always the same because a text without blanks stands in [ ]: [ $a=b ] (CWE-571) | Run both cases | Blanks around the operator |
| SH-VAL-16 | x != a or x != b is always true (CWE-571) | Pass a, b and c | and instead of or |
| SH-VAL-17 | Variable set in a pipe or in ( ) is gone after it: cmd \| while read x; do n=1; done (CWE-665) | Print the value after the loop | while read ... done &lt; &lt;(cmd), or lastpipe, or a file |
| SH-VAL-18 | Array used like one value; only the first member is taken (CWE-704) | Give the array two members | "${a[@]}" |
| SH-VAL-19 | Quotes kept inside of a text that is used as options later; they do not hold the words together (CWE-665) | Put a name with a space into it | An array, and "${a[@]}" |
| SH-VAL-20 | read without -r; a backslash in the text is lost (CWE-687) | Read C:\new | read -r |
| SH-VAL-21 | Value from outside used as a number in a test without a check; other text stops the test, and the script takes that for no (CWE-20) | Pass "abc" and nothing | Accept digits only, with case or [[ =~ ^[0-9]+$ ]] |
| SH-VAL-22 | Script uses $1 or further arguments and never checks that they are there (CWE-233) | Start it without arguments | ${1:?usage}, or check $# first |
| SH-VAL-23 | case for a value from outside without a branch for the rest (CWE-478) | Pass a word that is not in the list | *) with a message and an exit code that says so |
| SH-VAL-24 | $10 is $1 followed by 0 (CWE-628) | Pass ten arguments | ${10} |
| SH-VAL-25 | $x=value at the start of a line, or blanks around =; the line does not set the variable (CWE-480) | Run the line | x=value, without $ and blanks |
| SH-VAL-26 | Pattern of [[ == ]] or grep is a value without quotes or -F; the signs in it are read as a pattern (CWE-838) | Pass "*" and "." | Quotes around it, or grep -F -- |
| SH-VAL-27 | IFS is changed for the whole script and not set back; every later line splits words another way (CWE-665) | Run the lines after it with a value that has a colon | IFS=... in front of read only, or set it back |
| SH-VAL-28 | [ -n $x ] without quotes is true when x is empty (CWE-697) | Leave the value empty | [ -n "$x" ] |
| SH-VAL-29 | Dash or quote of a text program (– — “ ” ‘ ’) in a command; the shell does not take it for - or for a quote (CWE-1007) | Run the line | - and " typed in an editor for code |
| SH-VAL-30 | Comma between the members of an array; it becomes a part of the member (CWE-480) | Print each member | Blanks only: (a b c) |
| SH-VAL-31 | for x in "$list" runs once, with the whole list as one value (CWE-670) | Give it two members | for x in $list, or better an array and "${list[@]}" |
| SH-VAL-32 | \d in a pattern of grep -E, sed or awk; they look for the letter d (CWE-625) | Feed it a line with a number | [0-9] |

## Errors in shell scripts

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-ERR-01 | Script that changes things does not stop when a command fails: no set -e and no check (CWE-252) | Inspection. Read the first lines and the checks | set -eu, set -o pipefail where the shell knows it, and \|\| for what may fail |
| SH-ERR-02 | cd without a check; when it fails, the next commands run in the wrong folder (CWE-390) | Take the folder away | cd "$x" \|\| exit 1 |
| SH-ERR-03 | Exit code of a pipe is that of its last part; the failure of the first part is lost (CWE-252) | Let the first part fail | set -o pipefail, or a file between them |
| SH-ERR-04 | local, export or readonly x=$(command) hides the exit code of the command (CWE-252) | Let the command fail | Two lines: local x, then x=$(command) |
| SH-ERR-05 | $? is asked after another command has already changed it (CWE-394) | Let the first command fail | Keep it at once: rc=$? |
| SH-ERR-06 | Failure is thrown away with \|\| true for a command whose result matters (CWE-390) | Let the command fail | Write it down, and decide what happens then |
| SH-ERR-07 | Script or function reports success after a failure: exit 0 or return 0 in a branch for errors (CWE-393) | Take the branch for errors, and look at $? | exit 1 |
| SH-ERR-08 | set -e does nothing here: the function is called in if, &&, \|\| or !, so it goes on after an error (CWE-391) | Let a command inside of the function fail | Check inside of the function, or call it on a line of its own |
| SH-ERR-09 | a && b \|\| c is no if: c runs also when b fails (CWE-754) | Let b fail | if a; then b; else c; fi |
| SH-ERR-10 | Machine, service or mount stays in a changed state when the script is ended in between; there is no trap (CWE-460) | End it in the middle | trap restore EXIT |
| SH-ERR-11 | exit in ( ) or behind a pipe ends only that part, and the script goes on (CWE-394) | Take that branch | { } in place of ( ), or check the result behind it |
| SH-ERR-12 | Result of mount, cp, mv, tar, dd or a transfer is not looked at, and the next line depends on it (CWE-252) | Let the command fail | cmd \|\| { echo "..." >&2; exit 1; } |
| SH-ERR-13 | Loop repeats a failing command without a limit or without a pause (CWE-835) | Let the command always fail | A number of tries, and a longer pause each time |
| SH-ERR-14 | exit or return with a number above 255 or below 0; 256 becomes 0, which means success (CWE-393) | Look at $? | 0 to 125 |
| SH-ERR-15 | kill with a process number from a file or a search that is empty or belongs to another program by now (CWE-754) | Use an old number, and none | Check that it is the right program |
| SH-ERR-16 | set +e switches the stop at errors off, and it stays off (CWE-705) | Inspection. Read to the end | set -e again right after the command |
| SH-ERR-17 | if [ command ] or if [ $(command) ] tests a text and not the success of the command (CWE-697) | Let the command fail | if command; then |
| SH-ERR-18 | Error message goes to the normal output, so a log or a caller takes it for a result (CWE-778) | Inspection. Read the line | echo "..." >&2 |
| SH-ERR-19 | Job without a person starts a command that asks a question: apt without -y, rm -i, ssh with a password, read (CWE-1322) | Give no answer | -y, BatchMode=yes, or read -t |
| SH-ERR-20 | Program that is not part of the system is used without a check that it is there (CWE-754) | Inspection. Compare with the systems it is meant for | command -v ... at the start |
| SH-ERR-21 | The file is no valid script of its shell; the shell stops at this line (CWE-1164) | Inspection. sh -n, bash -n or the parser of PowerShell | Correct the line |

## Deleting and overwriting

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-DEL-01 | Recursive delete with a variable that can be empty; the path then begins at the top of the file system (CWE-73) | Leave the variable empty; the proof writes the command down and does not run it | "${DIR:?}"/..., and a check of the path |
| SH-DEL-02 | Path from outside decides what is deleted, moved or overwritten (CWE-73) | Pass a path outside of the folder | Take the real path, and compare it with the allowed folder |
| SH-DEL-03 | rm with a path without quotes; "/data/old logs" deletes /data/old and logs (CWE-73) | Use a name with a space | rm -- "$x" |
| SH-DEL-04 | Wildcard without ./ or -- in front of it; a file whose name begins with - is taken for an option (CWE-88) | Make a file named -r | rm -- *, or ./* |
| SH-DEL-05 | find ... -delete or -exec rm in a folder where others can write, or with -L; links lead outside (CWE-367) | Put a link into the folder | A folder of its own, -xdev, no -L |
| SH-DEL-06 | -delete in front of the conditions of find; everything is deleted (CWE-710) | Run it with the stand-in | -delete at the end |
| SH-DEL-07 | Wide delete, or chmod and chown -R, on a folder of the system such as /etc, /usr or /var (CWE-732) | Inspection. Read the line | Only the files that belong to the script |
| SH-DEL-08 | File is overwritten while it is read, such as sort f > f; it is empty then (CWE-404) | Run it on a copy | A new file, then mv |
| SH-DEL-09 | Configuration or data file is written in place; a power loss leaves half a file (CWE-662) | End it in the middle | Write a new file beside it, sync, then mv |
| SH-DEL-10 | dd, mkfs, fdisk, parted or wipefs on a device from a variable that is not checked (CWE-73) | Pass another device to the stand-in | Check the device: size, label, not mounted, and a question |
| SH-DEL-11 | dd, mkfs or wipefs on a fixed device name such as /dev/sda; the names change between starts and machines (CWE-73) | Inspection. Read the line | /dev/disk/by-id, and a check |
| SH-DEL-12 | Old backup is deleted before the new one is made and proven good (CWE-1188) | Let the new backup fail | Make and check the new one first |
| SH-DEL-13 | Old files are deleted by age, and nothing makes sure that enough are left when no new ones come (CWE-1188) | Inspection. Think of a month without new files | Keep a least number |
| SH-DEL-14 | tar, unzip or cpio of a file from outside into a folder of the system; it can write outside of the folder (CWE-59) | Unpack a file with ../ in a name | An empty folder, a check of the list, no rights of root |
| SH-DEL-15 | rsync --delete with a source that can be empty or not mounted; the target is emptied (CWE-73) | Use an empty source | Check for a known file in the source, --max-delete |
| SH-DEL-16 | mv or cp -f over the only copy of a configuration, without a backup (CWE-459) | Run it twice | -b, or a copy with a date |
| SH-DEL-17 | > empties the file before the command has worked (CWE-404) | Let the command fail | A new file, then mv when the command worked |

## Commands and code made from text

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-CMD-01 | eval with a text that comes from outside (CWE-95) | Pass ; and a harmless mark | An array, a case, or declare -n |
| SH-CMD-02 | eval where none is needed; a sign in the value is run as code (CWE-95) | Put a quote and ; into the value | An array or ${!name} |
| SH-CMD-03 | Value from outside inside of the text of sh -c, bash -c, su -c or ssh; it is read as code there (CWE-78) | Pass ; and a harmless mark | sh -c '... "$1"' sh "$x", and printf %q for ssh |
| SH-CMD-04 | Value from outside decides which program runs (CWE-78) | Pass another program | A fixed list with case |
| SH-CMD-05 | Value from outside can begin with - and is taken for an option (CWE-88) | Pass --help | -- in front of it, or a check |
| SH-CMD-06 | SQL text built from a value for sqlite3, mysql, psql, sqlcmd or isql (CWE-89) | Pass a quote | Variables of the tool, or a check of the value |
| SH-CMD-07 | Value placed in the program text of awk, sed, perl, python or jq (CWE-94) | Pass a quote, / or a harmless mark | awk -v, ENVIRON, jq --arg, sys.argv |
| SH-CMD-08 | {} inside of the text of sh -c, with find -exec or xargs; a file name is run as code (CWE-78) | Make a file with ; in its name | sh -c '... "$@"' sh {} + |
| SH-CMD-09 | xargs without -0 or -d; blanks and quotes in names make wrong arguments (CWE-88) | Make a file "a b" | find -print0 \| xargs -0, or -exec ... + |
| SH-CMD-10 | File is read with . or source, and others can write it, or its place comes from outside (CWE-94) | Put a harmless line into it | Read name=value by hand, and check owner and rights |
| SH-CMD-11 | Value from outside in a calculation; Bash runs a command inside of a[...] (CWE-94) | Pass a[...] with a harmless mark | Accept digits only, before the calculation |
| SH-CMD-12 | Value as the format of printf (CWE-134) | Pass %s%s and \n | printf '%s\n' "$x" |
| SH-CMD-13 | trap or alias with a text in double quotes; the value is filled in too early, and later it is code (CWE-426) | Change the value before the trap runs, and put a quote into it | Single quotes, and "$x" inside |
| SH-CMD-14 | Web program (CGI) uses the text of the request without a check (CWE-78) | Send ; and a harmless mark | Accept known values only |
| SH-CMD-15 | Text of a commit, branch, title or comment is placed in a script of a build pipeline (CWE-77) | Use a name with a harmless mark | An environment variable, used in quotes |
| SH-CMD-16 | Text from outside is written with echo -e or to a log with its control signs (CWE-150) | Pass a line end and an escape sign | printf '%q', or tr -d '[:cntrl:]' |
| SH-CMD-17 | Script takes commands from a queue, message, file or port and runs them (CWE-94) | Inspection. Read what it runs | Fixed commands with checked values |

## Rights

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-PRV-01 | chmod 777, 666 or a+w; everybody on the machine can change the file (CWE-732) | Inspection. Read the line | The rights that the program needs |
| SH-PRV-03 | sudoers entry with NOPASSWD: ALL, or for a program that can start others (CWE-269) | Inspection. Read the entry | The exact command with its arguments |
| SH-PRV-04 | root runs or reads a script that lies in a folder where another user can write (CWE-732) | Change the file as that user | Owner root, and not writable for others, up to the top |
| SH-PRV-05 | PATH holds . or a folder that others can write, or a script for root sets it that way (CWE-426) | Put a program with the same name into the folder | PATH=/usr/sbin:/usr/bin:/sbin:/bin at the start |
| SH-PRV-06 | setuid or setgid set on a script, a shell or a copied program (CWE-250) | Inspection. Read the line | sudo with one exact command |
| SH-PRV-07 | Fixed name in /tmp or /var/tmp; another user can make the file or link first (CWE-377) | Make a link with that name | mktemp, or /run/&lt;service> |
| SH-PRV-08 | File with secrets is made with the usual rights before chmod; others can read it for a moment (CWE-276) | Look at the rights right after the line | umask 077 first, or install -m 600 |
| SH-PRV-10 | sudo keeps or takes environment values: -E, env_keep with LD_PRELOAD, PATH or similar (CWE-269) | Inspection. Read the line | sudo with a clean environment |
| SH-PRV-12 | Protection of the system is switched off: setenforce 0, SELINUX=disabled, AppArmor, firewall stopped (CWE-250) | Inspection. Read the line | A rule for the one program that needs it |
| SH-PRV-13 | Account without a password, or root login or empty passwords allowed over SSH (CWE-287) | Inspection. Read the line | Keys, and one account for each person |
| SH-PRV-14 | Mount of a stick or share without nosuid,nodev, or with umask=000 (CWE-732) | Inspection. Read the line | nosuid,nodev,noexec where it fits |
| SH-PRV-15 | chown -R to a user of a folder that this user can change; a link leads to a file of the system (CWE-250) | Inspection. Read who owns the folder | chown -h, and set the owner only when the folder is made |
| SH-PRV-16 | User is added to a group that means root: docker, sudo, wheel, disk, lxd (CWE-269) | Inspection. Read the line | Only for named people, and written down |
| SH-PRV-17 | sudo echo x > file; only echo gets the rights, and the file is opened without them (CWE-250) | Run it as a usual user | echo x \| sudo tee file > /dev/null |

## Files, time and running twice

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-FIL-01 | Lock made with a test and then a file; two copies can both pass the test (CWE-367) | Start two copies at once | flock, or mkdir as lock |
| SH-FIL-02 | Job of a timer writes files or a device and has no protection against running twice (CWE-362) | Start it twice | flock -n |
| SH-FIL-03 | Lock or process file stays behind after a crash, and the job never runs again (CWE-667) | End it hard, and start it again | flock, which the system frees |
| SH-FIL-04 | Work file with $$ or the date in its name in a folder for all; it can be guessed, and two starts can meet (CWE-377) | Make the file first | mktemp |
| SH-FIL-05 | mktemp without a later delete (CWE-459) | Inspection. Read to the end | trap with rm of "$tmp" at EXIT |
| SH-FIL-06 | Loop over *.x when nothing fits; the pattern itself is taken for a file name (CWE-20) | Use an empty folder | [ -e "$f" ] \|\| continue, or nullglob |
| SH-FIL-07 | Output of ls is read as data (CWE-20) | Make a file with a line end or a space in its name | The shell pattern, find or stat |
| SH-FIL-08 | Local time in the names of files or in records; an hour is missing or doubled when summer time changes (CWE-1339) | Run it with TZ on the days of the change | date -u, or date with its zone |
| SH-FIL-09 | Day or duration calculated with 86400 seconds or with "1 day ago"; it is wrong around the change of summer time (CWE-682) | Run it on the days of the change | date -d "yesterday 12:00", or whole days in UTC |
| SH-FIL-10 | Date or words of a program are cut out, and they depend on the language of the system (CWE-1339) | Run it with another LANG | LC_ALL=C, and %F or %Y-%m-%d |
| SH-FIL-11 | Log or data file grows without an end (CWE-400) | Inspection. Read who shortens it | logrotate, or a largest size |
| SH-FIL-12 | Free space is not checked before a backup or a large copy, and a full disk stops the machine (CWE-400) | Give the test a small disk | df before it, and a limit |
| SH-FIL-13 | Last line of a file without line end is lost with while read (CWE-20) | Read a file whose last line has no line end | while IFS= read -r x \|\| [ -n "$x" ] |
| SH-FIL-14 | Command in a while read loop reads the rest of the list, such as ssh or ffmpeg; the loop ends after the first line (CWE-20) | Use a list with three lines | ssh -n, or &lt; /dev/null |
| SH-FIL-16 | Backup or work file is put where the web server or everybody can read it (CWE-552) | Inspection. Read the path | A folder with its own rights |
| SH-FIL-17 | Backup is never checked: no test of the archive, no compare, no restore (CWE-354) | Inspection. Read what comes after it | Test the file, and restore it on a spare from time to time |
| SH-FIL-18 | Copy to a share or stick whose mount is not checked; the data fills the disk of the system (CWE-1188) | Run it without the mount | mountpoint -q ... \|\| exit 1 |
| SH-FIL-19 | Database, historian or project file is copied while its program writes it (CWE-662) | Compare after the copy | The backup command of the program, or stop it first |
| SH-FIL-21 | Processes in the background, and nobody waits for them before their result is used (CWE-362) | Let one of them take longer | wait, and a file for each |
| SH-FIL-22 | find -mtime +1 means older than two days, and +0 older than one (CWE-682) | Make files with 25 and 49 hours | -mmin, or the right number |

## Network and downloads

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-NET-01 | Script from the network is run at once: curl ... \| sh (CWE-494) | Inspection. Read the address | Keep the file, check its signature or hash, read it, then run it |
| SH-NET-02 | Certificate check is off: curl -k, wget --no-check-certificate, git sslVerify false (CWE-295) | Answer with a certificate of its own | The certificate of the plant's own authority with --cacert |
| SH-NET-03 | Data or program goes over http or ftp without protection (CWE-319) | Inspection. Read the address | https, sftp or ssh |
| SH-NET-04 | SSH does not check the key of the other machine: StrictHostKeyChecking=no, UserKnownHostsFile=/dev/null, blind ssh-keyscan (CWE-322) | Inspection. Read the line | Keep the known key in known_hosts |
| SH-NET-05 | Program is downloaded and used without a check of its hash or signature (CWE-494) | Inspection. Read what follows | sha256sum -c with a value from the vendor, or a signature |
| SH-NET-06 | curl without -f; the error page of the server is taken for the file (CWE-1188) | Answer with 404 | curl -f, and check the result |
| SH-NET-07 | curl, wget, ssh or nc without a time limit (CWE-1322) | Give no answer | --max-time, --timeout, ConnectTimeout |
| SH-NET-08 | Listener without a login: nc -l, socat, python -m http.server on all addresses (CWE-306) | Inspection. Read the address | 127.0.0.1, or a service with a login |
| SH-NET-09 | Firewall is opened or emptied: -P INPUT ACCEPT, iptables -F, ufw disable (CWE-284) | Inspection. Read the rule | Only the known addresses and ports |
| SH-NET-10 | Password in the address or in the arguments of curl, wget, mount, mysql or sshpass (CWE-319) | Inspection. The list of processes shows it | A file with rights 600, or standard input |
| SH-NET-11 | Address from outside is called (CWE-918) | Pass another address | A list of allowed hosts |
| SH-NET-12 | Old protection forced: --sslv3, --tlsv1.0, SECLEVEL=0, ssh-rsa or diffie-hellman-group1 (CWE-326) | Inspection. Read the line | TLS 1.2 or later; put the old device behind a gateway |
| SH-NET-14 | Forwarding of packets or a tunnel past the border of a zone: ip_forward=1, ssh -R, -g, -w (CWE-1327) | Inspection. Read the line | Only through the firewall of the zone, and written down |
| SH-NET-15 | Package source without signature check: --allow-unauthenticated, --nogpgcheck, trusted=yes, --no-gpg-check (CWE-829) | Inspection. Read the line | Signed sources with signed-by |

## Secrets

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-SEC-01 | Password, key or token in the script (CWE-798) | Inspection. Replace it first | A file with rights 600, a vault, or systemd LoadCredential |
| SH-SEC-02 | Secret as argument of a program; everybody sees it with ps (CWE-214) | Inspection. Look at the list of processes | Standard input, a file, or an environment value |
| SH-SEC-03 | Secret is written to a log or the screen, or set -x shows it (CWE-532) | Run it and read the output | set +x around it, and leave it out of the output |
| SH-SEC-05 | $RANDOM or the date used for a password, token or key (CWE-338) | Make 100 of them and compare | openssl rand, or /dev/urandom |
| SH-SEC-06 | md5sum or sha1sum protects a password or proves that a file is genuine (CWE-328) | Inspection. Read the line | sha256sum and a signature; for passwords a slow function |
| SH-SEC-07 | Secret in the environment for all programs: /etc/environment, .bashrc, profile (CWE-526) | Inspection. Read the line | Only for the one program that needs it |
| SH-SEC-08 | Weak encryption of a file: openssl enc without -pbkdf2, des, rc4, zip -P (CWE-326) | Inspection. Read the line | gpg or age with a key, openssl with -pbkdf2 and a file |
| SH-SEC-09 | Private key without a passphrase is made: ssh-keygen -N "" (CWE-260) | Inspection. Read what the key may do | Limit it with command= and from=, and keep it at 600 |

## Services, timers and startup

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-SVC-01 | systemd service without User=; it runs as root (CWE-250) | Inspection. Read the unit | User= and Group= of its own, or DynamicUser=yes |
| SH-SVC-02 | systemd service without the protections that cost nothing: NoNewPrivileges, ProtectSystem, PrivateTmp (CWE-693) | Inspection. systemd-analyze security | Add them one by one, and test |
| SH-SVC-03 | Service that must always run has no Restart=, or starts again without a pause (CWE-754) | Inspection. Read the unit | Restart=on-failure, RestartSec and StartLimit |
| SH-SVC-04 | Service needs the network, a mount or a database and does not wait for it (CWE-696) | Inspection. Read After=, Wants= and Requires= | After= and Wants= of what it needs |
| SH-SVC-05 | ExecStart with signs that only a shell knows (\|, >, &&, *); systemd gives them to the program as text (CWE-428) | Read what systemd starts | A script, or sh -c with quotes |
| SH-SVC-06 | Service, timer or cron job runs a file in /home, /tmp or another place that a user can write (CWE-732) | Inspection. Read the path | /usr/local/sbin with owner root |
| SH-SVC-07 | Cron line with % without backslash; the rest is cut off and given to the command as input (CWE-662) | Run the line as cron does | \% |
| SH-SVC-08 | Cron job uses a command or file without a full path; cron has a short PATH and starts in the home folder (CWE-426) | Run it with the environment of cron | Full paths, or PATH= at the top |
| SH-SVC-09 | Output and errors of a cron job are thrown away (CWE-778) | Inspection. Read the end of the line | A log with date, or logger |
| SH-SVC-10 | Job at a time between 1 and 3 in local time; it runs twice or not at all when summer time changes (CWE-1339) | Inspection. Read the time | Another hour, or UTC |
| SH-SVC-11 | Job starts every minute and has no lock, so it can overtake itself (CWE-362) | Inspection. Measure how long it runs | flock -n |
| SH-SVC-12 | Cron line with both day of month and day of week; it runs when either one fits (CWE-697) | Inspection. Read the line | One of them, and a check in the script |
| SH-SVC-13 | udev rule starts a program with values of the device that was plugged in, or mounts every stick (CWE-269) | Inspection. Read the rule | systemd unit with fixed values, and a list of allowed devices |
| SH-SVC-14 | Script on a USB stick or share is run by itself (CWE-78) | Use a stick with a harmless script | Signed files only |
| SH-SVC-15 | Startup script waits forever when something is missing (CWE-705) | Take the device or server away | A time limit, and go on |
| SH-SVC-16 | Service without protection, or a console without login, is switched on at start: telnetd, ftpd, getty with autologin (CWE-1188) | Inspection. Read the line | Off, or a login for each person |

## Containers, builds and pipelines

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-BLD-01 | Base image without a fixed version: :latest, or no version (CWE-1357) | Inspection. Read the line | A version, and the digest for what goes to a plant |
| SH-BLD-02 | Container runs as root, because USER is missing (CWE-250) | Inspection. Read the file | USER with a number of its own |
| SH-BLD-03 | Container with --privileged, the socket of Docker, the network of the host or the whole file system (CWE-250) | Inspection. Read the line | Only the one device or capability that it needs |
| SH-BLD-04 | Secret in ARG, ENV or COPY; it stays in the layers of the image (CWE-522) | Inspection. docker history | --mount=type=secret |
| SH-BLD-05 | RUN with a pipe; a failure of the first part does not stop the build (CWE-252) | Let the first part fail | SHELL with pipefail |
| SH-BLD-06 | ADD with an address; nothing checks what comes (CWE-494) | Inspection. Read the line | --checksum, or curl with a check |
| SH-BLD-07 | Shell form of CMD or ENTRYPOINT; the program does not get the signal to stop, and is ended hard (CWE-754) | Inspection. Read the line | The form with [ ] |
| SH-BLD-08 | Action or script of a pipeline is taken by a name that can change: @main, @v1, a branch (CWE-829) | Inspection. Read the line | The full commit number |
| SH-BLD-09 | Pipeline with write rights for everything, or pull_request_target that builds foreign code (CWE-269) | Inspection. Read the rights | permissions: read, and no build of foreign code with secrets |
| SH-BLD-10 | Recipe of make hides failures: - or \|\| true in front of a step that matters (CWE-252) | Let the step fail | Leave it out |
| SH-BLD-11 | Recipe of make expects cd or a variable to hold on the next line; every line has its own shell (CWE-665) | Run the recipe | && on one line, or .ONESHELL |
| SH-BLD-12 | $x in a recipe of make means $(x); $$x is needed (CWE-665) | Run the recipe | $$x |
| SH-BLD-13 | clean or install deletes with a variable of make that can be empty (CWE-73) | Leave it empty, with the stand-in | A check, and a fixed part in the path |

## Shells and systems that differ

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-POR-01 | Form of Bash in a script for sh: [[ ]], arrays, ==, &lt;&lt;&lt;, function, source; dash and BusyBox stop there (CWE-758) | Run it with dash and with sh of BusyBox | #!/bin/bash, or the form of sh |
| SH-POR-02 | echo with -n, -e or a backslash in a script for sh; each shell prints something else (CWE-758) | Run it with bash, dash and ksh | printf |
| SH-POR-03 | Option that only GNU tools know: sed -i, date -d, readlink -f, grep -P, stat -c; it fails on FreeBSD, macOS or BusyBox (CWE-758) | Inspection. Compare with the systems it is meant for | The form of POSIX, or a check of the system |
| SH-POR-04 | First line is missing in a script that is started, or names a place that not every system has (CWE-758) | Inspection. Read the first line | #!/bin/sh or #!/usr/bin/env bash |
| SH-POR-05 | Shell script has line ends of Windows or a mark at its start; the system does not find its shell (CWE-838) | Start it | LF only, without a mark |
| SH-POR-06 | Form that needs a newer Bash than the file says: declare -A, ${x,,}, mapfile (4.0), local -n (4.3), ${x@Q} (4.4), EPOCHSECONDS (5.0) (CWE-758) | Run it with the Bash of the target | Check BASH_VERSINFO, or an older form |
| SH-POR-07 | Difference between shells that changes the result: arrays begin at 1 in Zsh, and words are not split there (CWE-758) | Run it in each shell | One shell, named in the first line |
| SH-POR-08 | Command that is not everywhere, or was replaced: ifconfig, netstat, route, which, egrep (CWE-758) | Inspection. Compare with the target | ip, ss, command -v, grep -E |
| SH-POR-09 | [a-z], sort or comm depends on the language of the system (CWE-758) | Run it with LC_ALL=C and en_US.UTF-8 | LC_ALL=C, or [[:lower:]] |
| SH-POR-10 | Name of a device that changes: /dev/ttyUSB0, /dev/sdb1, eth0 (CWE-758) | Inspection. Compare with the target | /dev/serial/by-id, /dev/disk/by-id, names by rule |

## Legacy backlog

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-OLD-01 | Bash before the repairs of September 2014 is named, shipped or needed; it runs code from the environment (CVE-2014-6271 and its follow-ups) (CWE-1104) | Inspection. bash --version | An update, or no path from the network to it |
| SH-OLD-02 | Old forms: $[ ], -a and -o in [ ], expr (CWE-477) | Inspection. Read the line | $(( )), and && between two [ ] |
| SH-OLD-03 | Old service or tool: telnet, rsh, rlogin, rexec, rcp, tftp (CWE-477) | Inspection. Read the line | ssh, sftp, or a list of the devices that need it with an end date |
| SH-OLD-04 | C shell script; errors, redirection and quoting do not work well enough for programs (CWE-477) | Inspection. Read the first line | A script for sh, with tests |
| SH-OLD-05 | System or release without support is named or needed (CWE-1104) | Inspection. Read the version | A plan for the change |
| SH-OLD-06 | Startup by old means: inittab, rc.local or /etc/init.d (CWE-477) | Inspection. Read which one the system runs | A unit |
| SH-OLD-07 | Python 2 or another program without support is called (CWE-477) | Inspection. Read the line | python3, and a test |

## PowerShell: values

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-PSV-01 | Result of one item is no list: .Count, [0] or += work another way than with two items (CWE-704) | Return no, one and two items | @( ... ) |
| SH-PSV-02 | Result can be empty, and its property or method is used (CWE-476) | Return nothing | if ($null -ne $x) |
| SH-PSV-03 | $x -eq $null; with a list on the left it returns a list (CWE-697) | Pass a list with a null in it | $null -eq $x |
| SH-PSV-04 | List compared with -eq or -ne in if; -ne is true as soon as one member differs (CWE-697) | Pass a list | -contains, or a loop |
| SH-PSV-05 | = in place of -eq, or > in place of -gt; the value is changed or a file is written (CWE-480) | Run both cases | -eq, -gt |
| SH-PSV-06 | Text and number compared; the left side decides: "10" -gt 9 compares texts (CWE-704) | Compare "10" with 9 and 9 with "10" | [int]$x -gt 9 |
| SH-PSV-07 | [int] rounds, and halves go to the even number; [int]2.5 is 2 (CWE-682) | Convert 0.5, 1.5 and 2.5 | [math]::Floor, or a rule for halves |
| SH-PSV-08 | Function called like in other languages: F(1, 2) passes one list (CWE-628) | Look at the first parameter | F 1 2, or F -A 1 -B 2 |
| SH-PSV-09 | Function returns more than its result: every value that is not taken is part of the output (CWE-394) | Look at what comes back | $null = ..., or [void] |
| SH-PSV-10 | Variable is changed in a function or job and read outside of it, where it still has the old value (CWE-665) | Print it afterwards | A result, or $script: on purpose |
| SH-PSV-11 | Variable of the outside is used in a remote block, job or -Parallel without $using: (CWE-457) | Run it | $using:x, or -ArgumentList |
| SH-PSV-12 | Variable is read and never set in this file; it counts as $null (CWE-457) | Run it with Set-StrictMode | Set it, or correct its name |
| SH-PSV-13 | "$x.Name" in quotes prints the object and the text .Name; "$x:" loses a part (CWE-628) | Print the text | "$($x.Name)", "${x}:" |
| SH-PSV-14 | -contains used for a part of a text, or -like without * (CWE-697) | Pass such texts | -like "*$x*", or .Contains() |
| SH-PSV-15 | Text "False" is true: a text is used as a truth value (CWE-571) | Pass "False" and "0" | $x -eq 'True', or [bool]::Parse |
| SH-PSV-16 | Date or decimal number read or written in the form of the country (CWE-1339) | Run it with another culture | [cultureinfo]::InvariantCulture, -Format o |
| SH-PSV-17 | [int] ends at 2147483647; sizes, bytes and ticks go above it (CWE-190) | Pass 3000000000 | [long] |
| SH-PSV-18 | += on a list in a loop copies the whole list each time (CWE-1050) | Inspection. Measure it with 50000 items | $x = foreach ..., or a List |
| SH-PSV-19 | switch for a value from outside without default (CWE-478) | Pass a value that fits none | default |
| SH-PSV-20 | Parameter that decides what is deleted, stopped or written is not marked: no Mandatory, no Validate, no check (CWE-233) | Leave it out | [Parameter(Mandatory)], [ValidateSet], [ValidateRange] |
| SH-PSV-21 | Default value for a parameter that is Mandatory, or [switch] with $true (CWE-628) | Leave the parameter out | One of the two |
| SH-PSV-22 | Name of an automatic variable is set: $input, $args, $matches, $error, $host, $pid, $home (CWE-665) | Inspection. Read the line | Another name |
| SH-PSV-23 | [Type]::Name( ) as an argument without ( ) around it; the command gets the text of it and not the result (CWE-628) | Print what the command receives | Command ([Type]::Name(...)) |

## PowerShell: errors

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-PSE-01 | Cmdlet in try reports its error and goes on; catch does not see it (CWE-391) | Let the cmdlet fail | -ErrorAction Stop, or $ErrorActionPreference = 'Stop' |
| SH-PSE-02 | Empty catch; the script goes on as if all were well (CWE-390) | Let the block fail | throw, or a decision |
| SH-PSE-03 | SilentlyContinue for the whole script or for a step that matters (CWE-390) | Let the step fail | Stop, and catch what may fail |
| SH-PSE-04 | Result of a program (.exe) is not looked at; try does not see it either (CWE-252) | Let the program fail | if ($LASTEXITCODE -ne 0) { throw } |
| SH-PSE-05 | $? or $LASTEXITCODE is asked too late, or after a cmdlet that does not set it (CWE-394) | Let the first command fail | Ask at once |
| SH-PSE-06 | Script ends with 0 after an error; the scheduler or pipeline sees success (CWE-393) | Let it fail, and look at the exit code | exit 1 in catch, or throw |
| SH-PSE-07 | Order of catch blocks: the general one comes first, and the exact one is never reached (CWE-754) | Let that error come | The exact type first |
| SH-PSE-08 | $ErrorActionPreference is changed in the middle and not set back (CWE-705) | Inspection. Read to the end | Set it back in finally |
| SH-PSE-09 | Session, file or database is not closed when an error comes (CWE-404) | Let the step in the middle fail | finally |
| SH-PSE-10 | Loop repeats a failing step without a limit or a pause (CWE-835) | Let the step always fail | A number of tries, and a longer pause each time |
| SH-PSE-11 | Wait for a job, service or process without a time limit (CWE-1322) | Give no answer | -Timeout |
| SH-PSE-12 | Script that changes things works without $ErrorActionPreference = 'Stop' and without -ErrorAction or try (CWE-252) | Inspection. Read the first lines | $ErrorActionPreference = 'Stop', Set-StrictMode |

## PowerShell: code and commands made from text

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-PSC-01 | Invoke-Expression with a text that comes from outside (CWE-95) | Pass ; and a harmless mark | A hashtable and &, or a switch |
| SH-PSC-02 | Invoke-Expression where none is needed (CWE-95) | Put a quote and ; into the value | & $command @arguments |
| SH-PSC-03 | [scriptblock]::Create, NewScriptBlock, Add-Type or ExpandString with a value in the text (CWE-94) | Pass a harmless mark | param() and -ArgumentList |
| SH-PSC-04 | Value from outside in the arguments of Start-Process, cmd /c or powershell -Command (CWE-78) | Pass & and a harmless mark | & program @arguments, with checked values |
| SH-PSC-05 | SQL text built from a value for Invoke-Sqlcmd or a SqlCommand (CWE-89) | Pass a quote | Parameters.Add |
| SH-PSC-06 | Program code from the network is run at once (CWE-94) | Inspection. Read the address | Keep the file, check its signature, then run it |
| SH-PSC-07 | Import-Clixml, BinaryFormatter or Unblock-File for a file that others can write (CWE-502) | Use a file with a harmless mark | JSON, or Import-PowerShellDataFile |
| SH-PSC-08 | LDAP, WMI or XPath filter built from a value (CWE-90) | Pass * and a quote | Escape it, or compare after reading |
| SH-PSC-09 | Path from outside or from a list of files used with -Path; [ ] and * in it are read as a pattern (CWE-88) | Use a file named a[1].txt | -LiteralPath |
| SH-PSC-10 | Code that hides itself: -EncodedCommand, or text turned back into code (CWE-506) | Inspection. Read what it holds, without running it | Find out who made it, before anything else |

## PowerShell: files and objects

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-PSF-01 | Remove-Item -Recurse with a path that can be empty or comes from outside (CWE-73) | Leave the value empty, with the stand-in | Check the full path first; -WhatIf in the test |
| SH-PSF-02 | File is read and written in the same pipe; it is in use or empty (CWE-404) | Run it on a copy | ( Get-Content f ) \| ..., or a new file |
| SH-PSF-03 | File is written without -Encoding; Windows PowerShell and PowerShell 7 write different bytes (CWE-838) | Write a letter with two dots with both and compare the bytes | -Encoding utf8, written down for the reader |
| SH-PSF-04 | ConvertTo-Json without -Depth; deeper parts become text (CWE-1284) | Pass four levels | -Depth 10 |
| SH-PSF-06 | Fixed name in $env:TEMP or C:\Temp (CWE-377) | Make the file first | New-TemporaryFile, or a folder with its own rights |
| SH-PSF-07 | Export-Csv without -NoTypeInformation in Windows PowerShell; the first line is no header (CWE-20) | Read the first line | -NoTypeInformation |
| SH-PSF-08 | Everything is read and then filtered with Where-Object: Get-ADUser -Filter *, Get-ChildItem -Recurse, Get-EventLog (CWE-1050) | Inspection. Measure time and memory | -Filter, -FilterHashtable |
| SH-PSF-09 | Format-Table or Format-List in front of Export, Out-File or Where-Object; the data is gone (CWE-1339) | Look at the file | Select-Object |
| SH-PSF-10 | Old files are deleted by age, and nothing makes sure that enough are left (CWE-779) | Inspection. Think of a month without new files | Keep a least number |

## PowerShell: network and certificates

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-PSN-01 | Certificate check is off: -SkipCertificateCheck, a callback that is always true, TrustServerCertificate (CWE-295) | Answer with a certificate of its own | The certificate of the plant's own authority |
| SH-PSN-02 | Old TLS forced: Ssl3, Tls, Tls11 (CWE-326) | Inspection. Read the line | Leave it to the system, or Tls12 and Tls13 |
| SH-PSN-03 | http, ftp, or -AllowUnencryptedAuthentication (CWE-319) | Inspection. Read the address | https |
| SH-PSN-04 | Program is downloaded and started without a check (CWE-494) | Inspection. Read what follows | Get-FileHash and Get-AuthenticodeSignature |
| SH-PSN-05 | Web request without a time limit in Windows PowerShell or a job (CWE-1322) | Give no answer | -TimeoutSec |
| SH-PSN-06 | Invoke-WebRequest without -UseBasicParsing; Windows PowerShell then runs the page in the old browser part, or asks a question (CWE-1427) | Run it for an account that never logged in | -UseBasicParsing |
| SH-PSN-07 | Key of the other machine is not checked: plink with an echo y, GiveUpSecurityAndAcceptAnySshHostKey, -AcceptKey (CWE-322) | Inspection. Read the line | The known key |
| SH-PSN-08 | Firewall is off or open: Set-NetFirewallProfile -Enabled False, netsh ... off (CWE-284) | Inspection. Read the line | Only the known addresses and ports |

## PowerShell: rights, remote sessions, endpoints and settings

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-PSR-01 | Execution policy Bypass or Unrestricted for the machine (CWE-693) | Inspection. Read the line | AllSigned or RemoteSigned, and signed scripts. It is no security border by itself |
| SH-PSR-02 | Password in the script: ConvertTo-SecureString -AsPlainText with a text, or a text in -Password (CWE-798) | Inspection. Replace it first | A managed account, SecretManagement, or Get-Credential |
| SH-PSR-03 | Password as [string] parameter, or a SecureString turned back into text (CWE-312) | Inspection. Read the line | [pscredential] |
| SH-PSR-04 | Key for ConvertFrom-SecureString -Key stands in the script or beside the file (CWE-321) | Inspection. Read the line | The protection of Windows for one account, or a certificate |
| SH-PSR-05 | Remote access is opened wide: TrustedHosts *, AllowUnencrypted, Basic, CredSSP (CWE-287) | Inspection. Read the line | HTTPS or Kerberos, and named machines |
| SH-PSR-06 | Endpoint (JEA) that lets too much through: Invoke-Expression, Start-Process, * or FullLanguage (CWE-269) | Inspection. Read the .pssc and .psrc files | Only the needed cmdlets with ValidateSet |
| SH-PSR-07 | Scheduled task with the highest rights or as SYSTEM, whose script lies where a user can write (CWE-250) | Inspection. Read the path and its rights | An account of its own, and a protected folder |
| SH-PSR-08 | Protection is switched off: Set-MpPreference -Disable..., an exclusion, script block logging (CWE-693) | Inspection. Read the line | One exact exclusion, written down with an end date |
| SH-PSR-09 | Rights for Everyone or Users with FullControl or Modify (CWE-732) | Inspection. Read the line | Only the account that needs it |
| SH-PSR-11 | Password is written to the screen, a transcript or a log (CWE-532) | Inspection. Read what is written | Leave secrets out, and limit the rights |
| SH-PSR-12 | Module is installed without a version (CWE-829) | Inspection. Read the line | -RequiredVersion and a gallery of the plant |
| SH-PSR-14 | DSC with a password in plain text: PSDscAllowPlainTextPassword (CWE-1188) | Inspection. Read the configuration data | A certificate for the credentials |
| SH-PSR-15 | Script changes services, the registry of the machine or the firewall and does not ask for the rights it needs (CWE-250) | Inspection. Read the first lines | #Requires -RunAsAdministrator |
| SH-PSR-16 | Function that deletes, stops or sets something without SupportsShouldProcess; nobody can try it with -WhatIf (CWE-1295) | Inspection. Read the function | [CmdletBinding(SupportsShouldProcess)] |

## PowerShell: versions and systems

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-PSO-01 | PowerShell 2.0 is asked for or installed; it has no logging, and current Windows left it out (CWE-1104) | Inspection. Read the line | 5.1 or 7 |
| SH-PSO-02 | Cmdlet or part that PowerShell 7 does not have: Get-WmiObject, workflow, Get-EventLog, New-WebServiceProxy, Add-PSSnapin (CWE-477) | Inspection. Run it with 7 | Get-CimInstance, Get-WinEvent, and #Requires -PSEdition |
| SH-PSO-03 | Form of PowerShell 7 in a script that says it is for 5.1: ?:, ??, ?., &&, -Parallel, clean (CWE-758) | Run it with 5.1 | #Requires -Version 7, or the older form |
| SH-PSO-04 | curl, wget, ls, rm, cat, cp, sort and similar names; they mean another program on Linux and in newer versions (CWE-477) | Inspection. Read the line | The full name of the cmdlet |
| SH-PSO-05 | PowerShell version without support is named or needed (CWE-477) | Inspection. Read the version | A supported version |
| SH-PSO-07 | Letters above ASCII in a file without a mark (BOM); Windows PowerShell 5.1 reads them wrong (CWE-838) | Inspection. Read the first bytes | UTF-8 with BOM, or only ASCII |

## Batch files

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-BAT-01 | Value from outside in a command line without quotes, or read with set /p; & and \| in it start another command (CWE-78) | Pass a&echo with a harmless mark | "%~1", and a check with findstr |
| SH-BAT-02 | del, rd /s or format with a variable that can be empty; the path then begins at the top of the drive (CWE-73) | Leave it empty, with the stand-in | if not defined DIR exit /b 1, and a check of the path |
| SH-BAT-03 | %x% inside of ( ) is filled in before the block runs; it holds the old value (CWE-665) | Print it inside of the block | setlocal enabledelayedexpansion, and !x! |
| SH-BAT-04 | Result of a command is not checked with errorlevel, and the next step depends on it (CWE-252) | Let the command fail | if errorlevel 1 exit /b 1 |
| SH-BAT-05 | if errorlevel 0 is true for every result that is not negative (CWE-697) | Let the command fail | if %errorlevel% neq 0 |
| SH-BAT-06 | File ends with exit /b 0 behind steps that can fail; the caller sees success (CWE-393) | Let a step fail, and look at %errorlevel% | exit /b with the kept result |
| SH-BAT-07 | Another batch file is started without call; the rest of this file never runs (CWE-665) | Run it | call other.cmd |
| SH-BAT-08 | %date% and %time% cut by position; the form depends on the settings of the country and on the hour before 10 (CWE-1339) | Run it with another region and before 10 o'clock | PowerShell Get-Date -Format |
| SH-BAT-09 | Path without quotes; a space or ( ) in it splits or ends the command (CWE-88) | Use C:\Program Files (x86) | "%x%" |
| SH-BAT-10 | if %x%==y without quotes; an empty value is a syntax error and ends the file (CWE-697) | Leave it empty | if "%x%"=="y" |
| SH-BAT-11 | set x = 1 makes a variable named "x " with the value " 1" (CWE-480) | Print %x% | set "x=1" |
| SH-BAT-12 | set /a with 08 or 09 counts as octal (CWE-682) | Pass 08 | Cut the zero, or 1%x%-100 |
| SH-BAT-13 | goto or call to a label that is not there, or code that runs into a subroutine because exit /b is missing (CWE-705) | Run to the end | exit /b in front of the first label |
| SH-BAT-14 | Loop with goto without a limit or a pause (CWE-835) | Let the condition never come | A counter, and timeout /t |
| SH-BAT-15 | Errors are thrown away with >nul 2>&1 for a step that matters (CWE-390) | Let the step fail | Write it to a log, and check errorlevel |
| SH-BAT-16 | Password in the file: net use, net user, schtasks /rp, sqlcmd -P, psexec -p (CWE-256) | Inspection. Replace it first | A managed account, or the Credential Manager |
| SH-BAT-17 | Task or service with /ru SYSTEM or /rl highest runs a file that a user can change (CWE-250) | Inspection. Read the path | A protected folder, and an account of its own |
| SH-BAT-18 | Program is started without its path in a file that runs with high rights; the current folder is searched first (CWE-427) | Put a program with that name into the folder | "%SystemRoot%\System32\..." |
| SH-BAT-19 | Protection is switched off: netsh advfirewall ... off, sc stop WinDefend, reg add ... EnableLUA 0 (CWE-693) | Inspection. Read the line | One exact exception |
| SH-BAT-20 | Program is downloaded with certutil, bitsadmin, curl or powershell and used without a check (CWE-494) | Inspection. Read the line | A signed package from a server of the plant |
| SH-BAT-21 | Command that Windows left out or will leave out: wmic, at, net send, xcacls, cacls (CWE-477) | Inspection. Compare with the target | PowerShell, schtasks, icacls |
| SH-BAT-22 | Changes of set or cd reach the caller, because setlocal is missing (CWE-665) | Look at the variables after the call | setlocal |
| SH-BAT-23 | for /f over lines of a file without delims=; it splits at blanks and drops lines that begin with ; (CWE-838) | Read a file with such lines | "usebackq eol= delims=" |
| SH-BAT-24 | pause, choice or set /p waits in a job without a person (CWE-754) | Run it from the task scheduler | Leave it out, or /t with a default |
| SH-BAT-25 | taskkill /f ends a program that must save its state (CWE-672) | Run it with a stand-in that writes a file | Ask it to end first, and wait |
| SH-BAT-26 | Fixed wait until a program or service is ready (CWE-1339) | Let the program take longer | Ask for its state in a loop with a limit |
| SH-BAT-27 | Relative path; the file works only when it is started from its own folder, and a task starts in System32 (CWE-73) | Start it from another folder | cd /d "%~dp0", or full paths |
| SH-BAT-28 | robocopy /mir or /purge with a source that is not checked empties the target; and its results 1 to 7 are no errors (CWE-1188) | Use an empty source | Check the source, and errorlevel 8 |
| SH-BAT-29 | Delayed expansion is on, and a file name with ! loses it (CWE-150) | Use a file named a!b.txt | Switch it on only where it is needed |
| SH-BAT-30 | Share or folder is opened for everybody: net share /grant:everyone,full, icacls Everyone:F (CWE-284) | Inspection. Read the line | Named accounts |
| SH-BAT-31 | !x! without setlocal enabledelayedexpansion; the text !x! itself is used (CWE-457) | Print the value | setlocal enabledelayedexpansion, or %x% outside of ( ) |
| SH-BAT-32 | Comment with :: inside of ( ); it is a label there and can end the file with an error (CWE-1164) | Run the block | rem |
| SH-BAT-33 | ) in the text of echo inside of ( ) ends the block too early (CWE-1164) | Run the block with a condition that is not true | ^) |

## Tcl and Expect

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-TCL-01 | eval, uplevel, subst or after with a text that holds a value (CWE-95) | Pass [ and a harmless mark | {*}$list, or list |
| SH-TCL-02 | expr, if or while without { }; the value is read twice, and [...] in it runs (CWE-95) | Pass [ and a harmless mark | expr {$a + $b} |
| SH-TCL-03 | exec or open "\|..." with a value; \|, > and & in it mean something (CWE-78) | Pass \| and a harmless mark | Check the value first; a fixed program with -- in front of it |
| SH-TCL-04 | catch without a look at its result (CWE-390) | Let the command fail | if {[catch {...} msg]} { ... } |
| SH-TCL-05 | expect without a branch for timeout or eof; the script goes on as if the answer had come (CWE-1322) | Give no answer | timeout { exit 1 } eof { exit 1 } |
| SH-TCL-06 | set timeout -1; the script waits forever (CWE-835) | Give no answer | A time in seconds |
| SH-TCL-07 | Password in the script: send "secret\r" (CWE-798) | Inspection. Replace it first | A key, or a file with rights 600 |
| SH-TCL-08 | Password is shown or logged while it is sent: log_user 1, log_file or exp_internal 1 (CWE-532) | Inspection. Read the order | log_user 0 around it |
| SH-TCL-09 | spawn telnet, ftp or rsh (CWE-319) | Inspection. Read the line | ssh |
| SH-TCL-10 | Question about an unknown SSH key is answered with yes by itself (CWE-322) | Inspection. Read the pattern | Keep the known key |
| SH-TCL-11 | Pattern of expect that also fits other text: * alone, or one sign for the prompt such as "#" (CWE-185) | Answer with a banner that holds the sign | -re with the end of the line, -ex |
| SH-TCL-13 | Several send without expect between them; the device may not be ready (CWE-696) | Answer slowly | expect in front of every send |
| SH-TCL-14 | Configuration of a device is changed or erased without a backup before it (CWE-459) | Inspection. Read the order | Save it first, compare after it, and confirm later |
| SH-TCL-15 | Variable of the outside used in a proc without global or :: (CWE-457) | Call the proc | global x, or a parameter |
| SH-TCL-16 | Texts compared with ==; "1e1" and "10" are the same number (CWE-697) | Compare 1e1 with 10 | eq and ne |
| SH-TCL-17 | open without close (CWE-404) | Run it 2000 times | try ... finally, close |
| SH-TCL-18 | switch for a value without -- ; a value that begins with - is taken for an option (CWE-478) | Pass a value that begins with - | switch -- $x { ... default { } } |
| SH-TCL-19 | Value from outside is sent to a device; a line end in it starts another command there (CWE-150) | Pass a value with \r | Accept known signs only |
| SH-TCL-20 | Form that Tcl 9 changed: numbers such as 010, tilde in a path, puts to a binary file with -encoding binary (CWE-477) | Inspection. Compare with the version of the target | 0o10, file home, and a test with both |
| SH-TCL-21 | source or load from a folder that others can write (CWE-94) | Inspection. Read auto_path | A protected folder |

## Scripts in plants

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-SCD-01 | Script writes to a controller, tag or register, such as with mbpoll, modpoll, mosquitto_pub, snmpset, bacwp or an OPC client (CWE-306) | Read what it sends, with the stand-in | Only through the HMI or gateway that checks limits and writes down who did it |
| SH-SCD-02 | Value for a controller has no check of its limits (CWE-20) | Pass a value far outside | A smallest and largest value from the design |
| SH-SCD-03 | Write to a controller or device is not read back or checked (CWE-252) | Answer with an error | Read it back, compare, and report |
| SH-SCD-04 | Loads or changes a program or firmware of a controller, drive or RTU from a script (CWE-362) | Inspection. Read what it loads | A person starts it at the machine, after a backup and a compare |
| SH-SCD-05 | Stops, restarts or ends a service of the plant: HMI, historian, gateway, OPC, soft PLC (CWE-672) | Inspection. Read which service | In a window that operations agreed to, with a check that it runs again |
| SH-SCD-06 | Reboot, shutdown or poweroff from a script or timer, without a person or a check of what runs (CWE-705) | Inspection. Read when it runs | Only by a person, after operations agreed |
| SH-SCD-07 | Clock is set in a jump: date -s, ntpdate, w32tm /resync /force, Set-Date; logs, alarms and trends get gaps (CWE-367) | Inspection. Read when it runs | chrony or the time service, slowly, from the clock of the plant |
| SH-SCD-08 | Address, route, switch port or VLAN is changed from a script without a way back (CWE-284) | Inspection. Read the line | A change with a plan and a way back |
| SH-SCD-09 | Old or empty measured value is stored or sent on, because the read failed (CWE-1188) | Let the read fail | Keep the time and quality with the value, and say that it is old |
| SH-SCD-10 | Text of a device or tag is cut with awk or cut without a check of its form (CWE-20) | Give a shorter line | Check the form first, and the unit |
| SH-SCD-11 | Register, scaling or order of bytes stands in the script without a source (CWE-664) | Inspection. Compare with the list of registers | A table with its source and version |
| SH-SCD-12 | Scans a network or asks a device without a pause: nmap, masscan, fping, a loop without sleep (CWE-400) | Inspection. Read the pause and the range | Passive ways, or the slow and small tests of the vendor |
| SH-SCD-13 | Remote access is installed or opened: VNC, TeamViewer, AnyDesk, ngrok, RDP switched on (CWE-284) | Inspection. Read the line | The jump host of the plant, with a person who opens it |
| SH-SCD-14 | Updates are installed by themselves by a timer: apt upgrade, Windows Update, docker pull and restart (CWE-1104) | Inspection. Read when it runs | After a test and the word of the vendor, in a window |
| SH-SCD-15 | Action on the plant leaves no record of who, what and when (CWE-778) | Inspection. Read what is written | logger with user, reason, old and new value |
| SH-SCD-16 | Backup of a controller, HMI or historian is made and its result is not checked (CWE-1188) | Inspection. Read what follows | Check size, date and compare; restore it on a spare |
| SH-SCD-17 | Alarm, message or watchdog depends on this script, and nobody notices when the script ends (CWE-223) | Inspection. Read who watches it | A sign of life that another system checks |
| SH-SCD-19 | Default login of a device or vendor is used (CWE-798) | Inspection. Read the line | A login of its own for each device |
| SH-SCD-20 | Protocol without protection is used: MQTT without TLS, OPC UA None, SNMP v1 or v2c with public (CWE-319) | Inspection. Read the line | MQTT with TLS, OPC UA SignAndEncrypt, SNMPv3, or a protected network part |

## Functional safety and control behavior

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-SAF-01 | Script can reach a safety system: safety controller, burner management, emergency stop, F-CPU, Triconex, SIS (CWE-1263) | Inspection. Always a finding. Only the functional safety person can accept it, in writing, with an end date | No connection for writing |
| SH-SAF-02 | Script sets, clears or keeps a bypass, override, force or inhibit (CWE-693) | Inspection. Always a finding. Only the functional safety person can accept it, in writing, with an end date | The procedure of the plant for bypasses |
| SH-SAF-03 | Script resets, acknowledges or silences a trip, alarm or safety device (CWE-1263) | Inspection. Always a finding. Only the functional safety person can accept it, in writing, with an end date | A person at the machine |
| SH-SAF-04 | Script is part of a protection: it watches a limit and stops the machine (CWE-693) | Inspection. Read what depends on it | A safety function in a safety controller; the script only reports |
| SH-SAF-05 | When the read fails or gives nothing, the script takes the value for good and lets the machine run (CWE-636) | Let the read fail | The safe state, decided by the functional safety person |
| SH-SAF-07 | Command that starts or moves a machine is sent from the script (CWE-306) | Inspection. Read what moves | A person who sees the machine |
| SH-SAF-08 | An AI, a chat or a web hook can start this script or give it values, and the script acts on the plant (CWE-1263) | Inspection. Read who can call it | A person releases every action |

## Quality and maintainability

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-QLT-01 | Function or script with too many ways through it (CWE-1121) | Inspection. Count the branches | Split it, or use a language with types |
| SH-QLT-02 | Script or function is very long (CWE-1080) | Inspection. Count the lines | Split it, or use a language with types |
| SH-QLT-03 | Code that never runs, or a function that nobody calls (CWE-561) | Inspection. Search for the name | Remove it |
| SH-QLT-04 | Variable is set and never used (CWE-563) | Inspection. Search for the name | Remove it, or use it |
| SH-QLT-05 | The same lines in several places (CWE-1041) | Inspection. Compare the places | One function or one file |
| SH-QLT-06 | TODO, FIXME or HACK about security, safety or data in a released script (CWE-546) | Inspection. Read the note | Do it, or make an entry in the list of open points |
| SH-QLT-07 | Large blocks of code that are commented out (CWE-1085) | Inspection. Read them | Remove them; the version control keeps them |
| SH-QLT-08 | Script that acts on a machine says nowhere what it does, who owns it and which version it is (CWE-1059) | Inspection. Read the first lines | Purpose, owner, version, and how to undo it |
| SH-QLT-09 | Both branches do the same, or the same condition or case is asked twice (CWE-1164) | Run both cases | Correct the second one |
| SH-QLT-10 | Function that calls itself without an end, such as cd() { cd "$1"; } (CWE-674) | Run it | command or builtin in front of the name |
| SH-QLT-13 | Path of one person: /home/peter, C:\Users\Peter (CWE-1052) | Inspection. Read the line | A setting, or $HOME |

## Other analyzers

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| SH-ANA-01 | Finding of another analyzer (CWE-710) | See its rule | See its rule |
