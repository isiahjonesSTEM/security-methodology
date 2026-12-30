# Checks and other analyzers

Which rule of ShellCheck (`SC`, for shell scripts), hadolint (`DL`, for Dockerfiles) or PSScriptAnalyzer (`PS`, for PowerShell) covers the same topic as each check. Use it to plan a review, to turn on the matching rule, or to explain a finding to a team that uses these tools.

It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule, and the rule finds cases that the check does not.

| Check | Defect | Nearest rule |
|---|---|---|
| SH-VAL-01 | Value from outside used without double quotes; spaces split it into more arguments, and * becomes file names | SC2086 |
| SH-VAL-02 | Path or file name used without double quotes; a space in it makes two arguments | SC2086 |
| SH-VAL-03 | $@ or $* handed on without quotes, or "$*" where each argument must stay whole | SC2068 |
| SH-VAL-04 | Result of a command used without quotes; blanks and line ends in it are lost, and * is replaced | SC2046 |
| SH-VAL-05 | Loop over the lines of ls, find or cat with for; names with spaces fall apart | SC2044 |
| SH-VAL-06 | Variable is read and never set in this file; it counts as empty | SC2154 |
| SH-VAL-07 | [ $x = y ] without quotes; an empty value makes a wrong test, and the script goes on as if the answer were no | SC2086 |
| SH-VAL-08 | Number compared with &lt; or > in [ ]; that writes or reads a file named like the number | SC2071 |
| SH-VAL-09 | Numbers compared as text in [[ a &lt; b ]]; "10" is smaller than "9" | SC2071 |
| SH-VAL-10 | Text compared with -eq; the test stops with an error in [ ], and a word counts as 0 in [[ ]] | SC2170 |
| SH-VAL-11 | Number with a leading zero in a calculation counts as octal; 08 and 09 are errors | SC2080 |
| SH-VAL-12 | Decimal numbers in $(( )) or expr; the shell knows only whole numbers | SC2079 |
| SH-VAL-13 | Division cuts the rest off before it is multiplied: 5 / 100 * 1000 is 0 | SC2017 |
| SH-VAL-15 | Condition is always the same because a text without blanks stands in [ ]: [ $a=b ] | SC2077 |
| SH-VAL-16 | x != a or x != b is always true | SC2055 |
| SH-VAL-17 | Variable set in a pipe or in ( ) is gone after it: cmd &#124; while read x; do n=1; done | SC2031 |
| SH-VAL-18 | Array used like one value; only the first member is taken | SC2128 |
| SH-VAL-19 | Quotes kept inside of a text that is used as options later; they do not hold the words together | SC2089 |
| SH-VAL-20 | read without -r; a backslash in the text is lost | SC2162 |
| SH-VAL-23 | case for a value from outside without a branch for the rest | SC2249 |
| SH-VAL-24 | $10 is $1 followed by 0 | SC1037 |
| SH-VAL-25 | $x=value at the start of a line, or blanks around =; the line does not set the variable | SC2281 |
| SH-VAL-26 | Pattern of [[ == ]] or grep is a value without quotes or -F; the signs in it are read as a pattern | SC2053 |
| SH-VAL-28 | [ -n $x ] without quotes is true when x is empty | SC2070 |
| SH-VAL-29 | Dash or quote of a text program (– — “ ” ‘ ’) in a command; the shell does not take it for - or for a quote | SC1100 |
| SH-VAL-30 | Comma between the members of an array; it becomes a part of the member | SC2054 |
| SH-VAL-31 | for x in "$list" runs once, with the whole list as one value | SC2066 |
| SH-ERR-02 | cd without a check; when it fails, the next commands run in the wrong folder | SC2164 |
| SH-ERR-04 | local, export or readonly x=$(command) hides the exit code of the command | SC2155 |
| SH-ERR-05 | $? is asked after another command has already changed it | SC2319 |
| SH-ERR-08 | set -e does nothing here: the function is called in if, &&, &#124;&#124; or !, so it goes on after an error | SC2310 |
| SH-ERR-09 | a && b &#124;&#124; c is no if: c runs also when b fails | SC2015 |
| SH-ERR-14 | exit or return with a number above 255 or below 0; 256 becomes 0, which means success | SC2242 |
| SH-ERR-17 | if [ command ] or if [ $(command) ] tests a text and not the success of the command | SC2243 |
| SH-ERR-21 | The file is no valid script of its shell; the shell stops at this line | SC1072 |
| SH-DEL-01 | Recursive delete with a variable that can be empty; the path then begins at the top of the file system | SC2115 |
| SH-DEL-03 | rm with a path without quotes; "/data/old logs" deletes /data/old and logs | SC2086 |
| SH-DEL-04 | Wildcard without ./ or -- in front of it; a file whose name begins with - is taken for an option | SC2035 |
| SH-DEL-06 | -delete in front of the conditions of find; everything is deleted | SC2146 |
| SH-DEL-07 | Wide delete, or chmod and chown -R, on a folder of the system such as /etc, /usr or /var | SC2114 |
| SH-DEL-08 | File is overwritten while it is read, such as sort f > f; it is empty then | SC2094 |
| SH-DEL-17 | > empties the file before the command has worked | SC2024 |
| SH-CMD-01 | eval with a text that comes from outside | SC2086 |
| SH-CMD-03 | Value from outside inside of the text of sh -c, bash -c, su -c or ssh; it is read as code there | SC2029 |
| SH-CMD-08 | {} inside of the text of sh -c, with find -exec or xargs; a file name is run as code | SC2156 |
| SH-CMD-09 | xargs without -0 or -d; blanks and quotes in names make wrong arguments | SC2038 |
| SH-CMD-12 | Value as the format of printf | SC2059 |
| SH-CMD-13 | trap or alias with a text in double quotes; the value is filled in too early, and later it is code | SC2064 |
| SH-PRV-17 | sudo echo x > file; only echo gets the rights, and the file is opened without them | SC2024 |
| SH-FIL-06 | Loop over *.x when nothing fits; the pattern itself is taken for a file name | SC2045 |
| SH-FIL-07 | Output of ls is read as data | SC2012 |
| SH-FIL-14 | Command in a while read loop reads the rest of the list, such as ssh or ffmpeg; the loop ends after the first line | SC2095 |
| SH-BLD-01 | Base image without a fixed version: :latest, or no version | DL3007 |
| SH-BLD-02 | Container runs as root, because USER is missing | DL3002 |
| SH-BLD-05 | RUN with a pipe; a failure of the first part does not stop the build | DL4006 |
| SH-BLD-06 | ADD with an address; nothing checks what comes | DL3020 |
| SH-BLD-07 | Shell form of CMD or ENTRYPOINT; the program does not get the signal to stop, and is ended hard | DL3025 |
| SH-POR-01 | Form of Bash in a script for sh: [[ ]], arrays, ==, &lt;&lt;&lt;, function, source; dash and BusyBox stop there | SC3010 |
| SH-POR-02 | echo with -n, -e or a backslash in a script for sh; each shell prints something else | SC3037 |
| SH-POR-04 | First line is missing in a script that is started, or names a place that not every system has | SC2148 |
| SH-POR-05 | Shell script has line ends of Windows or a mark at its start; the system does not find its shell | SC1017 |
| SH-POR-08 | Command that is not everywhere, or was replaced: ifconfig, netstat, route, which, egrep | SC2230 |
| SH-POR-09 | [a-z], sort or comm depends on the language of the system | SC2018 |
| SH-OLD-02 | Old forms: $[ ], -a and -o in [ ], expr | SC2007 |
| SH-OLD-04 | C shell script; errors, redirection and quoting do not work well enough for programs | SC1071 |
| SH-PSV-03 | $x -eq $null; with a list on the left it returns a list | PSPossibleIncorrectComparisonWithNull |
| SH-PSV-05 | = in place of -eq, or > in place of -gt; the value is changed or a file is written | PSPossibleIncorrectUsageOfAssignmentOperator |
| SH-PSV-10 | Variable is changed in a function or job and read outside of it, where it still has the old value | PSUseDeclaredVarsMoreThanAssignments |
| SH-PSV-11 | Variable of the outside is used in a remote block, job or -Parallel without $using: | PSUseUsingScopeModifierInNewRunspaces |
| SH-PSV-21 | Default value for a parameter that is Mandatory, or [switch] with $true | PSAvoidDefaultValueForMandatoryParameter |
| SH-PSV-22 | Name of an automatic variable is set: $input, $args, $matches, $error, $host, $pid, $home | PSAvoidAssignmentToAutomaticVariable |
| SH-PSE-02 | Empty catch; the script goes on as if all were well | PSAvoidUsingEmptyCatchBlock |
| SH-PSC-01 | Invoke-Expression with a text that comes from outside | PSAvoidUsingInvokeExpression |
| SH-PSC-02 | Invoke-Expression where none is needed | PSAvoidUsingInvokeExpression |
| SH-PSR-02 | Password in the script: ConvertTo-SecureString -AsPlainText with a text, or a text in -Password | PSAvoidUsingConvertToSecureStringWithPlainText |
| SH-PSR-03 | Password as [string] parameter, or a SecureString turned back into text | PSAvoidUsingPlainTextForPassword |
| SH-PSR-16 | Function that deletes, stops or sets something without SupportsShouldProcess; nobody can try it with -WhatIf | PSUseShouldProcessForStateChangingFunctions |
| SH-PSO-02 | Cmdlet or part that PowerShell 7 does not have: Get-WmiObject, workflow, Get-EventLog, New-WebServiceProxy, Add-PSSnapin | PSAvoidUsingWMICmdlet |
| SH-PSO-03 | Form of PowerShell 7 in a script that says it is for 5.1: ?:, ??, ?., &&, -Parallel, clean | PSUseCompatibleSyntax |
| SH-PSO-04 | curl, wget, ls, rm, cat, cp, sort and similar names; they mean another program on Linux and in newer versions | PSAvoidUsingCmdletAliases |
| SH-PSO-07 | Letters above ASCII in a file without a mark (BOM); Windows PowerShell 5.1 reads them wrong | PSUseBOMForUnicodeEncodedFile |
| SH-QLT-03 | Code that never runs, or a function that nobody calls | SC2317 |
| SH-QLT-04 | Variable is set and never used | SC2034 |
| SH-QLT-10 | Function that calls itself without an end, such as cd() { cd "$1"; } | SC2264 |

84 of 362 checks have a close match. The others are about plants, batch files, Tcl, services, rights or age, or have no match that we know of. Names can differ between versions of a tool.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.
