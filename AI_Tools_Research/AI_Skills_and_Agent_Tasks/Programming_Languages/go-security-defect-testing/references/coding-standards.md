# Checks and other analyzers

Which rule of staticcheck (`SA`), gosec (`G`), go vet (`vet`) or another linter covers the same topic as each check. Use it to plan a review, to turn on the matching rule in a build, or to explain a finding to a team that works with them.

It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule, and the rule finds cases that the check does not.

| Check | Defect | Nearest rule |
|---|---|---|
| GO-ERR-01 | Error of a call is thrown away, so a failed write, command or change goes unnoticed | errcheck, G104 |
| GO-ERR-02 | Error is put into _ although the result is used or matters | errcheck -blank |
| GO-ERR-03 | Error is overwritten before anybody looked at it | SA4006 |
| GO-ERR-04 | New err, or another new variable, in an inner block (:=) hides the outer one, so the function goes on with the old value | shadow |
| GO-ERR-05 | Result is used before the error is checked; it is nil or half filled when the call failed | SA5001 |
| GO-ERR-07 | Error is found, and then nil or success is returned | nilerr |
| GO-ERR-08 | Error compared with == or !=, which fails as soon as somebody wraps it with %w | errorlint |
| GO-ERR-09 | Type of an error read with .(T) or a type switch, which fails as soon as it is wrapped | errorlint |
| GO-ERR-10 | Error joined into a text with %v or %s, so callers cannot ask what it was | errorlint |
| GO-ERR-13 | Close of a file that was written is not checked; a full disk shows only there | errcheck, G307 |
| GO-ERR-14 | Loop over rows or lines ends early after an error, and nobody asks for it: rows.Err, scanner.Err | rowserrcheck |
| GO-ERR-15 | Nil pointer of an own error type returned as error; it is not equal to nil | SA4023 |
| GO-ERR-21 | errors.As with a target that is not a pointer to an error type; it panics | vet errorsas |
| GO-PAN-07 | Type assertion without the second value on data that can have another type; it panics | forcetypeassert |
| GO-NIL-01 | Write into a map that was never made; it panics | SA5000 |
| GO-NIL-02 | Function gives nil without an error for this case, and the caller uses the result | nilnil |
| GO-NIL-03 | Checked for nil, and used on the path where it is nil | SA5011 |
| GO-NIL-04 | Used first, and only then checked for nil | SA5011 |
| GO-NIL-05 | Check for nil joined with the wrong operator, so the second half runs with nil | SA5011 |
| GO-NUM-01 | Calculation with a value from outside can overflow, and Go goes on with the wrong number | G115 |
| GO-NUM-02 | Value from outside cut off by a conversion to a smaller or signed type | G115, G109 |
| GO-NUM-06 | Whole numbers divided, and the result then made a decimal number | SA4025 |
| GO-NUM-09 | Comparison with NaN, which is always false | SA4012 |
| GO-NUM-12 | Number read with one size and stored in another: ParseInt(s, 10, 64) into int32, or Atoi into int16 | G109 |
| GO-NUM-14 | Comparison that is always true or always false for this type, such as an unsigned number below zero | SA4003 |
| GO-NUM-17 | Shift by as many bits as the type has, or more; the result is 0 or -1 | vet shift |
| GO-STR-02 | string(number) gives the letter with this number, not the number as text | vet stringintconv |
| GO-STR-03 | Result of a text, time or slice function is thrown away; the value itself does not change | SA4017, vet unusedresult |
| GO-STR-04 | Trim, TrimLeft or TrimRight with a word; it removes every one of these letters | SA1024 |
| GO-STR-07 | Regular expression is compiled again for each call or round | SA6000 |
| GO-STR-08 | Format text and values do not fit: too many, too few, or another kind | vet printf |
| GO-STR-09 | Text from outside used as the format of Printf, Errorf or a logger | SA1006 |
| GO-TIM-02 | Number without a unit used as a duration; it means nanoseconds | SA1004 |
| GO-TIM-03 | Two durations multiplied, such as time.Duration(5*time.Second) * time.Second | durationcheck |
| GO-TIM-04 | Layout of a date does not use the reference time 2006-01-02 15:04:05 | SA1002, vet timeformat |
| GO-TIM-07 | time.After or time.Tick in a loop makes a new timer each round; before Go 1.23 each one stays until it fires | SA1015 |
| GO-TIM-08 | Timer.Reset without Stop and without emptying the channel; before Go 1.23 an old signal ends the new wait at once | SA1025 |
| GO-SLC-01 | Index from outside is used without a check; it panics | G602 |
| GO-SLC-02 | Part of a slice is cut with limits from outside or without checking the length; it panics | G602 |
| GO-SLC-03 | Result of append is not stored in the same slice; the new entry is lost, or two slices share one memory | SA4010, vet appends |
| GO-SLC-06 | Change to the loop variable of range; it is a copy, and the slice stays as it was | SA4005 |
| GO-SLC-09 | make([]T, n) and then append; the slice begins with n empty entries | makezero |
| GO-TYP-01 | Method without a pointer receiver changes a field; the change is made to a copy | SA4005 |
| GO-TYP-02 | Struct with a lock, WaitGroup or atomic value is copied; the copy protects nothing | vet copylocks |
| GO-TYP-03 | switch over a value from outside without default; an unknown value does nothing, without a word | exhaustive |
| GO-TYP-05 | break inside of select or switch leaves only that, not the loop around it | SA4011 |
| GO-TYP-06 | Values of defer are taken at once, not at the end, such as defer log(time.Since(t)) or defer save(err) | vet defers |
| GO-TYP-07 | defer in a loop; files, locks and answers stay open until the function ends | SA9001, SA5003 |
| GO-TYP-09 | init or a package variable opens files, connections or the plant before main runs, and cannot report an error | gochecknoinits |
| GO-TYP-10 | Both sides of a comparison or assignment are the same | SA4000, SA4018 |
| GO-TYP-11 | The same condition is asked twice, or two branches do the same | SA4014 |
| GO-TYP-13 | Function that calls itself without an end, or as deep as outside data says | SA5007 |
| GO-JSN-02 | Field with a json, yaml or db tag begins with a small letter; it is never read or written | vet structtag |
| GO-JSN-03 | Tag is written in a wrong way, or two fields have the same name; both are ignored | SA5008, vet structtag |
| GO-JSN-08 | Decoded into a value that is not a pointer; nothing arrives | vet unmarshal |
| GO-JSN-11 | gob or another format for trusted programs reads data from outside | G709 |
| GO-GOR-02 | Goroutine is started for each call or connection and has no way to end | G118 |
| GO-GOR-03 | WaitGroup.Add inside of the goroutine; Wait can be over before it | SA2000, vet waitgroup |
| GO-GOR-05 | Goroutine or stored function uses the loop variable; before Go 1.22 all see the last value | vet loopclosure |
| GO-CHN-03 | signal.Notify with a channel without a place; the signal can get lost | SA1017, vet sigchanyzer |
| GO-CHN-05 | Endless loop with select and default, without a pause; it uses a whole processor | SA5004 |
| GO-CON-08 | 64-bit atomic operation on a field that may not lie on a multiple of 8; it panics on 32-bit ARM and x86 | SA1027 |
| GO-CON-13 | Unlock directly after Lock, or of a lock that is not held here | SA2001, SA2003 |
| GO-CON-14 | Result of an atomic function is stored in the same variable again, which is not atomic | vet atomic |
| GO-CTX-01 | context.Background or TODO although a context of the caller is there; cancel and time limit are lost | contextcheck |
| GO-CTX-02 | cancel of a context is thrown away or not called on every way; timer and goroutine stay | vet lostcancel |
| GO-CTX-03 | Context is stored in a struct and used by later calls, whose time limit is another one | containedctx |
| GO-CTX-06 | nil passed as context; it panics as soon as somebody uses it | SA1012 |
| GO-RES-01 | Body of an HTTP answer is not closed; connections run out | bodyclose |
| GO-RES-03 | Rows or a prepared statement are not closed; database connections run out | sqlclosecheck |
| GO-RES-05 | defer Close before the error is checked; there is nothing to close when the call failed | SA5001 |
| GO-UNS-01 | unsafe.Pointer made from a stored uintptr; the garbage collector can move or free the memory in between | vet unsafeptr |
| GO-UNS-02 | Slice or text made with unsafe and a length that comes from outside or is not checked | G103 |
| GO-UNS-03 | Memory read as another type with unsafe: other size, order or alignment | G103 |
| GO-UNS-06 | Assembly without a version in Go to compare with, or without a test for each processor | vet asmdecl |
| GO-CGO-03 | C keeps a pointer to Go memory, or gets memory that holds Go pointers | vet cgocall |
| GO-FIL-01 | Path from outside is used without keeping it inside of a folder | G304, G703 |
| GO-FIL-02 | Names inside of an archive decide where files are written | G305 |
| GO-FIL-03 | Archive or compressed data is unpacked without a limit | G110 |
| GO-FIL-04 | Temporary file with a name that others can guess | G303 |
| GO-FIL-05 | File or folder can be written or read by everybody (0777, 0666, 0644 for a secret) | G301, G302, G306 |
| GO-FIL-06 | Rights written as a decimal number, such as 644 without a zero; they mean something else | SA9002 |
| GO-FIL-08 | File is checked first and opened later; it can change in between | G122 |
| GO-FIL-12 | File server shows a whole folder, with lists, hidden files or the root of the disk | G111 |
| GO-CMD-01 | Outside data reaches a shell (sh -c, cmd /c, powershell) | G204, G702 |
| GO-CMD-02 | Outside data chooses which program runs | G204 |
| GO-SQL-01 | SQL built from outside data with + or Sprintf | G201, G202, G701 |
| GO-SQL-02 | Table, column or order from outside in SQL; placeholders do not work there | G201 |
| GO-SQL-10 | Database call without the context of the request; it goes on when nobody waits any more | noctx |
| GO-INJ-01 | HTML is written with text/template, Fprintf or + from outside data | G705 |
| GO-INJ-02 | template.HTML, JS, URL or CSS turns off the protection for outside data | G203 |
| GO-INJ-03 | Outside data is part of the template itself | G708 |
| GO-INJ-06 | Text from outside is written to a log as it is; line breaks make false entries | G706 |
| GO-INJ-07 | Outside data in a mail, in a command of a text protocol, or in a raw header | G707 |
| GO-INJ-08 | Address (URL) built from outside parts without escaping | G125 |
| GO-WEB-01 | HTTP server without time limits; slow senders hold all connections | G112, G114 |
| GO-WEB-02 | Size of a request is not limited | G120 |
| GO-WEB-03 | Redirect to an address from outside | G710 |
| GO-WEB-05 | Changes something with GET, or takes a form without protection against requests of other sites | G121 |
| GO-WEB-06 | Cookie without Secure, HttpOnly or SameSite | G124 |
| GO-WEB-09 | Profiling or debug pages (net/http/pprof, expvar) are open on the same server | G108 |
| GO-WEB-10 | Server fetches an address from outside | G107, G704 |
| GO-ACC-02 | Password, token or signature compared with == or bytes.Equal | G409 |
| GO-ACC-06 | Session number or token can be guessed: math/rand, time or a counter | G404 |
| GO-ACC-11 | SSH server decides in PublicKeyCallback who somebody is, and keeps the last key that was only offered | G408 |
| GO-NET-01 | HTTP call without a time limit: http.Get, http.DefaultClient or a Client without Timeout | noctx |
| GO-NET-04 | Server listens on all networks of the computer | G102 |
| GO-NET-12 | gRPC without TLS (insecure.NewCredentials, WithInsecure) | G402 |
| GO-NET-15 | Host and port are joined with : by hand; an IPv6 address does not work | vet hostport |
| GO-TLS-01 | Certificate of the partner is not checked (InsecureSkipVerify) | G402 |
| GO-TLS-02 | Old TLS or SSL version is allowed | G402 |
| GO-TLS-04 | Weak cipher suite is chosen | G402 |
| GO-TLS-05 | Key of an SSH server is not checked (InsecureIgnoreHostKey) | G106 |
| GO-TLS-10 | VerifyPeerCertificate is used for a check of its own; it does not run when a connection is resumed | G123 |
| GO-CRY-01 | MD5 or SHA-1 protects something | G401, G501, G505 |
| GO-CRY-02 | DES, 3DES, RC4, Blowfish or an own cipher | G401, G405, G406, G502, G503 |
| GO-CRY-04 | math/rand makes a key, password, token or nonce | G404 |
| GO-CRY-05 | Nonce or IV is fixed, used twice, or taken from a counter that starts again | G407 |
| GO-CRY-08 | Key is too short: RSA below 2048 bits, or a curve below 224 | G403 |
| GO-SEC-01 | Password, key or token in the source | G101 |
| GO-SEC-07 | Struct with a password, key or token is written as JSON, YAML or into an answer with this field | G117 |
| GO-OLD-02 | Function that Go calls deprecated | SA1019 |
| GO-OLD-04 | Uses something that is newer than the version in the go line; it does not build there | vet stdversion |
| GO-QLT-01 | Function with too many ways through it | gocyclo |
| GO-QLT-02 | File or function is very long | funlen |
| GO-QLT-03 | Code that never runs | vet unreachable |
| GO-QLT-04 | Value is set and never used | SA4006 |
| GO-QLT-05 | The same code in several places | dupl |
| GO-QLT-06 | Empty block | SA9003 |
| GO-QLT-12 | Letters that change the direction of the text or cannot be seen; the code reads differently from what runs | G116 |

130 of 390 checks have a close match. The others are about plants, protocols, settings, compiled files or age, or about mistakes that we know no rule of these tools for: GO-ERR-06, GO-ERR-11, GO-ERR-12, GO-ERR-16, GO-ERR-17, GO-ERR-18, GO-ERR-19, GO-ERR-20, GO-PAN-01, GO-PAN-02, GO-PAN-03, GO-PAN-04, GO-PAN-05, GO-PAN-06, GO-NIL-06, GO-NIL-07, GO-NIL-08, GO-NIL-09, GO-NIL-10, GO-NUM-03, GO-NUM-04, GO-NUM-05, GO-NUM-07, GO-NUM-08, GO-NUM-10, GO-NUM-11, GO-NUM-13, GO-NUM-15, GO-NUM-16, GO-STR-01, GO-STR-05, GO-STR-06, GO-STR-10, GO-STR-11, GO-STR-12, GO-TIM-01, GO-TIM-05, GO-TIM-06, GO-TIM-09, GO-TIM-10, GO-TIM-11, GO-SLC-04, GO-SLC-05, GO-SLC-07, GO-SLC-08, GO-SLC-10, GO-SLC-11, GO-SLC-12, GO-SLC-13, GO-SLC-14, GO-SLC-15, GO-SLC-16, GO-TYP-04, GO-TYP-08, GO-TYP-12, GO-JSN-01, GO-JSN-04, GO-JSN-05, GO-JSN-06, GO-JSN-07, GO-JSN-09, GO-JSN-10, GO-JSN-12, GO-JSN-13, GO-JSN-14, GO-GOR-01, GO-GOR-04, GO-GOR-06, GO-GOR-07, GO-GOR-08, GO-GOR-09, GO-CHN-01, GO-CHN-02, GO-CHN-04, GO-CHN-06, GO-CHN-07, GO-CON-01, GO-CON-02, GO-CON-03, GO-CON-04, GO-CON-05, GO-CON-06, GO-CON-07, GO-CON-09, GO-CON-10, GO-CON-11, GO-CON-12, GO-CTX-04, GO-CTX-05, GO-RES-02, GO-RES-04, GO-RES-06, GO-RES-07, GO-RES-08, GO-RES-09, GO-UNS-04, GO-UNS-05, GO-CGO-01, GO-CGO-02, GO-CGO-04, GO-CGO-05, GO-RFL-01, GO-RFL-02, GO-RFL-03, GO-FIL-07, GO-FIL-09, GO-FIL-10, GO-FIL-11, GO-FIL-13, GO-FIL-14, GO-FIL-15, GO-CMD-03, GO-CMD-04, GO-CMD-05, GO-CMD-06, GO-CMD-07, GO-CMD-08, GO-CMD-09, GO-CMD-10, GO-SQL-03, GO-SQL-04, GO-SQL-05, GO-SQL-06, GO-SQL-07, GO-SQL-08, GO-SQL-09, GO-SQL-11, GO-INJ-04, GO-INJ-05, GO-WEB-04, GO-WEB-07, GO-WEB-08, GO-WEB-11, GO-WEB-12, GO-WEB-13, GO-WEB-14, GO-WEB-15, GO-WEB-16, GO-WEB-17, GO-WEB-18, GO-ACC-01, GO-ACC-03, GO-ACC-04, GO-ACC-05, GO-ACC-07, GO-ACC-08, GO-ACC-09, GO-ACC-10, GO-NET-02, GO-NET-03, GO-NET-05, GO-NET-06, GO-NET-07, GO-NET-08, GO-NET-09, GO-NET-10, GO-NET-11, GO-NET-13, GO-NET-14, GO-TLS-03, GO-TLS-06, GO-TLS-07, GO-TLS-08, GO-TLS-09, GO-CRY-03, GO-CRY-06, GO-CRY-07, GO-CRY-09, GO-CRY-10, GO-CRY-11, GO-CRY-12, GO-CRY-13, GO-SEC-02, GO-SEC-03, GO-SEC-04, GO-SEC-05, GO-SEC-06, GO-LOG-01, GO-LOG-02, GO-LOG-03, GO-LOG-04, GO-LOG-05, GO-SCD-01, GO-SCD-02, GO-SCD-03, GO-SCD-04, GO-SCD-05, GO-SCD-06, GO-SCD-07, GO-SCD-08, GO-SCD-09, GO-SCD-10, GO-PRT-01, GO-PRT-02, GO-PRT-03, GO-PRT-04, GO-PRT-05, GO-PRT-06, GO-PRT-07, GO-PRT-08, GO-PRT-09, GO-PRT-10, GO-PRT-11, GO-PRT-12, GO-PRT-13, GO-SAF-01, GO-SAF-02, GO-SAF-03, GO-SAF-04, GO-SAF-05, GO-SAF-06, GO-SAF-07, GO-SAF-08, GO-SAF-09, GO-SAF-10, GO-SAF-11, GO-SAF-12, GO-TNY-01, GO-TNY-02, GO-TNY-03, GO-TNY-04, GO-TNY-05, GO-TNY-06, GO-PKG-01, GO-PKG-02, GO-PKG-03, GO-PKG-04, GO-PKG-05, GO-PKG-06, GO-PKG-07, GO-PKG-08, GO-PKG-09, GO-PKG-10, GO-PKG-11, GO-BLD-01, GO-BLD-02, GO-BLD-03, GO-BLD-04, GO-BLD-05, GO-BLD-06, GO-BLD-07, GO-BLD-08, GO-BIN-01, GO-BIN-02, GO-BIN-03, GO-BIN-04, GO-BIN-05, GO-OLD-01, GO-OLD-03, GO-OLD-05, GO-OLD-06, GO-OLD-07, GO-RUN-01, GO-RUN-02, GO-QLT-07, GO-QLT-08, GO-QLT-09, GO-QLT-10, GO-QLT-11, GO-ANA-01.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.
