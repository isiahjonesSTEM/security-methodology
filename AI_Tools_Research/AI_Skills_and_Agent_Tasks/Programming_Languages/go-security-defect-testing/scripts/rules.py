#!/usr/bin/env python3
"""Every check in one table: weakness, how to prove it, how to repair it, and how serious it is by nature.

  python3 rules.py            list the checks
  python3 rules.py --write    rebuild references/checks.md and references/coding-standards.md from this table

kind: run      outside input here can take over the program, or do something it must not do
      expose   a security control or data is weak
      rely     reliability, logic or portability
proof: T = needs a test (prove.py), I = settled by reading the line, the module file, the build or the compiled file
The last column names the nearest rules of staticcheck (SA), gosec (G), go vet or another linter, where there is one.
"""
import os
import re
import sys

GROUPS = {"ERR": "Errors", "PAN": "Panic and recover", "NIL": "Nil", "NUM": "Numbers and sizes", "STR": "Text and patterns", "TIM": "Time and dates", "SLC": "Slices and maps", "TYP": "Types, methods, defer and control flow", "JSN": "JSON, XML and other stored data", "GOR": "Goroutines", "CHN": "Channels", "CON": "Locks and shared data", "CTX": "Context",
          "RES": "Files, connections and memory", "UNS": "Unsafe code and assembly", "CGO": "C code called from Go", "RFL": "Reflection, plugins and scripts", "FIL": "File paths and archives", "CMD": "Commands and programs", "SQL": "Databases", "INJ": "Other places where text becomes an instruction", "WEB": "Web servers",
          "ACC": "Logins, sessions and rights", "NET": "Network", "TLS": "TLS, certificates and SSH", "CRY": "Cryptography", "SEC": "Secrets", "LOG": "Logging, disclosure and debug code", "SCD": "SCADA, gateways, historian and building automation", "PRT": "Industrial and IoT protocols", "SAF": "Functional safety and control behavior",
          "TNY": "TinyGo and small devices", "PKG": "Modules", "BLD": "Builds and containers", "BIN": "Compiled Go files", "OLD": "Legacy backlog: old versions, functions and settings", "RUN": "Settings of the running program", "QLT": "Quality and maintainability", "ANA": "Other analyzers"}
TABLE = """
ERR-01|CWE-252|rely|T|Error of a call is thrown away, so a failed write, command or change goes unnoticed|Let the call fail and look at what the program says|Check it, and pass it on with fmt.Errorf and %w|errcheck, G104
ERR-02|CWE-252|rely|T|Error is put into _ although the result is used or matters|Let the call fail|Check it|errcheck -blank
ERR-03|CWE-390|rely|T|Error is overwritten before anybody looked at it|Let the first call fail and the second one work|Check it after each call|SA4006
ERR-04|CWE-391|rely|T|New err, or another new variable, in an inner block (:=) hides the outer one, so the function goes on with the old value|Let the inner call fail and look at what comes back|= with the outer err, or return at once|shadow
ERR-05|CWE-754|rely|T|Result is used before the error is checked; it is nil or half filled when the call failed|Let the call fail|Check the error first|SA5001
ERR-06|CWE-754|rely|T|Another error variable is checked than the one that was just set|Let the last call fail|Check the right one|
ERR-07|CWE-391|rely|T|Error is found, and then nil or success is returned|Let the call fail and look at the answer|Return the error|nilerr
ERR-08|CWE-697|rely|T|Error compared with == or !=, which fails as soon as somebody wraps it with %w|Wrap the error and compare again|errors.Is|errorlint
ERR-09|CWE-704|rely|T|Type of an error read with .(T) or a type switch, which fails as soon as it is wrapped|Wrap the error and try again|errors.As|errorlint
ERR-10|CWE-755|rely|I|Error joined into a text with %v or %s, so callers cannot ask what it was|Inspection. Read who asks for the kind of error|%w|errorlint
ERR-11|CWE-390|rely|T|Error is only written to the log, and the program goes on with a value that does not exist|Let the call fail and look at what happens next|return, continue, or a safe default|
ERR-12|CWE-697|rely|T|Kind of an error decided by its text|Change language, version or path in the text|errors.Is, errors.As, or a code|
ERR-13|CWE-252|rely|T|Close of a file that was written is not checked; a full disk shows only there|Write to a full disk|Check Close, and Sync for data that must survive|errcheck, G307
ERR-14|CWE-754|rely|T|Loop over rows or lines ends early after an error, and nobody asks for it: rows.Err, scanner.Err|Cut the connection in the middle, or pass a line above 64 KB|Check Err after the loop|rowserrcheck
ERR-15|CWE-697|rely|T|Nil pointer of an own error type returned as error; it is not equal to nil|Take the path without an error and compare with nil|return nil, and error as the type of the variable|SA4023
ERR-16|CWE-390|rely|T|New error is made and then neither returned nor used|Run that path|return it|
ERR-17|CWE-682|rely|T|Error is wrapped although it is nil here, so success looks like a failure or the cause is lost|Run that path|Use the error that is not nil|
ERR-18|CWE-480|rely|T|Check for an error is the wrong way round|Let the call work, and let it fail|err != nil for the failure|
ERR-19|CWE-754|rely|T|Read gives data and an error together, and the data is thrown away|Use a reader that gives the last bytes together with io.EOF|Use the n bytes first, then look at the error|
ERR-20|CWE-755|rely|T|Value for the caller is returned together with an error that nobody can tell apart from success, such as 0 or an empty text without an error|Let the call fail and look at the result|Return the error too|
ERR-21|CWE-670|rely|T|errors.As with a target that is not a pointer to an error type; it panics|Run the line|&target|vet errorsas
PAN-01|CWE-248|rely|T|panic for an error that the caller could handle; it ends the whole program|Pass the input or answer that causes the error|Return an error|
PAN-02|CWE-705|rely|T|log.Fatal, os.Exit or panic below main ends the whole program at once; no defer runs and outputs stay as they are|Run that path and look at files and outputs|Return an error, and end in main after everything is in a safe state|
PAN-03|CWE-248|rely|T|recover is not called directly by the deferred function, so it does nothing|Make a panic|defer func() { if r := recover(); r != nil { ... } }()|
PAN-04|CWE-390|rely|T|recover hides every panic without a word|Make a panic and look at the log|Write the value and the stack, and end what cannot go on|
PAN-05|CWE-248|rely|T|Goroutine works on outside data without recover; one panic there stops the whole program|Pass data that makes it panic|recover in the goroutine, with a report and a restart|
PAN-06|CWE-248|rely|T|Must function with a value from outside; it panics when the value is wrong|Pass a wrong value|The form without Must, and check the error|
PAN-07|CWE-476|rely|T|Type assertion without the second value on data that can have another type; it panics|Pass another type|v, ok := x.(T)|forcetypeassert
NIL-01|CWE-476|rely|T|Write into a map that was never made; it panics|Run the line|make, or a literal|SA5000
NIL-02|CWE-476|rely|T|Function gives nil without an error for this case, and the caller uses the result|Take that case|Return an error such as ErrNotFound, or check for nil|nilnil
NIL-03|CWE-476|rely|T|Checked for nil, and used on the path where it is nil|Pass nil|return, or use it only in the other branch|SA5011
NIL-04|CWE-476|rely|T|Used first, and only then checked for nil|Pass nil|Move the check up|SA5011
NIL-05|CWE-476|rely|T|Check for nil joined with the wrong operator, so the second half runs with nil|Pass nil|&& for "not nil and", \\|\\| for "nil or"|SA5011
NIL-06|CWE-476|rely|T|Entry of a map is used without asking whether it is there; a missing pointer is nil|Ask for a key that is not there|v, ok := m[k]|
NIL-07|CWE-476|rely|T|Function in a field or variable is called without checking that somebody set it|Leave it empty|Check for nil, or set a default|
NIL-08|CWE-476|rely|T|Pointer field of data from outside is used without checking that the sender filled it|Leave the field out|Check for nil, and say what is missing|
NIL-09|CWE-833|rely|T|Channel that was never made is read or written; it waits forever|Run the line with a time limit|make(chan T)|
NIL-10|CWE-476|rely|T|Interface compared with nil although a nil pointer is inside; the check says "there", and the use panics|Put a nil pointer into it|Do not store nil pointers in interfaces; check before|
NUM-01|CWE-190|rely|T|Calculation with a value from outside can overflow, and Go goes on with the wrong number|Pass values near the end of the range|Check the range first|G115
NUM-02|CWE-197|rely|T|Value from outside cut off by a conversion to a smaller or signed type|Pass a value above the smaller range|Check the range first, or strconv.ParseInt with the right size|G115, G109
NUM-03|CWE-191|rely|T|Subtraction of unsigned numbers goes below zero and becomes a very large number|Pass a smaller first value|Compare first, or use a signed type|
NUM-04|CWE-190|rely|T|Product is calculated in a small type and only then converted to a large one|Use values above the smaller range|Convert one side first|
NUM-05|CWE-369|rely|T|Division or remainder by a value that can be zero; whole numbers panic, decimal numbers become infinite|Pass zero|Check it first, and say what the result is then|
NUM-06|CWE-681|rely|T|Whole numbers divided, and the result then made a decimal number|Divide 1 by 2|float64(a) / float64(b)|SA4025
NUM-07|CWE-1077|rely|T|Decimal numbers compared with == or !=|Compare 0.1 + 0.2 with 0.3 as variables|Compare with a tolerance|
NUM-08|CWE-754|rely|T|Number read from text or a device without a check for NaN or infinity, and then used as a limit, setpoint or money|Pass NaN and Inf|math.IsNaN, math.IsInf, then the range|
NUM-09|CWE-682|rely|T|Comparison with NaN, which is always false|Run the line|math.IsNaN|SA4012
NUM-10|CWE-1335|rely|T|Byte shifted before it is made larger; the upper bits are lost|Use 0x12 and 0x34|uint16(b[0])<<8, or encoding/binary|
NUM-11|CWE-681|rely|T|Decimal number converted to a whole number that cannot hold it; the result differs between processors|Pass 1e20, -1 and NaN|Check the range first|
NUM-12|CWE-681|rely|T|Number read with one size and stored in another: ParseInt(s, 10, 64) into int32, or Atoi into int16|Pass 70000|The same size in ParseInt|G109
NUM-13|CWE-480|rely|T|^ used as "to the power of"; in Go it is exclusive or|Run the line|1 << n, or math.Pow|
NUM-14|CWE-571|rely|I|Comparison that is always true or always false for this type, such as an unsigned number below zero|Inspection. Read the line|Compare with what was meant|SA4003
NUM-15|CWE-682|rely|T|Conversion to int cuts off the digits after the point, where rounding was meant|Convert 2.9|math.Round|
NUM-16|CWE-1339|rely|T|int holds a value that needs 64 bits; on a 32-bit controller it is cut off|Build for GOARCH=arm or 386 and run it|int64|
NUM-17|CWE-1335|rely|T|Shift by as many bits as the type has, or more; the result is 0 or -1|Run it|Correct the constant, or use a larger type|vet shift
STR-01|CWE-135|rely|T|Text cut or read at a byte position, which can fall into the middle of a letter|Use a name with ä and €|[]rune, or utf8.DecodeRuneInString|
STR-02|CWE-704|rely|T|string(number) gives the letter with this number, not the number as text|Run it with 65|strconv.Itoa|vet stringintconv
STR-03|CWE-252|rely|T|Result of a text, time or slice function is thrown away; the value itself does not change|Run it and look at the value|Store the result|SA4017, vet unusedresult
STR-04|CWE-628|rely|T|Trim, TrimLeft or TrimRight with a word; it removes every one of these letters|Trim "abc" from "cabbage"|TrimPrefix, TrimSuffix|SA1024
STR-05|CWE-625|expose|T|Check with a regular expression that is not tied to start and end, so the rest of the text is free|Pass good text with something added|^ and $|
STR-06|CWE-625|expose|T|Text from outside used as a regular expression|Pass ( and a pattern with large counts|regexp.QuoteMeta, and a limit for the length|
STR-07|CWE-1050|rely|T|Regular expression is compiled again for each call or round|Measure the time|Once, in a package variable|SA6000
STR-08|CWE-685|rely|T|Format text and values do not fit: too many, too few, or another kind|Run the line and look for %!|One place of the right kind for each value|vet printf
STR-09|CWE-134|rely|T|Text from outside used as the format of Printf, Errorf or a logger|Pass %d%s%!|Fixed format, with the text as a value|SA1006
STR-10|CWE-1046|rely|T|Text built with + in a loop; time grows with the square of the length|Measure 10,000 and 20,000 rounds|strings.Builder|
STR-11|CWE-129|rely|T|Part of strings.Split or Fields is read without checking how many there are; it panics|Pass text without the separator|Check len, or strings.Cut|
STR-12|CWE-129|rely|T|Result of Index is used as a position without checking for -1; it panics or cuts at the wrong place|Pass text without the mark|Check for -1, or strings.Cut|
TIM-01|CWE-682|rely|T|Duration or timeout calculated from Unix time or from a stored time; it jumps when the clock is set|Set the clock back during the run|time.Since with the value of time.Now, which carries a steady clock|
TIM-02|CWE-682|rely|T|Number without a unit used as a duration; it means nanoseconds|Measure the wait|10 * time.Second|SA1004
TIM-03|CWE-682|rely|T|Two durations multiplied, such as time.Duration(5*time.Second) * time.Second|Print the duration|One side without a unit|durationcheck
TIM-04|CWE-682|rely|T|Layout of a date does not use the reference time 2006-01-02 15:04:05|Format a known date|The numbers of the reference time|SA1002, vet timeformat
TIM-05|CWE-682|rely|T|time.Parse reads a local time without a zone, and Go takes it for UTC|Read a local time in summer|time.ParseInLocation, or a zone in the text|
TIM-06|CWE-697|rely|T|Times compared with == or used as a map key; the zone and the steady clock count too|Compare the same moment in two zones|Equal, or UTC().Round(0) first|
TIM-07|CWE-401|rely|T|time.After or time.Tick in a loop makes a new timer each round; before Go 1.23 each one stays until it fires|Run many rounds and measure the memory|One timer with Reset, or a ticker with Stop|SA1015
TIM-08|CWE-682|rely|T|Timer.Reset without Stop and without emptying the channel; before Go 1.23 an old signal ends the new wait at once|Let the timer fire just before Reset|Stop, empty the channel, Reset|SA1025
TIM-09|CWE-682|rely|T|A day counted as 24 hours; on two days of the year it is not|Use the night of the change to summer time|AddDate(0, 0, 1)|
TIM-10|CWE-772|rely|T|Ticker is never stopped, and is made again for each call|Call it many times and count the timers|defer t.Stop()|
TIM-11|CWE-682|rely|T|AddDate with months from the end of a month; January 31 plus one month is March 3|Use January 31|Decide for the last day, and calculate it|
SLC-01|CWE-129|rely|T|Index from outside is used without a check; it panics|Pass -1 and the length|Check both limits first|G602
SLC-02|CWE-129|rely|T|Part of a slice is cut with limits from outside or without checking the length; it panics|Pass a shorter message|Check len first|G602
SLC-03|CWE-252|rely|T|Result of append is not stored in the same slice; the new entry is lost, or two slices share one memory|Append twice and look at both|s = append(s, x)|SA4010, vet appends
SLC-04|CWE-787|rely|T|append to a part of a slice overwrites what follows in the original|Append to s[:n] and look at the original|s[:n:n], or slices.Clone|
SLC-05|CWE-374|rely|T|Internal slice or map is handed out or taken in without a copy, although a lock protects it|Change it from outside while it is read|slices.Clone, maps.Clone|
SLC-06|CWE-664|rely|T|Change to the loop variable of range; it is a copy, and the slice stays as it was|Run it and look at the slice|s[i].x = ...|SA4005
SLC-07|CWE-340|rely|T|Order of a map decides about a result: text, file, signature or order of commands; Go changes it at every run|Run it twenty times|Sort the keys first|
SLC-08|CWE-789|rely|T|Size of a slice, map or channel comes from outside without an upper limit; a negative one panics|Pass 2,000,000,000 and -1|Check the size against a limit first|
SLC-09|CWE-131|rely|T|make([]T, n) and then append; the slice begins with n empty entries|Run it and look at the first entries|make([]T, 0, n)|makezero
SLC-10|CWE-131|rely|T|copy into a slice of length 0; nothing is copied|Run it and look at the result|make([]T, len(src))|
SLC-11|CWE-193|rely|T|One step too far: a loop with <= len(s), or a check with > len(s) in front of s[i]|Run it with one entry|< len(s)|
SLC-12|CWE-129|rely|T|First or last entry of a slice that can be empty is used; it panics|Use an empty one|Check len first|
SLC-13|CWE-664|rely|T|Entries are removed from a slice while range goes over it|Remove two entries side by side|slices.DeleteFunc, or go backwards|
SLC-14|CWE-130|rely|T|Read gives n bytes, and the whole buffer is used as if it were filled|Send a short message after a long one|buf[:n]|
SLC-15|CWE-672|rely|T|Bytes of Scanner.Bytes, ReadSlice or a reused buffer are kept after the next read, which overwrites them|Read two lines and compare the first one|bytes.Clone|
SLC-16|CWE-401|rely|T|Map or slice of the package only grows|Add for a while and measure the memory|A limit, or remove what is old|
TYP-01|CWE-664|rely|T|Method without a pointer receiver changes a field; the change is made to a copy|Call it and read the field|func (x *T)|SA4005
TYP-02|CWE-662|rely|T|Struct with a lock, WaitGroup or atomic value is copied; the copy protects nothing|Use both copies from two goroutines with -race|A pointer|vet copylocks
TYP-03|CWE-478|rely|T|switch over a value from outside without default; an unknown value does nothing, without a word|Pass an unknown value|default that reports it|exhaustive
TYP-04|CWE-248|rely|T|== or map key with a value of any type; a slice or map inside panics|Pass a slice|Compare known types, or reflect.DeepEqual|
TYP-05|CWE-670|rely|T|break inside of select or switch leaves only that, not the loop around it|Run it until the end is asked for|A label, or return|SA4011
TYP-06|CWE-682|rely|T|Values of defer are taken at once, not at the end, such as defer log(time.Since(t)) or defer save(err)|Look at the value at the end|defer func() { ... }()|vet defers
TYP-07|CWE-772|rely|T|defer in a loop; files, locks and answers stay open until the function ends|Run many rounds and count the open files|A function for one round|SA9001, SA5003
TYP-08|CWE-563|rely|T|Deferred function sets a result without a name; the caller never sees it|Let the deferred function set the error|Name the result, and set that|
TYP-09|CWE-665|rely|I|init or a package variable opens files, connections or the plant before main runs, and cannot report an error|Inspection. Read what runs before main|A function that main calls and that returns an error|gochecknoinits
TYP-10|CWE-1025|rely|I|Both sides of a comparison or assignment are the same|Inspection. Read the line|Compare with what was meant|SA4000, SA4018
TYP-11|CWE-561|rely|T|The same condition is asked twice, or two branches do the same|Run both cases|Correct the second one|SA4014
TYP-12|CWE-835|rely|T|Condition of a loop never changes inside of it|Run it with a time limit|A condition that ends it|
TYP-13|CWE-674|rely|T|Function that calls itself without an end, or as deep as outside data says|Pass data nested 100,000 times|A limit for the depth|SA5007
JSN-01|CWE-754|rely|T|Missing field cannot be told from 0 or false; a setpoint or permission that nobody sent becomes 0|Leave the field out|A pointer, or omitzero with a check|
JSN-02|CWE-665|rely|T|Field with a json, yaml or db tag begins with a small letter; it is never read or written|Read and write it|A capital letter|vet structtag
JSN-03|CWE-665|rely|T|Tag is written in a wrong way, or two fields have the same name; both are ignored|Read and write it|`json:"name"`|SA5008, vet structtag
JSN-04|CWE-20|expose|T|Unknown, doubled and differently written fields are accepted without a word|Send a field twice and one that does not exist|DisallowUnknownFields, or encoding/json/v2|
JSN-05|CWE-681|rely|T|Number read into any becomes float64; large numbers and IDs lose digits|Read 9007199254740993|UseNumber, or a struct|
JSN-06|CWE-400|rely|T|Data from outside is decoded without a limit for its size|Send 1 GB|http.MaxBytesReader or io.LimitReader|
JSN-07|CWE-20|rely|T|Only the first value is decoded; what follows is ignored|Send two values|Decode again and expect io.EOF, or json.Unmarshal|
JSN-08|CWE-628|rely|T|Decoded into a value that is not a pointer; nothing arrives|Run it and look at the value|&v|vet unmarshal
JSN-09|CWE-915|expose|T|Data from outside goes straight into a record of the database, with fields that only the program may set|Send role, id or price too|An own struct for the request|
JSN-10|CWE-665|rely|T|omitempty on a number or switch of the plant; 0 and false are left out, and the other side keeps the old value|Send 0 and look at the message|Without omitempty, or a pointer|
JSN-11|CWE-502|expose|T|gob or another format for trusted programs reads data from outside|Send random bytes and a very large size|JSON or protobuf with limits|G709
JSN-12|CWE-116|run|T|JSON, YAML or XML is built with + or Sprintf|Pass a value with " and a line break|json.Marshal|
JSN-13|CWE-611|expose|T|XML is read with Strict = false, or a signature is checked on another reading than the use|Send doubled and strange names|Strict, and use only what was verified|
JSN-14|CWE-665|rely|T|Embedded time.Time or another type with its own MarshalJSON takes over the whole struct|Write it and look for the other fields|A field with a name|
GOR-01|CWE-401|rely|T|Goroutine waits forever to send, because the reader gave up after an error or a timeout|Let the timeout come first and count the goroutines|A channel with one place, or select with ctx.Done()|
GOR-02|CWE-835|rely|T|Goroutine is started for each call or connection and has no way to end|Call it many times and count the goroutines|A context or a channel that ends it|G118
GOR-03|CWE-362|rely|T|WaitGroup.Add inside of the goroutine; Wait can be over before it|Run it many times with -race|Add before go, or wg.Go|SA2000, vet waitgroup
GOR-04|CWE-833|rely|T|WaitGroup.Done is missing on one way out, or is not deferred; Wait never ends|Take that way|defer wg.Done() as the first line|
GOR-05|CWE-362|rely|T|Goroutine or stored function uses the loop variable; before Go 1.22 all see the last value|Run it with go 1.21 in go.mod|x := x, or go 1.22 in go.mod|vet loopclosure
GOR-06|CWE-770|rely|T|One goroutine for each request, message or entry from outside, without a limit|Send 100,000|A fixed number of workers, or a semaphore|
GOR-07|CWE-390|rely|T|Error inside of a goroutine is lost|Let it fail|errgroup, or a channel for errors|
GOR-08|CWE-362|rely|T|main or the function ends without waiting for the goroutines; their work is cut off|Run it and look at what is missing|WaitGroup, or errgroup|
GOR-09|CWE-362|rely|T|Variable is written by a goroutine and read outside without waiting|Run it with -race|Channel, lock or Wait before reading|
CHN-01|CWE-362|rely|T|Channel is closed while others can still send, or closed twice; both panic|Close it during a send|Only the sender closes, once|
CHN-02|CWE-754|rely|T|Read of a closed channel gives zero values, and the code takes them for data|Close the channel|v, ok := <-ch, or range|
CHN-03|CWE-755|rely|T|signal.Notify with a channel without a place; the signal can get lost|Send the signal while the program works|make(chan os.Signal, 1)|SA1017, vet sigchanyzer
CHN-04|CWE-833|rely|T|Waits for a channel without a time limit or a way out; a dead partner stops it forever|Leave the partner out|select with ctx.Done() or a timer|
CHN-05|CWE-400|rely|T|Endless loop with select and default, without a pause; it uses a whole processor|Measure the load|No default, or a ticker|SA5004
CHN-06|CWE-833|rely|T|Sends and receives on a channel without a place in the same goroutine; it waits for itself|Run it with a time limit|A place in the channel, or a second goroutine|
CHN-07|CWE-223|rely|T|Value, alarm or command is dropped without a word when the channel is full (default in select)|Send more than the channel holds|Count and report it, or wait with a limit|
CON-01|CWE-362|rely|T|Variable is used by several goroutines or requests, and at least one writes, without a lock|Run it from four goroutines with -race|sync.Mutex, sync/atomic or a channel|
CON-02|CWE-362|rely|T|Map is written while others use it; Go ends the program, and recover does not help|Write from four goroutines|A lock, or sync.Map|
CON-03|CWE-667|rely|T|Lock is not released on one way out|Take that way and lock again|defer mu.Unlock() right after Lock|
CON-04|CWE-833|rely|T|Function takes a lock that its caller already holds; Go locks cannot be taken twice|Call it with a time limit|One function that expects the lock, and one that takes it|
CON-05|CWE-667|rely|T|Writes while it holds only the read lock|Write from two goroutines with -race|Lock instead of RLock|
CON-06|CWE-833|rely|T|Lock is held while waiting for the network, a file, a device, a channel or a pause; one slow partner stops all|Let the partner be slow|Copy what is needed, unlock, then wait|
CON-07|CWE-362|rely|T|The same variable is used with sync/atomic in one place and directly in another|Run it with -race|atomic.Int64 and its family|
CON-08|CWE-188|rely|T|64-bit atomic operation on a field that may not lie on a multiple of 8; it panics on 32-bit ARM and x86|Build for GOARCH=arm or 386 and run it|atomic.Int64, or the field first in the struct|SA1027
CON-09|CWE-609|rely|T|Value is made once, on first use, without sync.Once; two goroutines both make it|Call it from many goroutines at once|sync.Once, sync.OnceValue|
CON-10|CWE-672|rely|T|Object is used after it went back to a sync.Pool, or is put back with the data of another request|Run two requests and compare|Put as the last step, and empty it first|
CON-11|CWE-833|rely|T|Two locks are taken in one order here and in the other order there|Run both ways at the same time|One order everywhere|
CON-12|CWE-662|rely|T|Cond.Wait without a loop around it|Wake it without the condition|for !ready { c.Wait() }|
CON-13|CWE-667|rely|T|Unlock directly after Lock, or of a lock that is not held here|Run the line|Unlock after the work|SA2001, SA2003
CON-14|CWE-362|rely|T|Result of an atomic function is stored in the same variable again, which is not atomic|Run it from many goroutines with -race|atomic.AddInt64(&x, 1) alone|vet atomic
CTX-01|CWE-1088|rely|T|context.Background or TODO although a context of the caller is there; cancel and time limit are lost|Cancel the call and see what goes on|Pass ctx on|contextcheck
CTX-02|CWE-772|rely|T|cancel of a context is thrown away or not called on every way; timer and goroutine stay|Call it many times and count|defer cancel()|vet lostcancel
CTX-03|CWE-664|rely|I|Context is stored in a struct and used by later calls, whose time limit is another one|Inspection. Read who sets it|First parameter of each function|containedctx
CTX-04|CWE-835|rely|T|Long loop or wait does not look at ctx.Done()|Cancel it in the middle|select with ctx.Done(), or ctx.Err() each round|
CTX-05|CWE-672|rely|T|Work that goes on after the answer uses the context of the request, which ends with the answer|Answer first, and look whether the work gets done|context.WithoutCancel, or an own time limit|
CTX-06|CWE-476|rely|T|nil passed as context; it panics as soon as somebody uses it|Run the line|context.TODO() or the one of the caller|SA1012
RES-01|CWE-772|rely|T|Body of an HTTP answer is not closed; connections run out|Call it many times and count the connections|defer resp.Body.Close() after the check for an error|bodyclose
RES-02|CWE-772|rely|T|File, connection or port is not closed on every way out|Take that way many times and count the open files|defer f.Close() after the check for an error|
RES-03|CWE-772|rely|T|Rows or a prepared statement are not closed; database connections run out|Call it many times|defer rows.Close()|sqlclosecheck
RES-04|CWE-460|rely|T|Transaction is left open when a step fails|Let the second step fail|defer tx.Rollback()|
RES-05|CWE-476|rely|T|defer Close before the error is checked; there is nothing to close when the call failed|Let the call fail|First the check, then defer|SA5001
RES-06|CWE-459|rely|T|Temporary file or folder is not removed|Run it, also with an error, and look at the folder|defer os.Remove|
RES-07|CWE-772|rely|T|HTTP client or transport is made for each call; its connections stay open|Call it many times and count the connections|One client for the program|
RES-08|CWE-401|rely|T|Small part of a large buffer is kept, and the whole buffer stays in memory|Keep many and measure the memory|bytes.Clone|
RES-09|CWE-404|rely|T|Important work, such as closing an output, is left to a finalizer, which may never run|End the program|Close it yourself|
UNS-01|CWE-587|rely|T|unsafe.Pointer made from a stored uintptr; the garbage collector can move or free the memory in between|Run it with -gcflags=all=-d=checkptr|One expression, as the rules of unsafe say|vet unsafeptr
UNS-02|CWE-787|run|T|Slice or text made with unsafe and a length that comes from outside or is not checked|Pass a length that is too large, with checkptr|Check the length, or copy|G103
UNS-03|CWE-843|rely|T|Memory read as another type with unsafe: other size, order or alignment|Run it with checkptr, and on another processor|encoding/binary|G103
UNS-04|CWE-471|rely|T|Text made from bytes without a copy, and the bytes change later|Change the bytes and read the text|string(b)|
UNS-05|CWE-1104|rely|I|go:linkname reaches into the inside of the runtime or of another package|Inspection. Read which function, and try the newest Go|A public function|
UNS-06|CWE-695|rely|I|Assembly without a version in Go to compare with, or without a test for each processor|Inspection. Read which processors are covered|The same function in Go, and a test that compares both|vet asmdecl
CGO-01|CWE-401|rely|T|Memory of C.CString, C.CBytes or C.malloc is not freed|Call it many times and measure the memory|defer C.free(unsafe.Pointer(p))|
CGO-02|CWE-787|run|T|Length or size from outside goes to C, or C.GoBytes reads with it|Pass a length that is too large, with a sanitizer|Check it in Go first|
CGO-03|CWE-119|rely|T|C keeps a pointer to Go memory, or gets memory that holds Go pointers|Run it with GODEBUG=cgocheck=1 and GOEXPERIMENT=cgocheck2|runtime.Pinner, cgo.Handle or a copy|vet cgocall
CGO-04|CWE-252|rely|T|Error code or errno of a C function is not looked at|Let the C function fail|r, err := C.f()|
CGO-05|CWE-672|rely|T|Go value is freed while C still uses it, or used after C.free|Run it with a sanitizer|runtime.KeepAlive, and free last|
RFL-01|CWE-470|run|T|Name from outside chooses the method, field or type|Pass a name that is not meant for outside|A fixed list of names|
RFL-02|CWE-427|run|T|Plugin or library is loaded from a place or name that others can write|Put a harmless one there|A fixed folder that only the installer can write|
RFL-03|CWE-94|run|T|Script or expression from outside is run: goja, otto, yaegi, Lua, expr, govaluate, Starlark|Pass a script that sets a marker, and one without an end|A fixed set of scripts, limits for time and memory|
FIL-01|CWE-22|run|T|Path from outside is used without keeping it inside of a folder|Pass ../ and an absolute path|os.Root, or filepath.IsLocal|G304, G703
FIL-02|CWE-22|run|T|Names inside of an archive decide where files are written|Use an archive with ../ and with a link|os.Root, or filepath.IsLocal for each name|G305
FIL-03|CWE-409|expose|T|Archive or compressed data is unpacked without a limit|Unpack 10 MB that become 10 GB|io.CopyN with a limit, and count the files|G110
FIL-04|CWE-377|expose|T|Temporary file with a name that others can guess|Make a link with this name first|os.CreateTemp|G303
FIL-05|CWE-732|expose|I|File or folder can be written or read by everybody (0777, 0666, 0644 for a secret)|Inspection. Read the number|0600 for files, 0750 for folders|G301, G302, G306
FIL-06|CWE-732|rely|I|Rights written as a decimal number, such as 644 without a zero; they mean something else|Inspection. Read the number|0o644|SA9002
FIL-07|CWE-22|expose|T|Check that a path lies in a folder is done with HasPrefix, or after Clean only|Use a folder with a similar name, and ../|filepath.Rel, filepath.IsLocal or os.Root|
FIL-08|CWE-367|expose|T|File is checked first and opened later; it can change in between|Change it between the two|Open it, and check what is open|G122
FIL-09|CWE-460|rely|T|Configuration, recipe or state is written over the only copy; a power cut leaves half a file|Stop the program during the write|Write a new file, Sync, then rename|
FIL-10|CWE-400|rely|T|Whole file, message or answer from outside is read into memory without a limit|Send 1 GB|io.LimitReader, or read in parts|
FIL-11|CWE-22|run|T|Folder from outside, or one that can be empty, is deleted with everything in it|Pass an empty value and ../|A check against the one folder that is meant|
FIL-12|CWE-548|expose|T|File server shows a whole folder, with lists, hidden files or the root of the disk|Ask for /, /.git and /../|A folder only for this, and no lists|G111
FIL-13|CWE-434|run|T|Name or kind of an uploaded file is taken as sent|Send ../x and a program as .png|An own name, a list of allowed kinds and a limit|
FIL-14|CWE-665|rely|T|File opened for writing without O_TRUNC or O_APPEND; the rest of longer old content stays|Write a shorter text|O_TRUNC, or write a new file|
FIL-15|CWE-1339|rely|T|path instead of filepath, or / and \\\\ written by hand, for files on this computer|Run it on Windows|path/filepath|
CMD-01|CWE-78|run|T|Outside data reaches a shell (sh -c, cmd /c, powershell)|Pass ; echo MARKER|exec.CommandContext with the program and a list|G204, G702
CMD-02|CWE-78|run|T|Outside data chooses which program runs|Pass the name of another program|A fixed list|G204
CMD-03|CWE-88|run|T|Outside value can be read as an option by the program that is called|Pass a value that begins with -|-- before it, and a check of its form|
CMD-04|CWE-426|expose|T|Program is started by its name only, in a service or with high rights|Put a harmless program of this name first in PATH|Full path|
CMD-05|CWE-400|rely|T|Program is started without a time limit|Use one that never ends|exec.CommandContext, and WaitDelay|
CMD-06|CWE-252|rely|T|Result of a program is ignored, or its message is lost|Let it fail|Check err, and read stderr|
CMD-07|CWE-214|expose|I|Password or key is passed to a program as an argument; everybody on the computer can read it|Inspection. Read the call|Standard input, or a file with rights 0600|
CMD-08|CWE-833|rely|T|Wait before the output of StdoutPipe or StderrPipe is read to the end; output is lost or the program stands still|Use a program with much output|Read to the end first, or use Output|
CMD-09|CWE-772|rely|T|Program is started and nobody waits for it; dead processes pile up|Start many and count them|Wait, also in a goroutine|
CMD-10|CWE-454|run|T|Outside data sets an environment variable or the folder for a program|Pass PATH=... and LD_PRELOAD=...|A fixed list of names|
SQL-01|CWE-89|run|T|SQL built from outside data with + or Sprintf|Pass ' OR '1'='1|Placeholders and arguments|G201, G202, G701
SQL-02|CWE-89|run|T|Table, column or order from outside in SQL; placeholders do not work there|Pass a name that is not meant|A fixed list of names|G201
SQL-03|CWE-89|run|T|Text from outside is a condition of the library: Where, Order, Raw, Exec or First with text (GORM, sqlx)|Pass 1=1|Where("id = ?", id)|
SQL-04|CWE-772|rely|T|Query for a statement that gives no rows; the connection stays in use|Call it many times|Exec|
SQL-05|CWE-754|rely|T|sql.ErrNoRows is not told apart from a real error|Ask for a row that is not there|errors.Is(err, sql.ErrNoRows)|
SQL-06|CWE-1088|rely|T|Database is opened for each call, or has no limits for connections and time|Call it many times and count the connections|One sql.DB with SetMaxOpenConns and SetConnMaxLifetime|
SQL-07|CWE-704|rely|T|Column that can be NULL is read into a plain type; Scan fails|Store NULL|sql.Null, or a pointer|
SQL-08|CWE-319|expose|I|Database connection without TLS or without a check of the certificate (sslmode=disable, tls=skip-verify)|Inspection. Read the address|sslmode=verify-full|
SQL-09|CWE-283|rely|T|Change or delete for all rows is possible: AllowGlobalUpdate, or a condition built from an empty struct|Pass an empty condition|A condition that must be there|
SQL-10|CWE-1088|rely|T|Database call without the context of the request; it goes on when nobody waits any more|Cancel the request|QueryContext, ExecContext|noctx
SQL-11|CWE-362|rely|T|Row is read, changed in the program and written back without a transaction or a check|Do it twice at the same time|One statement, a transaction, or a version column|
INJ-01|CWE-79|run|T|HTML is written with text/template, Fprintf or + from outside data|Pass <b>MARKER</b>|html/template|G705
INJ-02|CWE-79|run|T|template.HTML, JS, URL or CSS turns off the protection for outside data|Pass <b>MARKER</b>|Leave the type out|G203
INJ-03|CWE-1336|run|T|Outside data is part of the template itself|Pass {{.}} and {{printf "%s" .}}|Fixed template, data as values|G708
INJ-04|CWE-90|run|T|LDAP search built from outside data|Pass *)(uid=*|ldap.EscapeFilter|
INJ-05|CWE-943|run|T|Query of a document or time series database built from outside data (MongoDB, InfluxQL, Flux, Redis, Elastic)|Pass {"$ne": null}, or a quote|Typed values, parameters|
INJ-06|CWE-117|expose|T|Text from outside is written to a log as it is; line breaks make false entries|Pass text with a line break|slog or another logger with fields, %q|G706
INJ-07|CWE-93|run|T|Outside data in a mail, in a command of a text protocol, or in a raw header|Pass a line break and a second command|Remove line breaks, and check the form|G707
INJ-08|CWE-74|expose|T|Address (URL) built from outside parts without escaping|Pass ?, & and /../|url.Values, url.PathEscape, JoinPath|G125
WEB-01|CWE-400|rely|T|HTTP server without time limits; slow senders hold all connections|Open many connections and send one byte per minute|http.Server with ReadHeaderTimeout, ReadTimeout, WriteTimeout and IdleTimeout|G112, G114
WEB-02|CWE-400|rely|T|Size of a request is not limited|Send 1 GB|http.MaxBytesReader|G120
WEB-03|CWE-601|run|T|Redirect to an address from outside|Pass https://example.org and //example.org|Only paths of this site, or a list|G710
WEB-04|CWE-942|expose|T|CORS lets every site read answers, with cookies or by repeating the Origin|Send an Origin that nobody knows|A list of sites|
WEB-05|CWE-352|run|T|Changes something with GET, or takes a form without protection against requests of other sites|Call it with GET, and from another site|POST with a token, or http.CrossOriginProtection|G121
WEB-06|CWE-614|expose|I|Cookie without Secure, HttpOnly or SameSite|Inspection. Read the cookie|All three|G124
WEB-07|CWE-705|rely|T|After http.Error, Redirect or an answer of a framework the function goes on; it does what it just refused|Send a request that is refused, and look what happens|return|
WEB-08|CWE-394|rely|T|Status or header is set after the first byte of the answer; it has no effect|Look at status and header of the answer|Header, WriteHeader, then Write|
WEB-09|CWE-489|expose|I|Profiling or debug pages (net/http/pprof, expvar) are open on the same server|Inspection. Ask for /debug/pprof/|An own port on 127.0.0.1, or a build without it|G108
WEB-10|CWE-918|run|T|Server fetches an address from outside|Pass http://127.0.0.1 and http://169.254.169.254|A list of hosts, and a check of the address in Dialer.Control|G107, G704
WEB-11|CWE-348|expose|T|Address of the caller taken from X-Forwarded-For or a similar header that everybody can send|Send the header|Only from a known proxy|
WEB-12|CWE-209|expose|T|Text of an internal error goes to the caller|Cause an error and read the answer|A short message with a number, details in the log|
WEB-13|CWE-1385|run|T|WebSocket accepts every origin|Connect from another site|A list of origins|
WEB-14|CWE-489|expose|I|Framework runs in debug mode, or trusts every proxy|Inspection. Read the start|gin.ReleaseMode, SetTrustedProxies|
WEB-15|CWE-672|rely|T|Value of a request is kept after the handler ended, and the framework uses its memory again (fiber, fasthttp, gin.Context in a goroutine)|Send two requests and compare|utils.CopyString, c.Copy()|
WEB-16|CWE-650|rely|T|Handler changes something and does not look at the method of the request|Send GET and HEAD|"POST /path" in the pattern, or a check|
WEB-17|CWE-404|rely|T|Server ends at once and cuts off running requests, or its error is never seen|Stop it during a request|Shutdown with a context, and check the error of ListenAndServe|
WEB-18|CWE-1108|expose|I|Routes go to http.DefaultServeMux, where every imported package can add its own|Inspection. Read the start|http.NewServeMux|
ACC-01|CWE-306|expose|T|Request that changes something, or shows data of the plant, is answered without a login|Send it without a login|One check for all routes, with named exceptions|
ACC-02|CWE-208|expose|T|Password, token or signature compared with == or bytes.Equal|Inspection of the line, and compare the times|subtle.ConstantTimeCompare, hmac.Equal|G409
ACC-03|CWE-1392|expose|I|Default login that is the same on every installation|Inspection. Read the value, and change the login|A login that is set at the start|
ACC-04|CWE-347|expose|T|JWT is read without checking its signature or its method|Send a token with alg none, and one with another key|Parse with WithValidMethods and the right key|
ACC-05|CWE-613|expose|T|JWT without an end, or its end, issuer and audience are not checked|Use an old token|exp, iss and aud, and check them|
ACC-06|CWE-330|expose|T|Session number or token can be guessed: math/rand, time or a counter|Make 1,000 and compare|crypto/rand, 32 bytes|G404
ACC-07|CWE-290|expose|T|Right, role or user is taken from a header, cookie or field that the caller sends|Send another role|From the session on the server|
ACC-08|CWE-287|expose|T|Error of a login or right check does not stop the function|Let the check fail with an error|return when anything is not sure|
ACC-09|CWE-319|expose|I|Login goes over the network without TLS (Basic, form, FTP, Telnet, LDAP)|Inspection. Read the address|TLS|
ACC-10|CWE-863|expose|T|Path is compared as text before the router cleans it; //admin and /x/../admin get past|Ask for //admin and /x/../admin|One check around the handler itself|
ACC-11|CWE-287|expose|T|SSH server decides in PublicKeyCallback who somebody is, and keeps the last key that was only offered|Offer the key of another person first, and log in with an own one|Permissions of the connection|G408
NET-01|CWE-1088|rely|T|HTTP call without a time limit: http.Get, http.DefaultClient or a Client without Timeout|Use a server that never answers|http.Client{Timeout: ...}, or a context|noctx
NET-02|CWE-1088|rely|T|Connection is opened without a time limit|Use an address that never answers|net.Dialer with Timeout|
NET-03|CWE-1088|rely|T|Reads from a connection without a deadline; a partner that is gone stops it forever|Cut the cable, or stop the partner|SetReadDeadline before each read|
NET-04|CWE-1327|expose|I|Server listens on all networks of the computer|Inspection. Read the address|The one address that needs it|G102
NET-05|CWE-835|rely|T|Accept loop ends, or runs without a pause, after an error|Use up the open files|Wait and go on for passing errors, end for others|
NET-06|CWE-1284|run|T|Length field of a message decides about memory or a read without a limit|Send the largest length|A limit from the protocol|
NET-07|CWE-130|rely|T|One Read is taken for a whole message; TCP gives any part of it|Send the message in two halves|io.ReadFull, or read until the length is reached|
NET-08|CWE-400|rely|T|Tries again at once and without end|Turn the partner off and count the tries|Longer and longer waits with a random part, and a limit|
NET-09|CWE-346|expose|T|UDP message is believed because of its sender address, or answered with more than it brought|Send one with a false address|A login or key in the message|
NET-10|CWE-319|expose|I|Control or login over a protocol without protection: Telnet, FTP, TFTP, HTTP, plain TCP|Inspection. Read the address|SSH, HTTPS, or a separate network|
NET-11|CWE-770|rely|T|Number of connections is not limited|Open 10,000|A limit, such as netutil.LimitListener|
NET-12|CWE-319|expose|I|gRPC without TLS (insecure.NewCredentials, WithInsecure)|Inspection. Read the options|credentials.NewTLS|G402
NET-13|CWE-306|expose|T|gRPC server without a check of the caller for each call|Call it without a login|An interceptor for all methods|
NET-14|CWE-252|rely|T|Result of SetDeadline, SetReadDeadline or SetKeepAlive is thrown away, or the deadline is set once for all reads|Let the partner be slow on the second message|Set it before each read|
NET-15|CWE-1339|rely|T|Host and port are joined with : by hand; an IPv6 address does not work|Use ::1|net.JoinHostPort|vet hostport
TLS-01|CWE-295|expose|T|Certificate of the partner is not checked (InsecureSkipVerify)|Use a certificate that nobody knows|RootCAs with the own CA|G402
TLS-02|CWE-327|expose|I|Old TLS or SSL version is allowed|Inspection. Read MinVersion|tls.VersionTLS12 or newer|G402
TLS-03|CWE-295|expose|T|Own check of the certificate says yes to everything, or to the wrong thing|Use a certificate that nobody knows|x509.Certificate.Verify with roots and name|
TLS-04|CWE-327|expose|I|Weak cipher suite is chosen|Inspection. Read CipherSuites|Leave it out; Go chooses well|G402
TLS-05|CWE-322|expose|T|Key of an SSH server is not checked (InsecureIgnoreHostKey)|Use a server with another key|knownhosts.New, or ssh.FixedHostKey|G106
TLS-06|CWE-295|expose|T|Client certificate is asked for, but not checked|Use a client with another certificate, and with none|tls.RequireAndVerifyClientCert with ClientCAs|
TLS-07|CWE-532|expose|I|Keys of TLS connections are written to a file (KeyLogWriter)|Inspection. Read the line|Remove it|
TLS-08|CWE-298|rely|T|Nobody notices that a certificate ends; the plant stands still that day|Use one that ends tomorrow|Check NotAfter, and warn weeks before|
TLS-09|CWE-297|expose|T|Name of the partner is not checked, or an empty ServerName hides the error|Use a valid certificate of another host|ServerName|
TLS-10|CWE-295|expose|T|VerifyPeerCertificate is used for a check of its own; it does not run when a connection is resumed|Connect twice with a session ticket|VerifyConnection|G123
CRY-01|CWE-328|expose|I|MD5 or SHA-1 protects something|Inspection. Read what depends on it|SHA-256, or HMAC|G401, G501, G505
CRY-02|CWE-327|expose|I|DES, 3DES, RC4, Blowfish or an own cipher|Inspection. Read the line|AES-GCM|G401, G405, G406, G502, G503
CRY-03|CWE-327|expose|T|Blocks are encrypted one by one (ECB)|Encrypt two equal blocks|cipher.NewGCM|
CRY-04|CWE-338|expose|T|math/rand makes a key, password, token or nonce|Make 1,000 and compare|crypto/rand|G404
CRY-05|CWE-323|expose|T|Nonce or IV is fixed, used twice, or taken from a counter that starts again|Encrypt twice and compare|A new one from crypto/rand each time, or NewGCMWithRandomNonce|G407
CRY-06|CWE-353|expose|T|Encrypted without a check for changes (CBC, CTR, CFB, OFB)|Change one byte and decrypt|AES-GCM|
CRY-07|CWE-916|expose|I|Password stored with a fast hash, or with a low cost|Inspection. Read the line|argon2id, scrypt, or bcrypt with cost 12|
CRY-08|CWE-326|expose|I|Key is too short: RSA below 2048 bits, or a curve below 224|Inspection. Read the number|3072 bits, or P-256|G403
CRY-09|CWE-252|expose|T|Error of crypto/rand is ignored; before Go 1.24 the key can stay empty|Let the read fail with an older Go|Check it, and stop|
CRY-10|CWE-327|expose|I|RSA with PKCS #1 v1.5 for encryption|Inspection. Read the line|OAEP|
CRY-11|CWE-354|expose|I|Checksum such as CRC used as protection against people|Inspection. Read what depends on it|HMAC|
CRY-12|CWE-916|expose|I|Key made from a password without a function for this, or with few rounds|Inspection. Read the line|argon2id or scrypt with a salt|
CRY-13|CWE-331|expose|T|bcrypt cuts the password off or refuses it after 72 bytes|Use two passwords that differ after 72 bytes|Limit the length and say so, or argon2id|
SEC-01|CWE-798|expose|I|Password, key or token in the source|Inspection. Read the line, and change the secret|A key store, or a file with rights 0600|G101
SEC-02|CWE-532|expose|T|Secret is written to a log or an error|Log in and read the log|Leave it out, or a type whose String hides it|
SEC-03|CWE-522|expose|I|Secret in an address, a query or a command line|Inspection. Read the line|Header, or standard input|
SEC-04|CWE-540|expose|I|go:embed puts a key, password or whole folder with hidden files into the program|Inspection. Read the pattern, and look into the built file|Read it at the start|
SEC-05|CWE-798|expose|I|Secret is set at build time with -ldflags -X; it can be read in the built file|Inspection. Run strings on the file|Read it at the start|
SEC-06|CWE-526|expose|I|All environment variables are shown or logged|Inspection. Read the line|Only the ones that are needed|
SEC-07|CWE-522|expose|T|Struct with a password, key or token is written as JSON, YAML or into an answer with this field|Ask for the record|json:"-", or an own struct for the answer|G117
LOG-01|CWE-489|expose|I|Print for testing is left in the program|Inspection. Read the line|Remove it, or a logger with levels|
LOG-02|CWE-400|rely|T|Log grows without a limit until the disk is full|Run it with many messages|Rotation, or the journal of the system|
LOG-03|CWE-778|expose|I|Refused login or right is not written down|Inspection. Read the path|Who, what, from where, and when|
LOG-04|CWE-215|expose|I|Stack or inside of the program goes to the caller (debug.Stack, %+v)|Inspection. Read what is sent|Only to the log|
LOG-05|CWE-705|rely|T|Logger ends the program or panics with the wrong function (Fatal, Panic) for an error that can be handled|Cause the error|Error|
SCD-01|CWE-862|expose|T|Write to the plant is reached from outside without checking who asks|Send the write without a login|Check the right for each point|
SCD-02|CWE-20|rely|T|Setpoint, recipe or limit from outside is written without a check of range, unit and state|Pass a value above the range|Check range, rate and state first|
SCD-03|CWE-754|rely|T|Value is used without looking at its quality or age|Give a value with bad quality, and an old one|Check quality and time first|
SCD-04|CWE-778|expose|I|Change to the plant leaves no record of who, what, old and new value|Inspection. Read the function|A record for each change|
SCD-05|CWE-400|rely|T|Values, events or alarms are lost when the partner is gone and the store is full or missing|Cut the connection for an hour|Store on disk with a limit, and report what was dropped|
SCD-06|CWE-693|expose|I|Alarm is switched off, hidden or acknowledged by the program|Inspection. Read the function|Only a person, with a reason and an end time|
SCD-07|CWE-672|rely|T|Command is kept while the connection is down, or by the broker, and carried out later|Cut the connection, send the command, connect again|Drop old commands, clean session, no retained commands|
SCD-08|CWE-682|rely|T|Values of the plant are stored with local time or without a zone|Store values in the night of the change|UTC, and the time of the device|
SCD-09|CWE-749|expose|I|Program loads, stops, starts or resets a controller without a person who confirms|Inspection. Read the function|A named person confirms, on a copy first|
SCD-10|CWE-755|rely|T|One device that does not answer stops the reading of all others|Turn one device off|A goroutine and a time limit for each device|
PRT-01|CWE-306|expose|I|OPC UA with security mode or policy None, or an anonymous login|Inspection. Read the options|SignAndEncrypt, certificates and named users|
PRT-02|CWE-754|rely|T|Status code of an OPC UA value or write is ignored; the call itself gives no error|Write to a node that refuses|Check the status of each result|
PRT-03|CWE-306|expose|I|Protocol without a login writes to a controller: Modbus, S7, BACnet, EtherNet/IP, IEC 104, DNP3, FINS|Inspection. Read the function and the network|Separate network, a firewall that lets only this computer write, limits in the controller|
PRT-04|CWE-682|rely|T|Register is off by one, or bytes and words are in the wrong order|Read a known value|Test each address with a known value|
PRT-05|CWE-319|expose|I|MQTT or NATS without TLS, or without a login|Inspection. Read the address and options|tls://, and an account for each device|
PRT-06|CWE-668|expose|I|MQTT takes commands from # or + topics, or from any sender|Inspection. Read the topic|The exact topics, and rights on the broker|
PRT-07|CWE-20|rely|T|Message from a device or broker is used without a check of length, type and range|Send a short message and a wrong one|Check all three before use|
PRT-08|CWE-252|rely|T|Token of an MQTT publish or subscribe, or the error of a protocol library, is not looked at|Cut the connection and publish|token.WaitTimeout and token.Error|
PRT-09|CWE-662|rely|T|One connection to a device used by several goroutines|Read from four goroutines|One lock or queue for each connection|
PRT-10|CWE-798|expose|I|Default community or login of a device: SNMP public or private, or the login from the manual|Inspection. Read the line, and change the login|SNMPv3, and an own login|
PRT-11|CWE-1088|rely|T|Serial port, bus or device is read without a time limit; one lost answer stops the program|Pull the cable|ReadTimeout, and check for 0 bytes|
PRT-12|CWE-672|rely|T|After a lost answer the next request reads the late answer of the one before|Delay one answer|Empty the input, and compare number, unit and function of the answer|
PRT-13|CWE-693|expose|I|MQTT last will is missing for a device or gateway whose loss matters|Inspection. Read the options|SetWill, and an alarm when it arrives|
SAF-01|CWE-1384|rely|I|Program writes to a safety controller, a bypass, a force or a safety limit|Inspection. A person with responsibility for functional safety looks at it|Read only. Changes go through the safety system and its procedure|
SAF-02|CWE-693|rely|T|Interlock, permissive or emergency stop is made in this program|Stop the program and look at the equipment|In the controller or safety system, never in a Go program|
SAF-03|CWE-754|rely|T|Output keeps its last value when the program ends, panics or loses the connection|Stop the program during a run|Safe state in the device, with a watchdog there|
SAF-04|CWE-754|rely|T|Heartbeat or watchdog is written by its own goroutine or ticker, also when the real work stands still|Stop the work, and look at the heartbeat|Write it from the work itself|
SAF-05|CWE-665|rely|T|Output is written at the start, before the real state was read|Start the program while the plant runs|Read first, then take over|
SAF-06|CWE-691|rely|T|Several commands that belong together are sent without looking whether each one worked|Let the second one fail|Check each step, and a way back|
SAF-07|CWE-1339|rely|T|Limit compared with the wrong sign or without a tolerance, so that it switches at the wrong place|Test just below, at, and just above the limit|Compare as in the specification, with hysteresis|
SAF-08|CWE-1384|rely|I|Ticker, Sleep or the garbage collector decides about time for control; a ticker drops beats when the work is late|Inspection. Read what depends on the time|In the controller|
SAF-09|CWE-682|rely|T|Two units mixed: bar and psi, Celsius and Fahrenheit, seconds and milliseconds|Pass a known value and compare|One unit inside, turned at the border, with the unit in the name|
SAF-10|CWE-1384|rely|I|Simulation, test mode or override can be switched on in the running system, and nothing shows it|Inspection. Read the switch|Only with a key, on the screen, with an end time|
SAF-11|CWE-223|rely|T|Command is reported as done before the equipment answered|Let the equipment not move|Wait for the feedback, with a time limit|
SAF-12|CWE-1384|rely|I|Text, number or decision of an AI model goes to the plant without a person or a fixed limit in between|Inspection. Follow the value|Fixed limits in the controller, and a person who confirms|
TNY-01|CWE-662|rely|T|Variable shared with an interrupt function without volatile, atomic or a lock (TinyGo)|Run it on the device under load|runtime/volatile, or interrupt.Disable around it|
TNY-02|CWE-833|rely|I|Interrupt function waits, prints, uses a channel or asks for memory (TinyGo)|Inspection. Read the function|Set a flag, and work in main|
TNY-03|CWE-835|rely|T|Small device without a watchdog, or the watchdog is fed in a place that also runs when the work stands still|Stop the work|machine.Watchdog, fed from the work|
TNY-04|CWE-319|expose|I|Wi-Fi password, key or certificate in the code of a device|Inspection. Read the line, and change it|Protected storage of the device|
TNY-05|CWE-665|expose|I|Pin, relay or bus written without a known state for start and end|Inspection. Read start and end|Safe level first, before the pin becomes an output|
TNY-06|CWE-704|rely|I|Program counts on something that TinyGo does in another way: recover, goroutines on several cores, reflect, size of int|Inspection. Read the target|A test on the device|
PKG-01|CWE-1395|expose|I|Module with a known vulnerability|Inspection. Read the advisory; govulncheck says whether it is reached|The fixed version|
PKG-02|CWE-506|expose|I|Module that is known as malicious, or taken back by its maker (retract)|Inspection. Stop using it, and look what it did|Another version or module|
PKG-03|CWE-1357|expose|I|replace points to a folder, a fork or another module|Inspection. Read who cares for it|The original, or a written decision|
PKG-04|CWE-494|expose|I|go.sum is missing, or lacks entries of go.mod|Inspection. Run go mod verify|go mod tidy, and store both files|
PKG-05|CWE-494|expose|I|Checks of modules are turned off: GONOSUMDB, GONOSUMCHECK, GOFLAGS=-insecure, GOINSECURE, GONOSUMDB=*, GOSUMDB=off|Inspection. Read the setting|Only for own modules, with GOPRIVATE|
PKG-06|CWE-1357|rely|I|Module without a version: pseudo-version, branch, or @latest in a script|Inspection. Read the line|A tagged version|
PKG-07|CWE-1104|expose|I|Module that gets no fixes any more, or whose maker names another one|Inspection. Read its page|One that is cared for|
PKG-08|CWE-1357|rely|I|vendor folder and go.mod do not say the same|Inspection. Run go mod verify and go mod vendor|go mod vendor again, and compare|
PKG-09|CWE-1104|expose|I|Packages of an old time: GOPATH, Godeps, dep, glide, govendor|Inspection. Read the folder|go.mod|
PKG-10|CWE-427|run|I|Private module can be answered by the public proxy, or its name is sent there|Inspection. Read GOPRIVATE and GOPROXY|GOPRIVATE for own names|
PKG-11|CWE-319|run|I|Module proxy or source without TLS|Inspection. Read GOPROXY and the import paths|https|
BLD-01|CWE-489|expose|I|Released with debug or test tags, or with -race|Inspection. Read the build|A release build without them|
BLD-02|CWE-78|run|I|go:generate, Makefile or pipeline downloads and starts something without a check|Inspection. Read the line|Fixed version and hash|
BLD-03|CWE-250|expose|I|Container runs as root, or on an image without a version or without fixes|Inspection. Read the Dockerfile|USER, a small image such as distroless, with a digest|
BLD-04|CWE-1104|expose|I|Built with a version of Go that gets no fixes|Inspection. Read go.mod, Dockerfile and pipeline|A supported version, after a test|
BLD-05|CWE-1127|rely|I|Checks are turned off: -vet=off, nolint or #nosec without a reason|Inspection. Read the line|Only for one line, with a reason|
BLD-06|CWE-1053|rely|I|Tests never run with -race although goroutines share data|Inspection. Read the pipeline|go test -race|
BLD-07|CWE-1007|rely|I|File for one system or processor only, and the others get nothing or another behavior without a word|Inspection. Read the build lines|A file for the rest that reports it|
BLD-08|CWE-668|expose|I|Built file shows folders and names of the build computer|Inspection. Read the built file|-trimpath|
BIN-01|CWE-1104|expose|I|Compiled file made with a version of Go that gets no fixes|Inspection. Read the list|Build again with a supported version|
BIN-02|CWE-1395|expose|I|Compiled file contains a module version with a known vulnerability|Inspection. Read the advisory|The fixed version|
BIN-03|CWE-1357|expose|I|Compiled file contains modules that were replaced, or was built from changed source|Inspection. Read the list|A build from a tagged version|
BIN-04|CWE-489|expose|I|Compiled file was built for tests: -race, coverage, or debug tags|Inspection. Read the list|Release build|
BIN-05|CWE-1007|rely|I|Compiled file does not say what is in it|Inspection. Ask the maker|A list of components, or a build with module data|
OLD-01|CWE-1104|expose|I|go line in go.mod names an old version, so old behavior stays on|Inspection. Read the line|A supported version, after a test|
OLD-02|CWE-477|rely|I|Function that Go calls deprecated|Inspection. Read the note in its documentation|The one named there|SA1019
OLD-03|CWE-1104|expose|I|Setting that brings back an old, unsafe behavior (GODEBUG, //go:debug)|Inspection. Read the setting|Remove it, after a test|
OLD-04|CWE-474|rely|I|Uses something that is newer than the version in the go line; it does not build there|Inspection. Read the version|A newer go line, or another function|vet stdversion
OLD-05|CWE-477|rely|I|Behavior changed between versions: loop variables (1.22), timers (1.23), rand.Seed (1.20, 1.24), relative programs (1.19)|Inspection. Test it with both versions|Code that does not depend on it|
OLD-06|CWE-477|rely|I|Old way to write a build line, import or package (// +build only, golang.org/x/net/context)|Inspection. Read the line|//go:build, context|
OLD-07|CWE-1104|expose|I|System or processor that current Go no longer supports, so the program stays on an old Go|Inspection. Read the targets|A plan for the change|
RUN-01|CWE-400|rely|I|Program in a container or on a small device without a limit for memory (GOMEMLIMIT), or with GOGC=off|Inspection. Read the start|GOMEMLIMIT below the limit of the container|
RUN-02|CWE-1007|rely|I|Service does not start again after a panic, or starts again without a pause|Inspection. Read the unit or container|Restart=on-failure with RestartSec|
QLT-01|CWE-1121|rely|I|Function with too many ways through it|Inspection. Count the branches|Split it|gocyclo
QLT-02|CWE-1080|rely|I|File or function is very long|Inspection. Count the lines|Split it|funlen
QLT-03|CWE-561|rely|I|Code that never runs|Inspection. Read the line|Remove it|vet unreachable
QLT-04|CWE-563|rely|I|Value is set and never used|Inspection. Read the line|Remove it, or use it|SA4006
QLT-05|CWE-1041|rely|I|The same code in several places|Inspection. Compare the places|One function|dupl
QLT-06|CWE-1071|rely|I|Empty block|Inspection. Read the line|Remove it, or say why it is empty|SA9003
QLT-07|CWE-546|rely|I|TODO, FIXME or HACK about security, safety or data in released code|Inspection. Read the note|Do it, or make an entry in the list of open points|
QLT-08|CWE-1064|rely|I|Function with too many parameters|Inspection. Count them|A struct for what belongs together|
QLT-09|CWE-1059|rely|I|Function that is not finished: panic("not implemented"), or it only returns nil|Inspection. Read it|Finish it, or return an error that says so|
QLT-10|CWE-1053|rely|I|Tests are skipped, or a test checks nothing|Inspection. Read the test|A test that can fail|
QLT-11|CWE-1106|rely|I|Number without a name that decides about a limit, time or address of the plant|Inspection. Read the line|A named constant with its unit|
QLT-12|CWE-1007|expose|I|Letters that change the direction of the text or cannot be seen; the code reads differently from what runs|Inspection. Look at the line in hex|Remove them|G116
ANA-01|CWE-710|rely|I|Finding of another analyzer|See its rule|See its rule|
"""
RULES, KIND, PROOF, REPAIR, NEAREST, INSPECTION = {}, {}, {}, {}, {}, set()
for _row in TABLE.strip().split("\n"):
    _p = [x.replace("\0", "|") for x in _row.replace("\\|", "\0").split("|")]
    if len(_p) != 8:
        raise ValueError(f"row with {len(_p)} parts: {_row[:80]}")
    _rid = "GO-" + _p[0]
    if _rid in RULES:
        raise ValueError(f"{_rid} twice")
    RULES[_rid] = (_p[1], _p[4])
    KIND[_rid], PROOF[_rid], REPAIR[_rid] = _p[2], _p[5], _p[6]
    if _p[7]:
        NEAREST[_rid] = _p[7]
    if _p[3] == "I":
        INSPECTION.add(_rid)


def standards():
    out = ["# Checks and other analyzers", "", "Which rule of staticcheck (`SA`), gosec (`G`), go vet (`vet`) or another linter covers the same topic as each check. Use it to plan a review, to turn on the matching rule in a build, or to explain a finding to a team that works with them.", "",
           "It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule, and the rule finds cases that the check does not.", "",
           "| Check | Defect | Nearest rule |", "|---|---|---|"]
    out += [f"| {k} | {RULES[k][1].replace('|', '&#124;').replace('<', '&lt;')} | {v} |" for k, v in NEAREST.items()]
    rest = [r for r in RULES if r not in NEAREST]
    out += ["", f"{len(NEAREST)} of {len(RULES)} checks have a close match. The others are about plants, protocols, settings, compiled files or age, or about mistakes that we know no rule of these tools for: {', '.join(rest)}.", "",
            "This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`."]
    return "\n".join(out) + "\n"


def page():
    def esc(x):
        return x.replace("|", "\\|").replace("<", "&lt;")
    out = ["# Checks", "", f"The {len(RULES)} checks the tools make by themselves. For each one: what is wrong, what to observe in a test, and in which direction to repair it. "
           "\"Inspection\" means the line, the build, the setting or the compiled file settles the question and no test is needed.", "",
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
