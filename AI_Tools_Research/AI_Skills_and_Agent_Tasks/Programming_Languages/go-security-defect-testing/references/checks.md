# Checks

The 390 checks the tools make by themselves. For each one: what is wrong, what to observe in a test, and in which direction to repair it. "Inspection" means the line, the build, the setting or the compiled file settles the question and no test is needed.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.

## Errors

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-ERR-01 | Error of a call is thrown away, so a failed write, command or change goes unnoticed (CWE-252) | Let the call fail and look at what the program says | Check it, and pass it on with fmt.Errorf and %w |
| GO-ERR-02 | Error is put into _ although the result is used or matters (CWE-252) | Let the call fail | Check it |
| GO-ERR-03 | Error is overwritten before anybody looked at it (CWE-390) | Let the first call fail and the second one work | Check it after each call |
| GO-ERR-04 | New err, or another new variable, in an inner block (:=) hides the outer one, so the function goes on with the old value (CWE-391) | Let the inner call fail and look at what comes back | = with the outer err, or return at once |
| GO-ERR-05 | Result is used before the error is checked; it is nil or half filled when the call failed (CWE-754) | Let the call fail | Check the error first |
| GO-ERR-06 | Another error variable is checked than the one that was just set (CWE-754) | Let the last call fail | Check the right one |
| GO-ERR-07 | Error is found, and then nil or success is returned (CWE-391) | Let the call fail and look at the answer | Return the error |
| GO-ERR-08 | Error compared with == or !=, which fails as soon as somebody wraps it with %w (CWE-697) | Wrap the error and compare again | errors.Is |
| GO-ERR-09 | Type of an error read with .(T) or a type switch, which fails as soon as it is wrapped (CWE-704) | Wrap the error and try again | errors.As |
| GO-ERR-10 | Error joined into a text with %v or %s, so callers cannot ask what it was (CWE-755) | Inspection. Read who asks for the kind of error | %w |
| GO-ERR-11 | Error is only written to the log, and the program goes on with a value that does not exist (CWE-390) | Let the call fail and look at what happens next | return, continue, or a safe default |
| GO-ERR-12 | Kind of an error decided by its text (CWE-697) | Change language, version or path in the text | errors.Is, errors.As, or a code |
| GO-ERR-13 | Close of a file that was written is not checked; a full disk shows only there (CWE-252) | Write to a full disk | Check Close, and Sync for data that must survive |
| GO-ERR-14 | Loop over rows or lines ends early after an error, and nobody asks for it: rows.Err, scanner.Err (CWE-754) | Cut the connection in the middle, or pass a line above 64 KB | Check Err after the loop |
| GO-ERR-15 | Nil pointer of an own error type returned as error; it is not equal to nil (CWE-697) | Take the path without an error and compare with nil | return nil, and error as the type of the variable |
| GO-ERR-16 | New error is made and then neither returned nor used (CWE-390) | Run that path | return it |
| GO-ERR-17 | Error is wrapped although it is nil here, so success looks like a failure or the cause is lost (CWE-682) | Run that path | Use the error that is not nil |
| GO-ERR-18 | Check for an error is the wrong way round (CWE-480) | Let the call work, and let it fail | err != nil for the failure |
| GO-ERR-19 | Read gives data and an error together, and the data is thrown away (CWE-754) | Use a reader that gives the last bytes together with io.EOF | Use the n bytes first, then look at the error |
| GO-ERR-20 | Value for the caller is returned together with an error that nobody can tell apart from success, such as 0 or an empty text without an error (CWE-755) | Let the call fail and look at the result | Return the error too |
| GO-ERR-21 | errors.As with a target that is not a pointer to an error type; it panics (CWE-670) | Run the line | &target |

## Panic and recover

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-PAN-01 | panic for an error that the caller could handle; it ends the whole program (CWE-248) | Pass the input or answer that causes the error | Return an error |
| GO-PAN-02 | log.Fatal, os.Exit or panic below main ends the whole program at once; no defer runs and outputs stay as they are (CWE-705) | Run that path and look at files and outputs | Return an error, and end in main after everything is in a safe state |
| GO-PAN-03 | recover is not called directly by the deferred function, so it does nothing (CWE-248) | Make a panic | defer func() { if r := recover(); r != nil { ... } }() |
| GO-PAN-04 | recover hides every panic without a word (CWE-390) | Make a panic and look at the log | Write the value and the stack, and end what cannot go on |
| GO-PAN-05 | Goroutine works on outside data without recover; one panic there stops the whole program (CWE-248) | Pass data that makes it panic | recover in the goroutine, with a report and a restart |
| GO-PAN-06 | Must function with a value from outside; it panics when the value is wrong (CWE-248) | Pass a wrong value | The form without Must, and check the error |
| GO-PAN-07 | Type assertion without the second value on data that can have another type; it panics (CWE-476) | Pass another type | v, ok := x.(T) |

## Nil

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-NIL-01 | Write into a map that was never made; it panics (CWE-476) | Run the line | make, or a literal |
| GO-NIL-02 | Function gives nil without an error for this case, and the caller uses the result (CWE-476) | Take that case | Return an error such as ErrNotFound, or check for nil |
| GO-NIL-03 | Checked for nil, and used on the path where it is nil (CWE-476) | Pass nil | return, or use it only in the other branch |
| GO-NIL-04 | Used first, and only then checked for nil (CWE-476) | Pass nil | Move the check up |
| GO-NIL-05 | Check for nil joined with the wrong operator, so the second half runs with nil (CWE-476) | Pass nil | && for "not nil and", \|\| for "nil or" |
| GO-NIL-06 | Entry of a map is used without asking whether it is there; a missing pointer is nil (CWE-476) | Ask for a key that is not there | v, ok := m[k] |
| GO-NIL-07 | Function in a field or variable is called without checking that somebody set it (CWE-476) | Leave it empty | Check for nil, or set a default |
| GO-NIL-08 | Pointer field of data from outside is used without checking that the sender filled it (CWE-476) | Leave the field out | Check for nil, and say what is missing |
| GO-NIL-09 | Channel that was never made is read or written; it waits forever (CWE-833) | Run the line with a time limit | make(chan T) |
| GO-NIL-10 | Interface compared with nil although a nil pointer is inside; the check says "there", and the use panics (CWE-476) | Put a nil pointer into it | Do not store nil pointers in interfaces; check before |

## Numbers and sizes

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-NUM-01 | Calculation with a value from outside can overflow, and Go goes on with the wrong number (CWE-190) | Pass values near the end of the range | Check the range first |
| GO-NUM-02 | Value from outside cut off by a conversion to a smaller or signed type (CWE-197) | Pass a value above the smaller range | Check the range first, or strconv.ParseInt with the right size |
| GO-NUM-03 | Subtraction of unsigned numbers goes below zero and becomes a very large number (CWE-191) | Pass a smaller first value | Compare first, or use a signed type |
| GO-NUM-04 | Product is calculated in a small type and only then converted to a large one (CWE-190) | Use values above the smaller range | Convert one side first |
| GO-NUM-05 | Division or remainder by a value that can be zero; whole numbers panic, decimal numbers become infinite (CWE-369) | Pass zero | Check it first, and say what the result is then |
| GO-NUM-06 | Whole numbers divided, and the result then made a decimal number (CWE-681) | Divide 1 by 2 | float64(a) / float64(b) |
| GO-NUM-07 | Decimal numbers compared with == or != (CWE-1077) | Compare 0.1 + 0.2 with 0.3 as variables | Compare with a tolerance |
| GO-NUM-08 | Number read from text or a device without a check for NaN or infinity, and then used as a limit, setpoint or money (CWE-754) | Pass NaN and Inf | math.IsNaN, math.IsInf, then the range |
| GO-NUM-09 | Comparison with NaN, which is always false (CWE-682) | Run the line | math.IsNaN |
| GO-NUM-10 | Byte shifted before it is made larger; the upper bits are lost (CWE-1335) | Use 0x12 and 0x34 | uint16(b[0])&lt;&lt;8, or encoding/binary |
| GO-NUM-11 | Decimal number converted to a whole number that cannot hold it; the result differs between processors (CWE-681) | Pass 1e20, -1 and NaN | Check the range first |
| GO-NUM-12 | Number read with one size and stored in another: ParseInt(s, 10, 64) into int32, or Atoi into int16 (CWE-681) | Pass 70000 | The same size in ParseInt |
| GO-NUM-13 | ^ used as "to the power of"; in Go it is exclusive or (CWE-480) | Run the line | 1 &lt;&lt; n, or math.Pow |
| GO-NUM-14 | Comparison that is always true or always false for this type, such as an unsigned number below zero (CWE-571) | Inspection. Read the line | Compare with what was meant |
| GO-NUM-15 | Conversion to int cuts off the digits after the point, where rounding was meant (CWE-682) | Convert 2.9 | math.Round |
| GO-NUM-16 | int holds a value that needs 64 bits; on a 32-bit controller it is cut off (CWE-1339) | Build for GOARCH=arm or 386 and run it | int64 |
| GO-NUM-17 | Shift by as many bits as the type has, or more; the result is 0 or -1 (CWE-1335) | Run it | Correct the constant, or use a larger type |

## Text and patterns

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-STR-01 | Text cut or read at a byte position, which can fall into the middle of a letter (CWE-135) | Use a name with ä and € | []rune, or utf8.DecodeRuneInString |
| GO-STR-02 | string(number) gives the letter with this number, not the number as text (CWE-704) | Run it with 65 | strconv.Itoa |
| GO-STR-03 | Result of a text, time or slice function is thrown away; the value itself does not change (CWE-252) | Run it and look at the value | Store the result |
| GO-STR-04 | Trim, TrimLeft or TrimRight with a word; it removes every one of these letters (CWE-628) | Trim "abc" from "cabbage" | TrimPrefix, TrimSuffix |
| GO-STR-05 | Check with a regular expression that is not tied to start and end, so the rest of the text is free (CWE-625) | Pass good text with something added | ^ and $ |
| GO-STR-06 | Text from outside used as a regular expression (CWE-625) | Pass ( and a pattern with large counts | regexp.QuoteMeta, and a limit for the length |
| GO-STR-07 | Regular expression is compiled again for each call or round (CWE-1050) | Measure the time | Once, in a package variable |
| GO-STR-08 | Format text and values do not fit: too many, too few, or another kind (CWE-685) | Run the line and look for %! | One place of the right kind for each value |
| GO-STR-09 | Text from outside used as the format of Printf, Errorf or a logger (CWE-134) | Pass %d%s%! | Fixed format, with the text as a value |
| GO-STR-10 | Text built with + in a loop; time grows with the square of the length (CWE-1046) | Measure 10,000 and 20,000 rounds | strings.Builder |
| GO-STR-11 | Part of strings.Split or Fields is read without checking how many there are; it panics (CWE-129) | Pass text without the separator | Check len, or strings.Cut |
| GO-STR-12 | Result of Index is used as a position without checking for -1; it panics or cuts at the wrong place (CWE-129) | Pass text without the mark | Check for -1, or strings.Cut |

## Time and dates

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-TIM-01 | Duration or timeout calculated from Unix time or from a stored time; it jumps when the clock is set (CWE-682) | Set the clock back during the run | time.Since with the value of time.Now, which carries a steady clock |
| GO-TIM-02 | Number without a unit used as a duration; it means nanoseconds (CWE-682) | Measure the wait | 10 * time.Second |
| GO-TIM-03 | Two durations multiplied, such as time.Duration(5*time.Second) * time.Second (CWE-682) | Print the duration | One side without a unit |
| GO-TIM-04 | Layout of a date does not use the reference time 2006-01-02 15:04:05 (CWE-682) | Format a known date | The numbers of the reference time |
| GO-TIM-05 | time.Parse reads a local time without a zone, and Go takes it for UTC (CWE-682) | Read a local time in summer | time.ParseInLocation, or a zone in the text |
| GO-TIM-06 | Times compared with == or used as a map key; the zone and the steady clock count too (CWE-697) | Compare the same moment in two zones | Equal, or UTC().Round(0) first |
| GO-TIM-07 | time.After or time.Tick in a loop makes a new timer each round; before Go 1.23 each one stays until it fires (CWE-401) | Run many rounds and measure the memory | One timer with Reset, or a ticker with Stop |
| GO-TIM-08 | Timer.Reset without Stop and without emptying the channel; before Go 1.23 an old signal ends the new wait at once (CWE-682) | Let the timer fire just before Reset | Stop, empty the channel, Reset |
| GO-TIM-09 | A day counted as 24 hours; on two days of the year it is not (CWE-682) | Use the night of the change to summer time | AddDate(0, 0, 1) |
| GO-TIM-10 | Ticker is never stopped, and is made again for each call (CWE-772) | Call it many times and count the timers | defer t.Stop() |
| GO-TIM-11 | AddDate with months from the end of a month; January 31 plus one month is March 3 (CWE-682) | Use January 31 | Decide for the last day, and calculate it |

## Slices and maps

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-SLC-01 | Index from outside is used without a check; it panics (CWE-129) | Pass -1 and the length | Check both limits first |
| GO-SLC-02 | Part of a slice is cut with limits from outside or without checking the length; it panics (CWE-129) | Pass a shorter message | Check len first |
| GO-SLC-03 | Result of append is not stored in the same slice; the new entry is lost, or two slices share one memory (CWE-252) | Append twice and look at both | s = append(s, x) |
| GO-SLC-04 | append to a part of a slice overwrites what follows in the original (CWE-787) | Append to s[:n] and look at the original | s[:n:n], or slices.Clone |
| GO-SLC-05 | Internal slice or map is handed out or taken in without a copy, although a lock protects it (CWE-374) | Change it from outside while it is read | slices.Clone, maps.Clone |
| GO-SLC-06 | Change to the loop variable of range; it is a copy, and the slice stays as it was (CWE-664) | Run it and look at the slice | s[i].x = ... |
| GO-SLC-07 | Order of a map decides about a result: text, file, signature or order of commands; Go changes it at every run (CWE-340) | Run it twenty times | Sort the keys first |
| GO-SLC-08 | Size of a slice, map or channel comes from outside without an upper limit; a negative one panics (CWE-789) | Pass 2,000,000,000 and -1 | Check the size against a limit first |
| GO-SLC-09 | make([]T, n) and then append; the slice begins with n empty entries (CWE-131) | Run it and look at the first entries | make([]T, 0, n) |
| GO-SLC-10 | copy into a slice of length 0; nothing is copied (CWE-131) | Run it and look at the result | make([]T, len(src)) |
| GO-SLC-11 | One step too far: a loop with &lt;= len(s), or a check with > len(s) in front of s[i] (CWE-193) | Run it with one entry | &lt; len(s) |
| GO-SLC-12 | First or last entry of a slice that can be empty is used; it panics (CWE-129) | Use an empty one | Check len first |
| GO-SLC-13 | Entries are removed from a slice while range goes over it (CWE-664) | Remove two entries side by side | slices.DeleteFunc, or go backwards |
| GO-SLC-14 | Read gives n bytes, and the whole buffer is used as if it were filled (CWE-130) | Send a short message after a long one | buf[:n] |
| GO-SLC-15 | Bytes of Scanner.Bytes, ReadSlice or a reused buffer are kept after the next read, which overwrites them (CWE-672) | Read two lines and compare the first one | bytes.Clone |
| GO-SLC-16 | Map or slice of the package only grows (CWE-401) | Add for a while and measure the memory | A limit, or remove what is old |

## Types, methods, defer and control flow

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-TYP-01 | Method without a pointer receiver changes a field; the change is made to a copy (CWE-664) | Call it and read the field | func (x *T) |
| GO-TYP-02 | Struct with a lock, WaitGroup or atomic value is copied; the copy protects nothing (CWE-662) | Use both copies from two goroutines with -race | A pointer |
| GO-TYP-03 | switch over a value from outside without default; an unknown value does nothing, without a word (CWE-478) | Pass an unknown value | default that reports it |
| GO-TYP-04 | == or map key with a value of any type; a slice or map inside panics (CWE-248) | Pass a slice | Compare known types, or reflect.DeepEqual |
| GO-TYP-05 | break inside of select or switch leaves only that, not the loop around it (CWE-670) | Run it until the end is asked for | A label, or return |
| GO-TYP-06 | Values of defer are taken at once, not at the end, such as defer log(time.Since(t)) or defer save(err) (CWE-682) | Look at the value at the end | defer func() { ... }() |
| GO-TYP-07 | defer in a loop; files, locks and answers stay open until the function ends (CWE-772) | Run many rounds and count the open files | A function for one round |
| GO-TYP-08 | Deferred function sets a result without a name; the caller never sees it (CWE-563) | Let the deferred function set the error | Name the result, and set that |
| GO-TYP-09 | init or a package variable opens files, connections or the plant before main runs, and cannot report an error (CWE-665) | Inspection. Read what runs before main | A function that main calls and that returns an error |
| GO-TYP-10 | Both sides of a comparison or assignment are the same (CWE-1025) | Inspection. Read the line | Compare with what was meant |
| GO-TYP-11 | The same condition is asked twice, or two branches do the same (CWE-561) | Run both cases | Correct the second one |
| GO-TYP-12 | Condition of a loop never changes inside of it (CWE-835) | Run it with a time limit | A condition that ends it |
| GO-TYP-13 | Function that calls itself without an end, or as deep as outside data says (CWE-674) | Pass data nested 100,000 times | A limit for the depth |

## JSON, XML and other stored data

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-JSN-01 | Missing field cannot be told from 0 or false; a setpoint or permission that nobody sent becomes 0 (CWE-754) | Leave the field out | A pointer, or omitzero with a check |
| GO-JSN-02 | Field with a json, yaml or db tag begins with a small letter; it is never read or written (CWE-665) | Read and write it | A capital letter |
| GO-JSN-03 | Tag is written in a wrong way, or two fields have the same name; both are ignored (CWE-665) | Read and write it | `json:"name"` |
| GO-JSN-04 | Unknown, doubled and differently written fields are accepted without a word (CWE-20) | Send a field twice and one that does not exist | DisallowUnknownFields, or encoding/json/v2 |
| GO-JSN-05 | Number read into any becomes float64; large numbers and IDs lose digits (CWE-681) | Read 9007199254740993 | UseNumber, or a struct |
| GO-JSN-06 | Data from outside is decoded without a limit for its size (CWE-400) | Send 1 GB | http.MaxBytesReader or io.LimitReader |
| GO-JSN-07 | Only the first value is decoded; what follows is ignored (CWE-20) | Send two values | Decode again and expect io.EOF, or json.Unmarshal |
| GO-JSN-08 | Decoded into a value that is not a pointer; nothing arrives (CWE-628) | Run it and look at the value | &v |
| GO-JSN-09 | Data from outside goes straight into a record of the database, with fields that only the program may set (CWE-915) | Send role, id or price too | An own struct for the request |
| GO-JSN-10 | omitempty on a number or switch of the plant; 0 and false are left out, and the other side keeps the old value (CWE-665) | Send 0 and look at the message | Without omitempty, or a pointer |
| GO-JSN-11 | gob or another format for trusted programs reads data from outside (CWE-502) | Send random bytes and a very large size | JSON or protobuf with limits |
| GO-JSN-12 | JSON, YAML or XML is built with + or Sprintf (CWE-116) | Pass a value with " and a line break | json.Marshal |
| GO-JSN-13 | XML is read with Strict = false, or a signature is checked on another reading than the use (CWE-611) | Send doubled and strange names | Strict, and use only what was verified |
| GO-JSN-14 | Embedded time.Time or another type with its own MarshalJSON takes over the whole struct (CWE-665) | Write it and look for the other fields | A field with a name |

## Goroutines

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-GOR-01 | Goroutine waits forever to send, because the reader gave up after an error or a timeout (CWE-401) | Let the timeout come first and count the goroutines | A channel with one place, or select with ctx.Done() |
| GO-GOR-02 | Goroutine is started for each call or connection and has no way to end (CWE-835) | Call it many times and count the goroutines | A context or a channel that ends it |
| GO-GOR-03 | WaitGroup.Add inside of the goroutine; Wait can be over before it (CWE-362) | Run it many times with -race | Add before go, or wg.Go |
| GO-GOR-04 | WaitGroup.Done is missing on one way out, or is not deferred; Wait never ends (CWE-833) | Take that way | defer wg.Done() as the first line |
| GO-GOR-05 | Goroutine or stored function uses the loop variable; before Go 1.22 all see the last value (CWE-362) | Run it with go 1.21 in go.mod | x := x, or go 1.22 in go.mod |
| GO-GOR-06 | One goroutine for each request, message or entry from outside, without a limit (CWE-770) | Send 100,000 | A fixed number of workers, or a semaphore |
| GO-GOR-07 | Error inside of a goroutine is lost (CWE-390) | Let it fail | errgroup, or a channel for errors |
| GO-GOR-08 | main or the function ends without waiting for the goroutines; their work is cut off (CWE-362) | Run it and look at what is missing | WaitGroup, or errgroup |
| GO-GOR-09 | Variable is written by a goroutine and read outside without waiting (CWE-362) | Run it with -race | Channel, lock or Wait before reading |

## Channels

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-CHN-01 | Channel is closed while others can still send, or closed twice; both panic (CWE-362) | Close it during a send | Only the sender closes, once |
| GO-CHN-02 | Read of a closed channel gives zero values, and the code takes them for data (CWE-754) | Close the channel | v, ok := &lt;-ch, or range |
| GO-CHN-03 | signal.Notify with a channel without a place; the signal can get lost (CWE-755) | Send the signal while the program works | make(chan os.Signal, 1) |
| GO-CHN-04 | Waits for a channel without a time limit or a way out; a dead partner stops it forever (CWE-833) | Leave the partner out | select with ctx.Done() or a timer |
| GO-CHN-05 | Endless loop with select and default, without a pause; it uses a whole processor (CWE-400) | Measure the load | No default, or a ticker |
| GO-CHN-06 | Sends and receives on a channel without a place in the same goroutine; it waits for itself (CWE-833) | Run it with a time limit | A place in the channel, or a second goroutine |
| GO-CHN-07 | Value, alarm or command is dropped without a word when the channel is full (default in select) (CWE-223) | Send more than the channel holds | Count and report it, or wait with a limit |

## Locks and shared data

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-CON-01 | Variable is used by several goroutines or requests, and at least one writes, without a lock (CWE-362) | Run it from four goroutines with -race | sync.Mutex, sync/atomic or a channel |
| GO-CON-02 | Map is written while others use it; Go ends the program, and recover does not help (CWE-362) | Write from four goroutines | A lock, or sync.Map |
| GO-CON-03 | Lock is not released on one way out (CWE-667) | Take that way and lock again | defer mu.Unlock() right after Lock |
| GO-CON-04 | Function takes a lock that its caller already holds; Go locks cannot be taken twice (CWE-833) | Call it with a time limit | One function that expects the lock, and one that takes it |
| GO-CON-05 | Writes while it holds only the read lock (CWE-667) | Write from two goroutines with -race | Lock instead of RLock |
| GO-CON-06 | Lock is held while waiting for the network, a file, a device, a channel or a pause; one slow partner stops all (CWE-833) | Let the partner be slow | Copy what is needed, unlock, then wait |
| GO-CON-07 | The same variable is used with sync/atomic in one place and directly in another (CWE-362) | Run it with -race | atomic.Int64 and its family |
| GO-CON-08 | 64-bit atomic operation on a field that may not lie on a multiple of 8; it panics on 32-bit ARM and x86 (CWE-188) | Build for GOARCH=arm or 386 and run it | atomic.Int64, or the field first in the struct |
| GO-CON-09 | Value is made once, on first use, without sync.Once; two goroutines both make it (CWE-609) | Call it from many goroutines at once | sync.Once, sync.OnceValue |
| GO-CON-10 | Object is used after it went back to a sync.Pool, or is put back with the data of another request (CWE-672) | Run two requests and compare | Put as the last step, and empty it first |
| GO-CON-11 | Two locks are taken in one order here and in the other order there (CWE-833) | Run both ways at the same time | One order everywhere |
| GO-CON-12 | Cond.Wait without a loop around it (CWE-662) | Wake it without the condition | for !ready { c.Wait() } |
| GO-CON-13 | Unlock directly after Lock, or of a lock that is not held here (CWE-667) | Run the line | Unlock after the work |
| GO-CON-14 | Result of an atomic function is stored in the same variable again, which is not atomic (CWE-362) | Run it from many goroutines with -race | atomic.AddInt64(&x, 1) alone |

## Context

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-CTX-01 | context.Background or TODO although a context of the caller is there; cancel and time limit are lost (CWE-1088) | Cancel the call and see what goes on | Pass ctx on |
| GO-CTX-02 | cancel of a context is thrown away or not called on every way; timer and goroutine stay (CWE-772) | Call it many times and count | defer cancel() |
| GO-CTX-03 | Context is stored in a struct and used by later calls, whose time limit is another one (CWE-664) | Inspection. Read who sets it | First parameter of each function |
| GO-CTX-04 | Long loop or wait does not look at ctx.Done() (CWE-835) | Cancel it in the middle | select with ctx.Done(), or ctx.Err() each round |
| GO-CTX-05 | Work that goes on after the answer uses the context of the request, which ends with the answer (CWE-672) | Answer first, and look whether the work gets done | context.WithoutCancel, or an own time limit |
| GO-CTX-06 | nil passed as context; it panics as soon as somebody uses it (CWE-476) | Run the line | context.TODO() or the one of the caller |

## Files, connections and memory

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-RES-01 | Body of an HTTP answer is not closed; connections run out (CWE-772) | Call it many times and count the connections | defer resp.Body.Close() after the check for an error |
| GO-RES-02 | File, connection or port is not closed on every way out (CWE-772) | Take that way many times and count the open files | defer f.Close() after the check for an error |
| GO-RES-03 | Rows or a prepared statement are not closed; database connections run out (CWE-772) | Call it many times | defer rows.Close() |
| GO-RES-04 | Transaction is left open when a step fails (CWE-460) | Let the second step fail | defer tx.Rollback() |
| GO-RES-05 | defer Close before the error is checked; there is nothing to close when the call failed (CWE-476) | Let the call fail | First the check, then defer |
| GO-RES-06 | Temporary file or folder is not removed (CWE-459) | Run it, also with an error, and look at the folder | defer os.Remove |
| GO-RES-07 | HTTP client or transport is made for each call; its connections stay open (CWE-772) | Call it many times and count the connections | One client for the program |
| GO-RES-08 | Small part of a large buffer is kept, and the whole buffer stays in memory (CWE-401) | Keep many and measure the memory | bytes.Clone |
| GO-RES-09 | Important work, such as closing an output, is left to a finalizer, which may never run (CWE-404) | End the program | Close it yourself |

## Unsafe code and assembly

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-UNS-01 | unsafe.Pointer made from a stored uintptr; the garbage collector can move or free the memory in between (CWE-587) | Run it with -gcflags=all=-d=checkptr | One expression, as the rules of unsafe say |
| GO-UNS-02 | Slice or text made with unsafe and a length that comes from outside or is not checked (CWE-787) | Pass a length that is too large, with checkptr | Check the length, or copy |
| GO-UNS-03 | Memory read as another type with unsafe: other size, order or alignment (CWE-843) | Run it with checkptr, and on another processor | encoding/binary |
| GO-UNS-04 | Text made from bytes without a copy, and the bytes change later (CWE-471) | Change the bytes and read the text | string(b) |
| GO-UNS-05 | go:linkname reaches into the inside of the runtime or of another package (CWE-1104) | Inspection. Read which function, and try the newest Go | A public function |
| GO-UNS-06 | Assembly without a version in Go to compare with, or without a test for each processor (CWE-695) | Inspection. Read which processors are covered | The same function in Go, and a test that compares both |

## C code called from Go

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-CGO-01 | Memory of C.CString, C.CBytes or C.malloc is not freed (CWE-401) | Call it many times and measure the memory | defer C.free(unsafe.Pointer(p)) |
| GO-CGO-02 | Length or size from outside goes to C, or C.GoBytes reads with it (CWE-787) | Pass a length that is too large, with a sanitizer | Check it in Go first |
| GO-CGO-03 | C keeps a pointer to Go memory, or gets memory that holds Go pointers (CWE-119) | Run it with GODEBUG=cgocheck=1 and GOEXPERIMENT=cgocheck2 | runtime.Pinner, cgo.Handle or a copy |
| GO-CGO-04 | Error code or errno of a C function is not looked at (CWE-252) | Let the C function fail | r, err := C.f() |
| GO-CGO-05 | Go value is freed while C still uses it, or used after C.free (CWE-672) | Run it with a sanitizer | runtime.KeepAlive, and free last |

## Reflection, plugins and scripts

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-RFL-01 | Name from outside chooses the method, field or type (CWE-470) | Pass a name that is not meant for outside | A fixed list of names |
| GO-RFL-02 | Plugin or library is loaded from a place or name that others can write (CWE-427) | Put a harmless one there | A fixed folder that only the installer can write |
| GO-RFL-03 | Script or expression from outside is run: goja, otto, yaegi, Lua, expr, govaluate, Starlark (CWE-94) | Pass a script that sets a marker, and one without an end | A fixed set of scripts, limits for time and memory |

## File paths and archives

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-FIL-01 | Path from outside is used without keeping it inside of a folder (CWE-22) | Pass ../ and an absolute path | os.Root, or filepath.IsLocal |
| GO-FIL-02 | Names inside of an archive decide where files are written (CWE-22) | Use an archive with ../ and with a link | os.Root, or filepath.IsLocal for each name |
| GO-FIL-03 | Archive or compressed data is unpacked without a limit (CWE-409) | Unpack 10 MB that become 10 GB | io.CopyN with a limit, and count the files |
| GO-FIL-04 | Temporary file with a name that others can guess (CWE-377) | Make a link with this name first | os.CreateTemp |
| GO-FIL-05 | File or folder can be written or read by everybody (0777, 0666, 0644 for a secret) (CWE-732) | Inspection. Read the number | 0600 for files, 0750 for folders |
| GO-FIL-06 | Rights written as a decimal number, such as 644 without a zero; they mean something else (CWE-732) | Inspection. Read the number | 0o644 |
| GO-FIL-07 | Check that a path lies in a folder is done with HasPrefix, or after Clean only (CWE-22) | Use a folder with a similar name, and ../ | filepath.Rel, filepath.IsLocal or os.Root |
| GO-FIL-08 | File is checked first and opened later; it can change in between (CWE-367) | Change it between the two | Open it, and check what is open |
| GO-FIL-09 | Configuration, recipe or state is written over the only copy; a power cut leaves half a file (CWE-460) | Stop the program during the write | Write a new file, Sync, then rename |
| GO-FIL-10 | Whole file, message or answer from outside is read into memory without a limit (CWE-400) | Send 1 GB | io.LimitReader, or read in parts |
| GO-FIL-11 | Folder from outside, or one that can be empty, is deleted with everything in it (CWE-22) | Pass an empty value and ../ | A check against the one folder that is meant |
| GO-FIL-12 | File server shows a whole folder, with lists, hidden files or the root of the disk (CWE-548) | Ask for /, /.git and /../ | A folder only for this, and no lists |
| GO-FIL-13 | Name or kind of an uploaded file is taken as sent (CWE-434) | Send ../x and a program as .png | An own name, a list of allowed kinds and a limit |
| GO-FIL-14 | File opened for writing without O_TRUNC or O_APPEND; the rest of longer old content stays (CWE-665) | Write a shorter text | O_TRUNC, or write a new file |
| GO-FIL-15 | path instead of filepath, or / and \\ written by hand, for files on this computer (CWE-1339) | Run it on Windows | path/filepath |

## Commands and programs

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-CMD-01 | Outside data reaches a shell (sh -c, cmd /c, powershell) (CWE-78) | Pass ; echo MARKER | exec.CommandContext with the program and a list |
| GO-CMD-02 | Outside data chooses which program runs (CWE-78) | Pass the name of another program | A fixed list |
| GO-CMD-03 | Outside value can be read as an option by the program that is called (CWE-88) | Pass a value that begins with - | -- before it, and a check of its form |
| GO-CMD-04 | Program is started by its name only, in a service or with high rights (CWE-426) | Put a harmless program of this name first in PATH | Full path |
| GO-CMD-05 | Program is started without a time limit (CWE-400) | Use one that never ends | exec.CommandContext, and WaitDelay |
| GO-CMD-06 | Result of a program is ignored, or its message is lost (CWE-252) | Let it fail | Check err, and read stderr |
| GO-CMD-07 | Password or key is passed to a program as an argument; everybody on the computer can read it (CWE-214) | Inspection. Read the call | Standard input, or a file with rights 0600 |
| GO-CMD-08 | Wait before the output of StdoutPipe or StderrPipe is read to the end; output is lost or the program stands still (CWE-833) | Use a program with much output | Read to the end first, or use Output |
| GO-CMD-09 | Program is started and nobody waits for it; dead processes pile up (CWE-772) | Start many and count them | Wait, also in a goroutine |
| GO-CMD-10 | Outside data sets an environment variable or the folder for a program (CWE-454) | Pass PATH=... and LD_PRELOAD=... | A fixed list of names |

## Databases

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-SQL-01 | SQL built from outside data with + or Sprintf (CWE-89) | Pass ' OR '1'='1 | Placeholders and arguments |
| GO-SQL-02 | Table, column or order from outside in SQL; placeholders do not work there (CWE-89) | Pass a name that is not meant | A fixed list of names |
| GO-SQL-03 | Text from outside is a condition of the library: Where, Order, Raw, Exec or First with text (GORM, sqlx) (CWE-89) | Pass 1=1 | Where("id = ?", id) |
| GO-SQL-04 | Query for a statement that gives no rows; the connection stays in use (CWE-772) | Call it many times | Exec |
| GO-SQL-05 | sql.ErrNoRows is not told apart from a real error (CWE-754) | Ask for a row that is not there | errors.Is(err, sql.ErrNoRows) |
| GO-SQL-06 | Database is opened for each call, or has no limits for connections and time (CWE-1088) | Call it many times and count the connections | One sql.DB with SetMaxOpenConns and SetConnMaxLifetime |
| GO-SQL-07 | Column that can be NULL is read into a plain type; Scan fails (CWE-704) | Store NULL | sql.Null, or a pointer |
| GO-SQL-08 | Database connection without TLS or without a check of the certificate (sslmode=disable, tls=skip-verify) (CWE-319) | Inspection. Read the address | sslmode=verify-full |
| GO-SQL-09 | Change or delete for all rows is possible: AllowGlobalUpdate, or a condition built from an empty struct (CWE-283) | Pass an empty condition | A condition that must be there |
| GO-SQL-10 | Database call without the context of the request; it goes on when nobody waits any more (CWE-1088) | Cancel the request | QueryContext, ExecContext |
| GO-SQL-11 | Row is read, changed in the program and written back without a transaction or a check (CWE-362) | Do it twice at the same time | One statement, a transaction, or a version column |

## Other places where text becomes an instruction

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-INJ-01 | HTML is written with text/template, Fprintf or + from outside data (CWE-79) | Pass &lt;b>MARKER&lt;/b> | html/template |
| GO-INJ-02 | template.HTML, JS, URL or CSS turns off the protection for outside data (CWE-79) | Pass &lt;b>MARKER&lt;/b> | Leave the type out |
| GO-INJ-03 | Outside data is part of the template itself (CWE-1336) | Pass {{.}} and {{printf "%s" .}} | Fixed template, data as values |
| GO-INJ-04 | LDAP search built from outside data (CWE-90) | Pass *)(uid=* | ldap.EscapeFilter |
| GO-INJ-05 | Query of a document or time series database built from outside data (MongoDB, InfluxQL, Flux, Redis, Elastic) (CWE-943) | Pass {"$ne": null}, or a quote | Typed values, parameters |
| GO-INJ-06 | Text from outside is written to a log as it is; line breaks make false entries (CWE-117) | Pass text with a line break | slog or another logger with fields, %q |
| GO-INJ-07 | Outside data in a mail, in a command of a text protocol, or in a raw header (CWE-93) | Pass a line break and a second command | Remove line breaks, and check the form |
| GO-INJ-08 | Address (URL) built from outside parts without escaping (CWE-74) | Pass ?, & and /../ | url.Values, url.PathEscape, JoinPath |

## Web servers

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-WEB-01 | HTTP server without time limits; slow senders hold all connections (CWE-400) | Open many connections and send one byte per minute | http.Server with ReadHeaderTimeout, ReadTimeout, WriteTimeout and IdleTimeout |
| GO-WEB-02 | Size of a request is not limited (CWE-400) | Send 1 GB | http.MaxBytesReader |
| GO-WEB-03 | Redirect to an address from outside (CWE-601) | Pass https://example.org and //example.org | Only paths of this site, or a list |
| GO-WEB-04 | CORS lets every site read answers, with cookies or by repeating the Origin (CWE-942) | Send an Origin that nobody knows | A list of sites |
| GO-WEB-05 | Changes something with GET, or takes a form without protection against requests of other sites (CWE-352) | Call it with GET, and from another site | POST with a token, or http.CrossOriginProtection |
| GO-WEB-06 | Cookie without Secure, HttpOnly or SameSite (CWE-614) | Inspection. Read the cookie | All three |
| GO-WEB-07 | After http.Error, Redirect or an answer of a framework the function goes on; it does what it just refused (CWE-705) | Send a request that is refused, and look what happens | return |
| GO-WEB-08 | Status or header is set after the first byte of the answer; it has no effect (CWE-394) | Look at status and header of the answer | Header, WriteHeader, then Write |
| GO-WEB-09 | Profiling or debug pages (net/http/pprof, expvar) are open on the same server (CWE-489) | Inspection. Ask for /debug/pprof/ | An own port on 127.0.0.1, or a build without it |
| GO-WEB-10 | Server fetches an address from outside (CWE-918) | Pass http://127.0.0.1 and http://169.254.169.254 | A list of hosts, and a check of the address in Dialer.Control |
| GO-WEB-11 | Address of the caller taken from X-Forwarded-For or a similar header that everybody can send (CWE-348) | Send the header | Only from a known proxy |
| GO-WEB-12 | Text of an internal error goes to the caller (CWE-209) | Cause an error and read the answer | A short message with a number, details in the log |
| GO-WEB-13 | WebSocket accepts every origin (CWE-1385) | Connect from another site | A list of origins |
| GO-WEB-14 | Framework runs in debug mode, or trusts every proxy (CWE-489) | Inspection. Read the start | gin.ReleaseMode, SetTrustedProxies |
| GO-WEB-15 | Value of a request is kept after the handler ended, and the framework uses its memory again (fiber, fasthttp, gin.Context in a goroutine) (CWE-672) | Send two requests and compare | utils.CopyString, c.Copy() |
| GO-WEB-16 | Handler changes something and does not look at the method of the request (CWE-650) | Send GET and HEAD | "POST /path" in the pattern, or a check |
| GO-WEB-17 | Server ends at once and cuts off running requests, or its error is never seen (CWE-404) | Stop it during a request | Shutdown with a context, and check the error of ListenAndServe |
| GO-WEB-18 | Routes go to http.DefaultServeMux, where every imported package can add its own (CWE-1108) | Inspection. Read the start | http.NewServeMux |

## Logins, sessions and rights

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-ACC-01 | Request that changes something, or shows data of the plant, is answered without a login (CWE-306) | Send it without a login | One check for all routes, with named exceptions |
| GO-ACC-02 | Password, token or signature compared with == or bytes.Equal (CWE-208) | Inspection of the line, and compare the times | subtle.ConstantTimeCompare, hmac.Equal |
| GO-ACC-03 | Default login that is the same on every installation (CWE-1392) | Inspection. Read the value, and change the login | A login that is set at the start |
| GO-ACC-04 | JWT is read without checking its signature or its method (CWE-347) | Send a token with alg none, and one with another key | Parse with WithValidMethods and the right key |
| GO-ACC-05 | JWT without an end, or its end, issuer and audience are not checked (CWE-613) | Use an old token | exp, iss and aud, and check them |
| GO-ACC-06 | Session number or token can be guessed: math/rand, time or a counter (CWE-330) | Make 1,000 and compare | crypto/rand, 32 bytes |
| GO-ACC-07 | Right, role or user is taken from a header, cookie or field that the caller sends (CWE-290) | Send another role | From the session on the server |
| GO-ACC-08 | Error of a login or right check does not stop the function (CWE-287) | Let the check fail with an error | return when anything is not sure |
| GO-ACC-09 | Login goes over the network without TLS (Basic, form, FTP, Telnet, LDAP) (CWE-319) | Inspection. Read the address | TLS |
| GO-ACC-10 | Path is compared as text before the router cleans it; //admin and /x/../admin get past (CWE-863) | Ask for //admin and /x/../admin | One check around the handler itself |
| GO-ACC-11 | SSH server decides in PublicKeyCallback who somebody is, and keeps the last key that was only offered (CWE-287) | Offer the key of another person first, and log in with an own one | Permissions of the connection |

## Network

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-NET-01 | HTTP call without a time limit: http.Get, http.DefaultClient or a Client without Timeout (CWE-1088) | Use a server that never answers | http.Client{Timeout: ...}, or a context |
| GO-NET-02 | Connection is opened without a time limit (CWE-1088) | Use an address that never answers | net.Dialer with Timeout |
| GO-NET-03 | Reads from a connection without a deadline; a partner that is gone stops it forever (CWE-1088) | Cut the cable, or stop the partner | SetReadDeadline before each read |
| GO-NET-04 | Server listens on all networks of the computer (CWE-1327) | Inspection. Read the address | The one address that needs it |
| GO-NET-05 | Accept loop ends, or runs without a pause, after an error (CWE-835) | Use up the open files | Wait and go on for passing errors, end for others |
| GO-NET-06 | Length field of a message decides about memory or a read without a limit (CWE-1284) | Send the largest length | A limit from the protocol |
| GO-NET-07 | One Read is taken for a whole message; TCP gives any part of it (CWE-130) | Send the message in two halves | io.ReadFull, or read until the length is reached |
| GO-NET-08 | Tries again at once and without end (CWE-400) | Turn the partner off and count the tries | Longer and longer waits with a random part, and a limit |
| GO-NET-09 | UDP message is believed because of its sender address, or answered with more than it brought (CWE-346) | Send one with a false address | A login or key in the message |
| GO-NET-10 | Control or login over a protocol without protection: Telnet, FTP, TFTP, HTTP, plain TCP (CWE-319) | Inspection. Read the address | SSH, HTTPS, or a separate network |
| GO-NET-11 | Number of connections is not limited (CWE-770) | Open 10,000 | A limit, such as netutil.LimitListener |
| GO-NET-12 | gRPC without TLS (insecure.NewCredentials, WithInsecure) (CWE-319) | Inspection. Read the options | credentials.NewTLS |
| GO-NET-13 | gRPC server without a check of the caller for each call (CWE-306) | Call it without a login | An interceptor for all methods |
| GO-NET-14 | Result of SetDeadline, SetReadDeadline or SetKeepAlive is thrown away, or the deadline is set once for all reads (CWE-252) | Let the partner be slow on the second message | Set it before each read |
| GO-NET-15 | Host and port are joined with : by hand; an IPv6 address does not work (CWE-1339) | Use ::1 | net.JoinHostPort |

## TLS, certificates and SSH

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-TLS-01 | Certificate of the partner is not checked (InsecureSkipVerify) (CWE-295) | Use a certificate that nobody knows | RootCAs with the own CA |
| GO-TLS-02 | Old TLS or SSL version is allowed (CWE-327) | Inspection. Read MinVersion | tls.VersionTLS12 or newer |
| GO-TLS-03 | Own check of the certificate says yes to everything, or to the wrong thing (CWE-295) | Use a certificate that nobody knows | x509.Certificate.Verify with roots and name |
| GO-TLS-04 | Weak cipher suite is chosen (CWE-327) | Inspection. Read CipherSuites | Leave it out; Go chooses well |
| GO-TLS-05 | Key of an SSH server is not checked (InsecureIgnoreHostKey) (CWE-322) | Use a server with another key | knownhosts.New, or ssh.FixedHostKey |
| GO-TLS-06 | Client certificate is asked for, but not checked (CWE-295) | Use a client with another certificate, and with none | tls.RequireAndVerifyClientCert with ClientCAs |
| GO-TLS-07 | Keys of TLS connections are written to a file (KeyLogWriter) (CWE-532) | Inspection. Read the line | Remove it |
| GO-TLS-08 | Nobody notices that a certificate ends; the plant stands still that day (CWE-298) | Use one that ends tomorrow | Check NotAfter, and warn weeks before |
| GO-TLS-09 | Name of the partner is not checked, or an empty ServerName hides the error (CWE-297) | Use a valid certificate of another host | ServerName |
| GO-TLS-10 | VerifyPeerCertificate is used for a check of its own; it does not run when a connection is resumed (CWE-295) | Connect twice with a session ticket | VerifyConnection |

## Cryptography

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-CRY-01 | MD5 or SHA-1 protects something (CWE-328) | Inspection. Read what depends on it | SHA-256, or HMAC |
| GO-CRY-02 | DES, 3DES, RC4, Blowfish or an own cipher (CWE-327) | Inspection. Read the line | AES-GCM |
| GO-CRY-03 | Blocks are encrypted one by one (ECB) (CWE-327) | Encrypt two equal blocks | cipher.NewGCM |
| GO-CRY-04 | math/rand makes a key, password, token or nonce (CWE-338) | Make 1,000 and compare | crypto/rand |
| GO-CRY-05 | Nonce or IV is fixed, used twice, or taken from a counter that starts again (CWE-323) | Encrypt twice and compare | A new one from crypto/rand each time, or NewGCMWithRandomNonce |
| GO-CRY-06 | Encrypted without a check for changes (CBC, CTR, CFB, OFB) (CWE-353) | Change one byte and decrypt | AES-GCM |
| GO-CRY-07 | Password stored with a fast hash, or with a low cost (CWE-916) | Inspection. Read the line | argon2id, scrypt, or bcrypt with cost 12 |
| GO-CRY-08 | Key is too short: RSA below 2048 bits, or a curve below 224 (CWE-326) | Inspection. Read the number | 3072 bits, or P-256 |
| GO-CRY-09 | Error of crypto/rand is ignored; before Go 1.24 the key can stay empty (CWE-252) | Let the read fail with an older Go | Check it, and stop |
| GO-CRY-10 | RSA with PKCS #1 v1.5 for encryption (CWE-327) | Inspection. Read the line | OAEP |
| GO-CRY-11 | Checksum such as CRC used as protection against people (CWE-354) | Inspection. Read what depends on it | HMAC |
| GO-CRY-12 | Key made from a password without a function for this, or with few rounds (CWE-916) | Inspection. Read the line | argon2id or scrypt with a salt |
| GO-CRY-13 | bcrypt cuts the password off or refuses it after 72 bytes (CWE-331) | Use two passwords that differ after 72 bytes | Limit the length and say so, or argon2id |

## Secrets

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-SEC-01 | Password, key or token in the source (CWE-798) | Inspection. Read the line, and change the secret | A key store, or a file with rights 0600 |
| GO-SEC-02 | Secret is written to a log or an error (CWE-532) | Log in and read the log | Leave it out, or a type whose String hides it |
| GO-SEC-03 | Secret in an address, a query or a command line (CWE-522) | Inspection. Read the line | Header, or standard input |
| GO-SEC-04 | go:embed puts a key, password or whole folder with hidden files into the program (CWE-540) | Inspection. Read the pattern, and look into the built file | Read it at the start |
| GO-SEC-05 | Secret is set at build time with -ldflags -X; it can be read in the built file (CWE-798) | Inspection. Run strings on the file | Read it at the start |
| GO-SEC-06 | All environment variables are shown or logged (CWE-526) | Inspection. Read the line | Only the ones that are needed |
| GO-SEC-07 | Struct with a password, key or token is written as JSON, YAML or into an answer with this field (CWE-522) | Ask for the record | json:"-", or an own struct for the answer |

## Logging, disclosure and debug code

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-LOG-01 | Print for testing is left in the program (CWE-489) | Inspection. Read the line | Remove it, or a logger with levels |
| GO-LOG-02 | Log grows without a limit until the disk is full (CWE-400) | Run it with many messages | Rotation, or the journal of the system |
| GO-LOG-03 | Refused login or right is not written down (CWE-778) | Inspection. Read the path | Who, what, from where, and when |
| GO-LOG-04 | Stack or inside of the program goes to the caller (debug.Stack, %+v) (CWE-215) | Inspection. Read what is sent | Only to the log |
| GO-LOG-05 | Logger ends the program or panics with the wrong function (Fatal, Panic) for an error that can be handled (CWE-705) | Cause the error | Error |

## SCADA, gateways, historian and building automation

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-SCD-01 | Write to the plant is reached from outside without checking who asks (CWE-862) | Send the write without a login | Check the right for each point |
| GO-SCD-02 | Setpoint, recipe or limit from outside is written without a check of range, unit and state (CWE-20) | Pass a value above the range | Check range, rate and state first |
| GO-SCD-03 | Value is used without looking at its quality or age (CWE-754) | Give a value with bad quality, and an old one | Check quality and time first |
| GO-SCD-04 | Change to the plant leaves no record of who, what, old and new value (CWE-778) | Inspection. Read the function | A record for each change |
| GO-SCD-05 | Values, events or alarms are lost when the partner is gone and the store is full or missing (CWE-400) | Cut the connection for an hour | Store on disk with a limit, and report what was dropped |
| GO-SCD-06 | Alarm is switched off, hidden or acknowledged by the program (CWE-693) | Inspection. Read the function | Only a person, with a reason and an end time |
| GO-SCD-07 | Command is kept while the connection is down, or by the broker, and carried out later (CWE-672) | Cut the connection, send the command, connect again | Drop old commands, clean session, no retained commands |
| GO-SCD-08 | Values of the plant are stored with local time or without a zone (CWE-682) | Store values in the night of the change | UTC, and the time of the device |
| GO-SCD-09 | Program loads, stops, starts or resets a controller without a person who confirms (CWE-749) | Inspection. Read the function | A named person confirms, on a copy first |
| GO-SCD-10 | One device that does not answer stops the reading of all others (CWE-755) | Turn one device off | A goroutine and a time limit for each device |

## Industrial and IoT protocols

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-PRT-01 | OPC UA with security mode or policy None, or an anonymous login (CWE-306) | Inspection. Read the options | SignAndEncrypt, certificates and named users |
| GO-PRT-02 | Status code of an OPC UA value or write is ignored; the call itself gives no error (CWE-754) | Write to a node that refuses | Check the status of each result |
| GO-PRT-03 | Protocol without a login writes to a controller: Modbus, S7, BACnet, EtherNet/IP, IEC 104, DNP3, FINS (CWE-306) | Inspection. Read the function and the network | Separate network, a firewall that lets only this computer write, limits in the controller |
| GO-PRT-04 | Register is off by one, or bytes and words are in the wrong order (CWE-682) | Read a known value | Test each address with a known value |
| GO-PRT-05 | MQTT or NATS without TLS, or without a login (CWE-319) | Inspection. Read the address and options | tls://, and an account for each device |
| GO-PRT-06 | MQTT takes commands from # or + topics, or from any sender (CWE-668) | Inspection. Read the topic | The exact topics, and rights on the broker |
| GO-PRT-07 | Message from a device or broker is used without a check of length, type and range (CWE-20) | Send a short message and a wrong one | Check all three before use |
| GO-PRT-08 | Token of an MQTT publish or subscribe, or the error of a protocol library, is not looked at (CWE-252) | Cut the connection and publish | token.WaitTimeout and token.Error |
| GO-PRT-09 | One connection to a device used by several goroutines (CWE-662) | Read from four goroutines | One lock or queue for each connection |
| GO-PRT-10 | Default community or login of a device: SNMP public or private, or the login from the manual (CWE-798) | Inspection. Read the line, and change the login | SNMPv3, and an own login |
| GO-PRT-11 | Serial port, bus or device is read without a time limit; one lost answer stops the program (CWE-1088) | Pull the cable | ReadTimeout, and check for 0 bytes |
| GO-PRT-12 | After a lost answer the next request reads the late answer of the one before (CWE-672) | Delay one answer | Empty the input, and compare number, unit and function of the answer |
| GO-PRT-13 | MQTT last will is missing for a device or gateway whose loss matters (CWE-693) | Inspection. Read the options | SetWill, and an alarm when it arrives |

## Functional safety and control behavior

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-SAF-01 | Program writes to a safety controller, a bypass, a force or a safety limit (CWE-1384) | Inspection. A person with responsibility for functional safety looks at it | Read only. Changes go through the safety system and its procedure |
| GO-SAF-02 | Interlock, permissive or emergency stop is made in this program (CWE-693) | Stop the program and look at the equipment | In the controller or safety system, never in a Go program |
| GO-SAF-03 | Output keeps its last value when the program ends, panics or loses the connection (CWE-754) | Stop the program during a run | Safe state in the device, with a watchdog there |
| GO-SAF-04 | Heartbeat or watchdog is written by its own goroutine or ticker, also when the real work stands still (CWE-754) | Stop the work, and look at the heartbeat | Write it from the work itself |
| GO-SAF-05 | Output is written at the start, before the real state was read (CWE-665) | Start the program while the plant runs | Read first, then take over |
| GO-SAF-06 | Several commands that belong together are sent without looking whether each one worked (CWE-691) | Let the second one fail | Check each step, and a way back |
| GO-SAF-07 | Limit compared with the wrong sign or without a tolerance, so that it switches at the wrong place (CWE-1339) | Test just below, at, and just above the limit | Compare as in the specification, with hysteresis |
| GO-SAF-08 | Ticker, Sleep or the garbage collector decides about time for control; a ticker drops beats when the work is late (CWE-1384) | Inspection. Read what depends on the time | In the controller |
| GO-SAF-09 | Two units mixed: bar and psi, Celsius and Fahrenheit, seconds and milliseconds (CWE-682) | Pass a known value and compare | One unit inside, turned at the border, with the unit in the name |
| GO-SAF-10 | Simulation, test mode or override can be switched on in the running system, and nothing shows it (CWE-1384) | Inspection. Read the switch | Only with a key, on the screen, with an end time |
| GO-SAF-11 | Command is reported as done before the equipment answered (CWE-223) | Let the equipment not move | Wait for the feedback, with a time limit |
| GO-SAF-12 | Text, number or decision of an AI model goes to the plant without a person or a fixed limit in between (CWE-1384) | Inspection. Follow the value | Fixed limits in the controller, and a person who confirms |

## TinyGo and small devices

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-TNY-01 | Variable shared with an interrupt function without volatile, atomic or a lock (TinyGo) (CWE-662) | Run it on the device under load | runtime/volatile, or interrupt.Disable around it |
| GO-TNY-02 | Interrupt function waits, prints, uses a channel or asks for memory (TinyGo) (CWE-833) | Inspection. Read the function | Set a flag, and work in main |
| GO-TNY-03 | Small device without a watchdog, or the watchdog is fed in a place that also runs when the work stands still (CWE-835) | Stop the work | machine.Watchdog, fed from the work |
| GO-TNY-04 | Wi-Fi password, key or certificate in the code of a device (CWE-319) | Inspection. Read the line, and change it | Protected storage of the device |
| GO-TNY-05 | Pin, relay or bus written without a known state for start and end (CWE-665) | Inspection. Read start and end | Safe level first, before the pin becomes an output |
| GO-TNY-06 | Program counts on something that TinyGo does in another way: recover, goroutines on several cores, reflect, size of int (CWE-704) | Inspection. Read the target | A test on the device |

## Modules

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-PKG-01 | Module with a known vulnerability (CWE-1395) | Inspection. Read the advisory; govulncheck says whether it is reached | The fixed version |
| GO-PKG-02 | Module that is known as malicious, or taken back by its maker (retract) (CWE-506) | Inspection. Stop using it, and look what it did | Another version or module |
| GO-PKG-03 | replace points to a folder, a fork or another module (CWE-1357) | Inspection. Read who cares for it | The original, or a written decision |
| GO-PKG-04 | go.sum is missing, or lacks entries of go.mod (CWE-494) | Inspection. Run go mod verify | go mod tidy, and store both files |
| GO-PKG-05 | Checks of modules are turned off: GONOSUMDB, GONOSUMCHECK, GOFLAGS=-insecure, GOINSECURE, GONOSUMDB=*, GOSUMDB=off (CWE-494) | Inspection. Read the setting | Only for own modules, with GOPRIVATE |
| GO-PKG-06 | Module without a version: pseudo-version, branch, or @latest in a script (CWE-1357) | Inspection. Read the line | A tagged version |
| GO-PKG-07 | Module that gets no fixes any more, or whose maker names another one (CWE-1104) | Inspection. Read its page | One that is cared for |
| GO-PKG-08 | vendor folder and go.mod do not say the same (CWE-1357) | Inspection. Run go mod verify and go mod vendor | go mod vendor again, and compare |
| GO-PKG-09 | Packages of an old time: GOPATH, Godeps, dep, glide, govendor (CWE-1104) | Inspection. Read the folder | go.mod |
| GO-PKG-10 | Private module can be answered by the public proxy, or its name is sent there (CWE-427) | Inspection. Read GOPRIVATE and GOPROXY | GOPRIVATE for own names |
| GO-PKG-11 | Module proxy or source without TLS (CWE-319) | Inspection. Read GOPROXY and the import paths | https |

## Builds and containers

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-BLD-01 | Released with debug or test tags, or with -race (CWE-489) | Inspection. Read the build | A release build without them |
| GO-BLD-02 | go:generate, Makefile or pipeline downloads and starts something without a check (CWE-78) | Inspection. Read the line | Fixed version and hash |
| GO-BLD-03 | Container runs as root, or on an image without a version or without fixes (CWE-250) | Inspection. Read the Dockerfile | USER, a small image such as distroless, with a digest |
| GO-BLD-04 | Built with a version of Go that gets no fixes (CWE-1104) | Inspection. Read go.mod, Dockerfile and pipeline | A supported version, after a test |
| GO-BLD-05 | Checks are turned off: -vet=off, nolint or #nosec without a reason (CWE-1127) | Inspection. Read the line | Only for one line, with a reason |
| GO-BLD-06 | Tests never run with -race although goroutines share data (CWE-1053) | Inspection. Read the pipeline | go test -race |
| GO-BLD-07 | File for one system or processor only, and the others get nothing or another behavior without a word (CWE-1007) | Inspection. Read the build lines | A file for the rest that reports it |
| GO-BLD-08 | Built file shows folders and names of the build computer (CWE-668) | Inspection. Read the built file | -trimpath |

## Compiled Go files

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-BIN-01 | Compiled file made with a version of Go that gets no fixes (CWE-1104) | Inspection. Read the list | Build again with a supported version |
| GO-BIN-02 | Compiled file contains a module version with a known vulnerability (CWE-1395) | Inspection. Read the advisory | The fixed version |
| GO-BIN-03 | Compiled file contains modules that were replaced, or was built from changed source (CWE-1357) | Inspection. Read the list | A build from a tagged version |
| GO-BIN-04 | Compiled file was built for tests: -race, coverage, or debug tags (CWE-489) | Inspection. Read the list | Release build |
| GO-BIN-05 | Compiled file does not say what is in it (CWE-1007) | Inspection. Ask the maker | A list of components, or a build with module data |

## Legacy backlog: old versions, functions and settings

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-OLD-01 | go line in go.mod names an old version, so old behavior stays on (CWE-1104) | Inspection. Read the line | A supported version, after a test |
| GO-OLD-02 | Function that Go calls deprecated (CWE-477) | Inspection. Read the note in its documentation | The one named there |
| GO-OLD-03 | Setting that brings back an old, unsafe behavior (GODEBUG, //go:debug) (CWE-1104) | Inspection. Read the setting | Remove it, after a test |
| GO-OLD-04 | Uses something that is newer than the version in the go line; it does not build there (CWE-474) | Inspection. Read the version | A newer go line, or another function |
| GO-OLD-05 | Behavior changed between versions: loop variables (1.22), timers (1.23), rand.Seed (1.20, 1.24), relative programs (1.19) (CWE-477) | Inspection. Test it with both versions | Code that does not depend on it |
| GO-OLD-06 | Old way to write a build line, import or package (// +build only, golang.org/x/net/context) (CWE-477) | Inspection. Read the line | //go:build, context |
| GO-OLD-07 | System or processor that current Go no longer supports, so the program stays on an old Go (CWE-1104) | Inspection. Read the targets | A plan for the change |

## Settings of the running program

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-RUN-01 | Program in a container or on a small device without a limit for memory (GOMEMLIMIT), or with GOGC=off (CWE-400) | Inspection. Read the start | GOMEMLIMIT below the limit of the container |
| GO-RUN-02 | Service does not start again after a panic, or starts again without a pause (CWE-1007) | Inspection. Read the unit or container | Restart=on-failure with RestartSec |

## Quality and maintainability

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-QLT-01 | Function with too many ways through it (CWE-1121) | Inspection. Count the branches | Split it |
| GO-QLT-02 | File or function is very long (CWE-1080) | Inspection. Count the lines | Split it |
| GO-QLT-03 | Code that never runs (CWE-561) | Inspection. Read the line | Remove it |
| GO-QLT-04 | Value is set and never used (CWE-563) | Inspection. Read the line | Remove it, or use it |
| GO-QLT-05 | The same code in several places (CWE-1041) | Inspection. Compare the places | One function |
| GO-QLT-06 | Empty block (CWE-1071) | Inspection. Read the line | Remove it, or say why it is empty |
| GO-QLT-07 | TODO, FIXME or HACK about security, safety or data in released code (CWE-546) | Inspection. Read the note | Do it, or make an entry in the list of open points |
| GO-QLT-08 | Function with too many parameters (CWE-1064) | Inspection. Count them | A struct for what belongs together |
| GO-QLT-09 | Function that is not finished: panic("not implemented"), or it only returns nil (CWE-1059) | Inspection. Read it | Finish it, or return an error that says so |
| GO-QLT-10 | Tests are skipped, or a test checks nothing (CWE-1053) | Inspection. Read the test | A test that can fail |
| GO-QLT-11 | Number without a name that decides about a limit, time or address of the plant (CWE-1106) | Inspection. Read the line | A named constant with its unit |
| GO-QLT-12 | Letters that change the direction of the text or cannot be seen; the code reads differently from what runs (CWE-1007) | Inspection. Look at the line in hex | Remove them |

## Other analyzers

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| GO-ANA-01 | Finding of another analyzer (CWE-710) | See its rule | See its rule |
