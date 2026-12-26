# Checks and coding standards

Which rule of two C coding standards covers the same topic as each check. Use it to plan a review or to explain a finding to a team that works with one of them.

It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule. CERT entries that end in `-C` are rules or recommendations of the SEI CERT C Coding Standard. MISRA numbers are from MISRA C:2012 with its later amendments. They were written from general knowledge, so confirm each one in the edition your contract names.

| Check | Defect | SEI CERT C | MISRA C:2012 |
|---|---|---|---|
| C-MEM-01 | gets() reads without any limit | STR31-C, MSC24-C | 21.6 |
| C-MEM-02 | String copied into a fixed buffer without a limit (strcpy, stpcpy, wcscpy) | STR31-C | 21.17, Dir 4.14 |
| C-MEM-03 | String appended without a limit (strcat, wcscat) | STR31-C | 21.17 |
| C-MEM-04 | sprintf writes variable text without a limit | STR31-C | 21.6 |
| C-MEM-05 | scanf reads a string without a width | STR31-C | 21.6 |
| C-MEM-06 | Copy length is not compared with the size of the destination | ARR38-C | 21.18, Dir 4.14 |
| C-MEM-07 | strncat given the whole buffer size instead of the space left | STR31-C | 21.18 |
| C-MEM-08 | strncpy result may have no terminator | STR32-C | 21.17 |
| C-MEM-09 | sizeof of a pointer used as the size of what it points to | ARR38-C, EXP01-C | 21.18 |
| C-MEM-10 | Stack space sized by a variable (alloca or variable length array) | ARR32-C | 18.8 |
| C-MEM-11 | Address of a local variable returned | DCL30-C | 18.6 |
| C-MEM-12 | Memory used after it was freed | MEM30-C | 22.2, Dir 4.12 |
| C-MEM-13 | Memory freed twice | MEM30-C | 22.2 |
| C-MEM-14 | free() called on memory that was not allocated | MEM34-C | 22.2 |
| C-MEM-15 | realloc result written over the only pointer; the memory is lost if it fails | MEM31-C | 22.1 |
| C-MEM-16 | Allocation result used without a check for NULL | ERR33-C, EXP34-C | Dir 4.7 |
| C-MEM-17 | Space for a string without room for the terminator | STR31-C, MEM35-C | 21.17 |
| C-MEM-18 | Allocation size multiplied without an overflow check | INT30-C, MEM35-C | 12.4 |
| C-MEM-19 | Allocated the size of a pointer, not of the object | MEM35-C | Dir 4.12 |
| C-MEM-20 | Array index from outside used without a limit | ARR30-C | 18.1, Dir 4.14 |
| C-MEM-21 | Loop runs one element past the end of the array | ARR30-C | 18.1 |
| C-MEM-23 | Pointer used before it was given a value | EXP33-C | 9.1 |
| C-MEM-24 | snprintf result used as a position or length; it can be larger than the buffer | ERR33-C | Dir 4.7 |
| C-MEM-25 | Terminator written one byte past the end after a full read | ARR30-C | 18.1 |
| C-MEM-26 | Received bytes used as a string without a terminator | STR32-C | 21.17 |
| C-MEM-27 | Pointer moved by a sizeof amount, so it is scaled twice | ARR39-C | 18.1 |
| C-MEM-28 | Copy limit is the size of the source, not of the destination | ARR38-C | 21.18 |
| C-MEM-29 | Early return leaves allocated memory behind | MEM31-C | 22.1 |
| C-MEM-30 | Fields read from a message before its length is checked | ARR30-C | 18.1 |
| C-MEM-31 | Sizes fixed in the source show that the write does not fit | ARR30-C, ARR38-C | 18.1, 21.18 |
| C-MEM-32 | Variable read before it was given a value | EXP33-C | 9.1 |
| C-MEM-33 | Pointer used where it is known to be NULL, or before it is checked for NULL | EXP34-C | Dir 4.1 |
| C-MEM-34 | Allocated memory is never released in this function or handed on | MEM31-C | 22.1 |
| C-MEM-35 | Sizes fixed in the source show that the read goes past the end | ARR30-C, ARR38-C | 18.1, 21.18 |
| C-INT-01 | atoi or a similar function hides bad and out of range numbers | ERR34-C | 21.7 |
| C-INT-02 | Signed length checked only against the upper limit; a negative one passes | INT31-C | 10.4 |
| C-INT-03 | Shift by a negative or too large amount, or into the sign bit | INT34-C | 12.2 |
| C-INT-04 | Length stored in a type too small to hold it | INT31-C | 10.3 |
| C-INT-05 | Unsigned value compared with less than zero; the check can never be true | MSC12-C | 14.3 |
| C-INT-06 | Countdown loop on an unsigned variable never ends | INT30-C | 14.2 |
| C-INT-07 | Division by a value from outside without a check for zero | INT33-C | Dir 4.1 |
| C-INT-08 | Character function called with plain char; negative values read outside its table | STR37-C | 21.13 |
| C-INT-09 | getchar or fgetc result kept in a char, so end of file and byte 255 look the same | FIO34-C | 22.7 |
| C-INT-10 | Unsigned subtraction from an outside length can wrap to a huge number | INT30-C | Dir 4.1 |
| C-INT-11 | Byte buffer read as a wider type: alignment, byte order and aliasing are not guaranteed | EXP36-C, EXP39-C | 11.3 |
| C-INT-12 | Floating point values compared for exact equality | FLP02-C | none |
| C-INT-13 | Size from outside used in arithmetic that can wrap before it is checked | INT30-C, INT32-C | Dir 4.1 |
| C-INT-14 | Arithmetic on an outside value that can overflow | INT32-C | Dir 4.1 |
| C-FMT-01 | Format string comes from a variable | FIO30-C | 21.6 |
| C-FMT-02 | Log message comes from a variable and is used as a format | FIO30-C | 21.6 |
| C-FMT-03 | Number of values does not match the format string | FIO47-C | 21.6 |
| C-CMD-01 | Shell command built from variable text (system, popen) | ENV33-C, STR02-C | 21.21 |
| C-CMD-02 | Shell started with a variable command (sh -c) | ENV33-C | 21.21 |
| C-FIL-01 | File checked by name, then used by name; it can change in between | FIO45-C | none |
| C-FIL-02 | Temporary file name that another process can claim first (mktemp, tmpnam, tempnam) | FIO21-C | 21.6 |
| C-FIL-04 | File or folder everyone can change | FIO06-C | none |
| C-FIL-05 | Path from outside used to open or change a file | FIO02-C | Dir 4.14 |
| C-PRV-01 | Result of dropping privileges is ignored | POS37-C | none |
| C-PRV-02 | User changed before the groups, so group rights stay | POS36-C | none |
| C-PRV-03 | Environment variable trusted for a path, command or size | ENV02-C | 21.8 |
| C-CRY-01 | Secret made with a predictable random generator (rand, random, drand48) | MSC30-C, MSC32-C | 21.24 |
| C-CRY-04 | Secret cleared with memset just before it goes out of use; the compiler may remove it | MSC06-C | none |
| C-SEC-01 | Password, key or token written in source | MSC41-C | none |
| C-SEC-02 | Password compared with a fixed value: a built-in account or back door | MSC41-C | none |
| C-CON-01 | Signal handler calls a function that is not safe there | SIG30-C | 21.5 |
| C-CON-02 | Signal handler changes a variable that is not volatile sig_atomic_t | SIG31-C | 21.5 |
| C-CON-04 | Function with hidden shared state used in threaded code (strtok, localtime and others) | CON33-C | none |
| C-CON-05 | Variable shared with an interrupt is not volatile or atomic | CON43-C | Dir 5.1 |
| C-CON-08 | volatile used as if it made a counter safe between threads | CON02-C, CON43-C | Dir 5.1 |
| C-CON-09 | Thread or lock call result ignored | ERR33-C | 17.7 |
| C-SAF-07 | Two locks are taken in opposite order, so two threads can stop each other | CON35-C, POS51-C | Dir 5.2 |
| C-SAF-12 | Memory allocated again and again in an endless loop | MEM31-C | 21.3 |
| C-SAF-03 | Number from outside compared without a check for NaN or infinity | FLP04-C | Dir 4.15 |
| C-ERR-01 | Result of a call that can fail is ignored | ERR33-C, POS54-C | 17.7, Dir 4.7 |
| C-ERR-02 | Result used as a pointer without a check for NULL | EXP34-C, ERR33-C | Dir 4.7 |
| C-ERR-04 | assert with a side effect; the work disappears in release builds | EXP44-C, PRE31-C | 13.1 |
| C-ERR-06 | strtol result used without checking errno or the end pointer | ERR30-C, ERR34-C | 22.8, 22.9 |
| C-ERR-07 | Result compared with a value the call never returns, so a failure is not seen | ERR33-C | Dir 4.7 |
| C-LOG-01 | Assignment inside a condition where a comparison was likely meant | EXP45-C | 13.4 |
| C-LOG-02 | Comparison written as a statement; it does nothing | MSC12-C | 2.2 |
| C-LOG-03 | Semicolon right after if, for or while; the body always runs | EXP15-C | 15.6 |
| C-LOG-04 | Indented line looks guarded but is not, because the braces are missing | EXP19-C | 15.6 |
| C-LOG-05 | Case falls through to the next one without a note | MSC17-C | 16.3 |
| C-LOG-06 | switch on outside data has no default | MSC01-C | 16.4 |
| C-LOG-07 | & or &#124; mixed with a comparison without brackets | EXP00-C | 12.1 |
| C-LOG-09 | Macro arguments or result without brackets | PRE01-C, PRE02-C | 20.7 |
| C-LOG-10 | Code after return, break or goto can never run | MSC07-C | 2.1 |
| C-LOG-11 | ! applies to one side only, not to the whole comparison | EXP00-C | 12.1 |
| C-LOG-12 | Macro with several statements breaks under if | PRE10-C | none |
| C-RES-01 | File, socket or handle opened and never closed in this function | FIO42-C | 22.1 |
| C-RES-02 | Function calls itself with no limit on depth | MEM05-C | 17.2 |
| C-UND-01 | Variable changed twice in one expression | EXP30-C | 13.2 |
| C-UND-02 | String literal changed through a pointer | STR30-C | 7.4 |
| C-UND-03 | Overflow check that relies on overflow; the compiler may remove it | INT32-C | 1.3 |
| C-OLD-01 | Pre-1989 (K&R) function definition: the compiler does not check the arguments. Removed in C23 | DCL07-C | 8.2 |
| C-OLD-02 | Obsolete function (bcopy, bzero, index, ftime, usleep and others) | MSC24-C | none |
| C-OLD-03 | Function declared without its parameters; the compiler does not check calls | DCL20-C, DCL07-C | 8.2 |
| C-BLD-06 | Compiler warnings are off, or a security warning is turned off | MSC00-C | none |
| C-TCH-02 | Compiler message turned off in an embedded project or pragma | MSC00-C | none |
| C-QLT-03 | Static function is never used | MSC12-C | 2.1 |
| C-QLT-04 | Result is stored but never used | MSC13-C | 2.2 |

101 of 212 checks have a close match. The others are about builds, platforms, devices, cryptography, access or age, where these standards say little or nothing: C-MEM-22, C-FMT-04, C-CMD-03, C-SQL-01, C-SQL-02, C-FIL-03, C-FIL-06, C-FIL-07, C-PRV-04, C-PRV-05, C-CRY-02, C-CRY-03, C-CRY-05, C-CRY-06, C-CRY-07, C-TLS-01, C-TLS-02, C-TLS-03, C-TLS-04, C-TLS-05, C-TLS-06, C-TLS-07, C-NET-01, C-NET-02, C-NET-03, C-NET-04, C-NET-05, C-NET-06, C-CON-03, C-CON-06, C-CON-07, C-ERR-03, C-ERR-05, C-LOG-08, C-RES-03, C-RES-04, C-EMB-01, C-EMB-02, C-EMB-03, C-EMB-04, C-EMB-05, C-EMB-06, C-EMB-07, C-KRN-01, C-KRN-02, C-KRN-03, C-KRN-04, C-FFI-01, C-FFI-02, C-FFI-03, C-DIS-01, C-DIS-02, C-DIS-03, C-DIS-04, C-BLD-01, C-BLD-02, C-BLD-03, C-BLD-04, C-BLD-05, C-BLD-07, C-BLD-08, C-BLD-09, C-BLD-10, C-SAF-01, C-SAF-02, C-SAF-04, C-SAF-05, C-SAF-06, C-SAF-08, C-SAF-09, C-SAF-10, C-SAF-11, C-ACC-01, C-ACC-02, C-QLT-01, C-QLT-02, C-QLT-05, C-QLT-06, C-WIN-01, C-WIN-02, C-WIN-03, C-WIN-04, C-WIN-05, C-WIN-06, C-WIN-07, C-WIN-08, C-WIN-09, C-WIN-10, C-WIN-11, C-WIN-12, C-WIN-13, C-WIN-14, C-MAC-01, C-MAC-02, C-MAC-03, C-MAC-04, C-MAC-05, C-MAC-06, C-MAC-07, C-MAC-08, C-TCH-01, C-TCH-03, C-OLD-04, C-OLD-05, C-OLD-06, C-OLD-07, C-OLD-08, C-OLD-09, C-OLD-10, C-ANA-01, C-ANA-02.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.
