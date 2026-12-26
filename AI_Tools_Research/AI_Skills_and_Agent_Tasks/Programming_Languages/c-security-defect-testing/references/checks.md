# Checks

The 212 checks the tools make by themselves. They are the fast part of the skill, not its scope: the full scope is `language-surface.md`.

"Inspection" means the line, build or compiled file settles the question and no test is needed.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.

## Memory

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-MEM-01 | gets() reads without any limit (CWE-242) | Send more bytes than the buffer holds | fgets with the buffer size, and handle a line that did not fit |
| C-MEM-02 | String copied into a fixed buffer without a limit (strcpy, stpcpy, wcscpy) (CWE-120) | Pass a string one byte longer than the buffer | Check the length first and refuse, or snprintf and check its result |
| C-MEM-03 | String appended without a limit (strcat, wcscat) (CWE-120) | Call with inputs whose total is longer than the buffer | Track the space left, and refuse what does not fit |
| C-MEM-04 | sprintf writes variable text without a limit (CWE-120) | Pass a value longer than the buffer | snprintf with the buffer size, and treat a cut result as an error |
| C-MEM-05 | scanf reads a string without a width (CWE-120) | Type a word longer than the buffer | Give a width one smaller than the buffer, or fgets and parse |
| C-MEM-06 | Copy length is not compared with the size of the destination (CWE-787) | Call with a length larger than the destination | Compare with the destination size before copying, and refuse |
| C-MEM-07 | strncat given the whole buffer size instead of the space left (CWE-193) | Fill the buffer, then append | sizeof buf - strlen(buf) - 1 |
| C-MEM-08 | strncpy result may have no terminator (CWE-170) | Pass a source exactly as long as the buffer | Set the last byte to zero, or use snprintf |
| C-MEM-09 | sizeof of a pointer used as the size of what it points to (CWE-467) | Check how many bytes are copied or cleared | sizeof *ptr times the count, or pass the size in |
| C-MEM-10 | Stack space sized by a variable (alloca or variable length array) (CWE-789) | Call with a very large and a negative size | A fixed maximum, or malloc with a checked size |
| C-MEM-11 | Address of a local variable returned (CWE-562) | Call twice and read the first result | Caller supplies the buffer, or allocate and document who frees it |
| C-MEM-12 | Memory used after it was freed (CWE-416) | Run the path under the address sanitizer | Set the pointer to NULL after free, and end the use before it |
| C-MEM-13 | Memory freed twice (CWE-415) | Run both frees under the address sanitizer | One owner and one free; set the pointer to NULL |
| C-MEM-14 | free() called on memory that was not allocated (CWE-590) | Run the path under the address sanitizer | Remove the free, or allocate the memory |
| C-MEM-15 | realloc result written over the only pointer; the memory is lost if it fails (CWE-401) | Make realloc fail and look for the leak | Keep the result in a second pointer and check it first |
| C-MEM-16 | Allocation result used without a check for NULL (CWE-690) | Make the allocation fail | Check for NULL and return an error |
| C-MEM-17 | Space for a string without room for the terminator (CWE-131) | Copy a string that fills it, under the address sanitizer | strlen(s) + 1 |
| C-MEM-18 | Allocation size multiplied without an overflow check (CWE-680) | Pass a count that makes the product wrap | calloc(count, size), or compare count with SIZE_MAX / size |
| C-MEM-19 | Allocated the size of a pointer, not of the object (CWE-131) | Fill the object under the address sanitizer | malloc(sizeof *ptr) |
| C-MEM-20 | Array index from outside used without a limit (CWE-129) | Index equal to the size, far beyond it, and negative | Compare with the number of elements before use, on both sides for signed types |
| C-MEM-21 | Loop runs one element past the end of the array (CWE-193) | Run the loop under the address sanitizer | Use < with the number of elements |
| C-MEM-22 | memset arguments swapped: the length is zero (CWE-687) | Look at the memory after the call | memset(ptr, value, size) |
| C-MEM-23 | Pointer used before it was given a value (CWE-457) | Run the path under the memory checker | Give it a value or NULL, and check it |
| C-MEM-24 | snprintf result used as a position or length; it can be larger than the buffer (CWE-787) | Pass text longer than the buffer | Compare the result with the buffer size first; negative means failure |
| C-MEM-25 | Terminator written one byte past the end after a full read (CWE-193) | Send exactly the buffer size | Read sizeof buf - 1 bytes |
| C-MEM-26 | Received bytes used as a string without a terminator (CWE-170) | Send a full buffer with no zero byte | Terminate after the received length, or use length based functions |
| C-MEM-27 | Pointer moved by a sizeof amount, so it is scaled twice (CWE-468) | Compare the address with the expected one | ptr + 1, or cast to a byte pointer first |
| C-MEM-28 | Copy limit is the size of the source, not of the destination (CWE-805) | Fill the source completely | Use the size of the destination |
| C-MEM-29 | Early return leaves allocated memory behind (CWE-401) | Take the error path under the leak checker | One exit that frees everything |
| C-MEM-30 | Fields read from a message before its length is checked (CWE-125) | Send a message shorter than the fields it should hold | Check the received length before the first read |
| C-MEM-31 | Sizes fixed in the source show that the write does not fit (CWE-787) | Run the call under the address sanitizer | Make the buffer large enough, or copy only what fits |
| C-MEM-32 | Variable read before it was given a value (CWE-457) | Run the path under the memory checker | Give it a value where it is declared |
| C-MEM-33 | Pointer used where it is known to be NULL, or before it is checked for NULL (CWE-476) | Call with NULL | Check first, then use |
| C-MEM-34 | Allocated memory is never released in this function or handed on (CWE-401) | Run it many times under the leak checker | Free it on every path, or document who does |
| C-MEM-35 | Sizes fixed in the source show that the read goes past the end (CWE-126) | Run the call under the address sanitizer | Read only what the source holds |

## Integers, sizes and conversions

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-INT-01 | atoi or a similar function hides bad and out of range numbers (CWE-20) | Pass text, an empty string and a very large number | strtol with errno, end pointer and range checks |
| C-INT-02 | Signed length checked only against the upper limit; a negative one passes (CWE-195) | Pass -1 | Use size_t, or check for less than zero too |
| C-INT-03 | Shift by a negative or too large amount, or into the sign bit (CWE-1335) | Run under the undefined behavior sanitizer | Unsigned types, and check the amount |
| C-INT-04 | Length stored in a type too small to hold it (CWE-197) | Pass a length of 256 or 65536 | size_t, or refuse larger values |
| C-INT-05 | Unsigned value compared with less than zero; the check can never be true (CWE-570) | Inspection. Read the types | Compare before the subtraction or conversion |
| C-INT-06 | Countdown loop on an unsigned variable never ends (CWE-835) | Run it with a time limit | while (i-- > 0) |
| C-INT-07 | Division by a value from outside without a check for zero (CWE-369) | Pass 0 | Refuse zero, and INT_MIN / -1 for signed types |
| C-INT-08 | Character function called with plain char; negative values read outside its table (CWE-704) | Pass bytes above 127 | Cast to unsigned char |
| C-INT-09 | getchar or fgetc result kept in a char, so end of file and byte 255 look the same (CWE-197) | Read a file with byte 255 in it | Keep it in an int |
| C-INT-10 | Unsigned subtraction from an outside length can wrap to a huge number (CWE-191) | Pass a length smaller than the part taken off | Check that the length is large enough first |
| C-INT-11 | Byte buffer read as a wider type: alignment, byte order and aliasing are not guaranteed (CWE-843) | Read from an odd address under the sanitizer; compare byte order | memcpy into the type, then convert the byte order |
| C-INT-12 | Floating point values compared for exact equality (CWE-1077) | Inspection. Read the line | Compare the difference with a tolerance |
| C-INT-13 | Size from outside used in arithmetic that can wrap before it is checked (CWE-190) | Pass the largest value of the type | Check with subtraction, not addition: n > max - header |
| C-INT-14 | Arithmetic on an outside value that can overflow (CWE-190) | Pass the largest and smallest value of the type | Check the range before the arithmetic, or use checked arithmetic |

## Format strings

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-FMT-01 | Format string comes from a variable (CWE-134) | Pass %x and %s sequences in a test process | printf("%s", text) |
| C-FMT-02 | Log message comes from a variable and is used as a format (CWE-134) | Pass %x sequences | syslog(level, "%s", text) |
| C-FMT-03 | Number of values does not match the format string (CWE-685) | Inspection. Count them | Match them, and turn on -Wformat=2 |
| C-FMT-04 | %n writes to memory through a format string (CWE-134) | Inspection. Read the format | Use the return value of printf |

## Commands and programs

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-CMD-01 | Shell command built from variable text (system, popen) (CWE-78) | Input with a separator that creates a marker file | posix_spawn or execve with a list of arguments and no shell |
| C-CMD-02 | Shell started with a variable command (sh -c) (CWE-78) | Input with a separator that creates a marker file | Run the program directly with a list of arguments |
| C-CMD-03 | Program started by name only, so PATH decides which one runs (CWE-426) | Put a program with that name first in PATH | Full path, and a fixed environment |

## Databases and structured input

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-SQL-01 | SQL statement built from variable text (CWE-89) | Input with a quote, on a temporary database | Prepared statement with bound values |
| C-SQL-02 | XML parser loads outside entities or files (CWE-611) | Document that names a marker file as an entity | Remove NOENT and DTDLOAD; add XML_PARSE_NONET |

## Files and paths

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-FIL-01 | File checked by name, then used by name; it can change in between (CWE-367) | Swap the file between the check and the use | Open first, then fstat the open file; O_NOFOLLOW |
| C-FIL-02 | Temporary file name that another process can claim first (mktemp, tmpnam, tempnam) (CWE-377) | Create the returned name first | mkstemp |
| C-FIL-03 | Fixed file name in a shared temporary folder (CWE-377) | Place a link with that name first | mkstemp, or a private folder |
| C-FIL-04 | File or folder everyone can change (CWE-732) | Inspection. Read the mode | The smallest mode that works, such as 0600 or 0640 |
| C-FIL-05 | Path from outside used to open or change a file (CWE-22) | Path with ../ that reaches a marker file | Fixed list of names, or realpath and compare with the allowed folder |
| C-FIL-06 | open() creates a file without a mode, so its permissions are random (CWE-732) | Create it and look at the mode | Give the third argument |
| C-FIL-07 | chroot without chdir leaves a way out (CWE-243) | Inspection. Read the calls that follow | chdir("/") at once, then drop privileges |

## Privileges and environment

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-PRV-01 | Result of dropping privileges is ignored (CWE-273) | Make setuid fail and see that the program goes on | Check the result and stop |
| C-PRV-02 | User changed before the groups, so group rights stay (CWE-696) | Inspection. Read the order | setgroups, setgid, then setuid, each checked |
| C-PRV-03 | Environment variable trusted for a path, command or size (CWE-807) | Set the variable to a hostile value | secure_getenv, then check it like any input |
| C-PRV-04 | Library loaded by a variable or relative name (CWE-114) | Put a marker library first in the search path | Full path, fixed in the source |
| C-PRV-05 | getlogin or cuserid used to decide who the user is (CWE-807) | Inspection. Read the line | getpwuid(geteuid()) |

## Cryptography

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-CRY-01 | Secret made with a predictable random generator (rand, random, drand48) (CWE-338) | Seed twice with the same value and compare | getrandom, getentropy, RAND_bytes or the hardware generator |
| C-CRY-02 | Broken or weak algorithm (MD5, SHA-1, DES, RC4, ECB, crypt) (CWE-327) | Inspection. Read the call and its purpose | SHA-256 or better, AES-GCM or ChaCha20-Poly1305, Argon2 for passwords |
| C-CRY-03 | Secret compared with memcmp or strcmp, which stops at the first difference (CWE-208) | Compare the work done for an early and a late difference | CRYPTO_memcmp, or a constant time compare |
| C-CRY-04 | Secret cleared with memset just before it goes out of use; the compiler may remove it (CWE-14) | Look for the call in the optimized code | explicit_bzero, memset_s or OPENSSL_cleanse |
| C-CRY-05 | Key or initialization vector written in source (CWE-321) | Inspection. Read the line | Load the key from protected storage; make a new random vector each time |
| C-CRY-06 | Result of the random generator or a cryptographic call is ignored (CWE-252) | Make the call fail and see that the program goes on | Check the result and stop |
| C-CRY-07 | Key too short (CWE-326) | Inspection. Read the size | RSA 3072 or more, or a current elliptic curve |

## TLS and certificates

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-TLS-01 | Certificate validation turned off in OpenSSL or wolfSSL (CWE-295) | Inspection. Read the call; confirm with a self-signed server | SSL_VERIFY_PEER with the right CA file |
| C-TLS-02 | Certificate validation turned off in libcurl (CWE-295) | Inspection. Read the call; confirm with a self-signed server | Remove the option, or set CURLOPT_CAINFO |
| C-TLS-03 | Host name check turned off or weakened in libcurl (CWE-297) | Inspection. Read the value; it must be 2 | CURLOPT_SSL_VERIFYHOST 2 |
| C-TLS-04 | Old protocol version allowed (SSL 2, SSL 3, TLS 1.0, TLS 1.1) (CWE-327) | Inspection. Read the call; confirm with a client limited to that version | TLS_method with a minimum of TLS 1.2 |
| C-TLS-05 | OpenSSL client never checks the host name (CWE-297) | Inspection. Read the file; confirm with a certificate for another name | SSL_set1_host before the handshake |
| C-TLS-06 | Certificate validation off or optional in Mbed TLS (CWE-295) | Inspection. Read the call; confirm with a self-signed server | MBEDTLS_SSL_VERIFY_REQUIRED and a CA chain |
| C-TLS-07 | Verify callback accepts everything (CWE-295) | Inspection. Read the function | Return the library's own decision |

## Secrets

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-SEC-01 | Password, key or token written in source (CWE-798) | Inspection. Read the line | Replace the secret itself first, then load it from protected storage. It stays in git history and in the compiled file |
| C-SEC-02 | Password compared with a fixed value: a built-in account or back door (CWE-798) | Inspection. Read the line | Remove it; store a salted hash per device |

## Network and serial input

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-NET-01 | Clear text network protocol (CWE-319) | Inspection. Read the address | The TLS or SSH version, or a protected conduit where the device has none |
| C-NET-02 | Service listens on every network interface (CWE-1327) | Inspection. Read the bind call | Bind to the interface that needs it, from configuration |
| C-NET-03 | Received data used without checking how much arrived (CWE-130) | Send half a message | Loop until all bytes arrive, and handle 0 and negative results |
| C-NET-04 | Blocking receive or connect with no time limit in this file (CWE-400) | A peer that connects and stays silent | SO_RCVTIMEO, poll or select with a limit |
| C-NET-05 | Obsolete address function (gethostbyname, inet_addr, inet_ntoa) (CWE-477) | Inspection. Read the call | getaddrinfo, inet_pton and inet_ntop |
| C-NET-06 | Length or count taken from a message and used without a limit (CWE-130) | Send the largest value the field can hold, then one that is too small | Compare with the bytes received and the space available before use |

## Concurrency, signals and interrupts

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-CON-01 | Signal handler calls a function that is not safe there (CWE-479) | Inspection. Read the handler | Set a volatile sig_atomic_t flag and do the work in the main loop |
| C-CON-02 | Signal handler changes a variable that is not volatile sig_atomic_t (CWE-364) | Inspection. Read the declaration | volatile sig_atomic_t, or a lock-free atomic |
| C-CON-03 | Return while a lock is still held (CWE-667) | Take that path, then try the lock with a time limit | One exit that unlocks |
| C-CON-04 | Function with hidden shared state used in threaded code (strtok, localtime and others) (CWE-663) | Two threads at the same time under the thread sanitizer | The _r version |
| C-CON-05 | Variable shared with an interrupt is not volatile or atomic (CWE-362) | Inspection. Read the declaration and both users | volatile for single reads, and a critical section for anything longer |
| C-CON-06 | Interrupt handler calls a function that can block, allocate or wait (CWE-662) | Inspection. Read the handler | Set a flag or give a semaphore, and do the work in a task |
| C-CON-07 | RTOS call without FromISR inside an interrupt handler (CWE-662) | Inspection. Read the handler | The FromISR version, then portYIELD_FROM_ISR |
| C-CON-08 | volatile used as if it made a counter safe between threads (CWE-667) | Inspection. Read the users | _Atomic, or a lock |
| C-CON-09 | Thread or lock call result ignored (CWE-252) | Inspection. Read the line | Check it and handle the failure |

## Error handling

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-ERR-01 | Result of a call that can fail is ignored (CWE-252) | Make the call fail and see what the caller learns | Check it, report it, and decide whether to go on |
| C-ERR-02 | Result used as a pointer without a check for NULL (CWE-476) | Make the call fail | Check for NULL before use |
| C-ERR-03 | assert checks data from outside; it stops the program, or is gone in release builds (CWE-617) | Inspection. Build with and without NDEBUG | Check in normal code and return an error |
| C-ERR-04 | assert with a side effect; the work disappears in release builds (CWE-670) | Inspection. Read the line | Do the work first, then assert the result |
| C-ERR-05 | Error detected and nothing done (CWE-390) | Inspection. Read the empty branch | Handle it or report it |
| C-ERR-06 | strtol result used without checking errno or the end pointer (CWE-252) | Pass text and a very large number | Set errno to 0, check it, and check the end pointer |
| C-ERR-07 | Result compared with a value the call never returns, so a failure is not seen (CWE-253) | Make the call fail | Compare with the value the manual gives for failure |

## Logic

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-LOG-01 | Assignment inside a condition where a comparison was likely meant (CWE-481) | Inspection. Read the line | == , or extra brackets if it is meant |
| C-LOG-02 | Comparison written as a statement; it does nothing (CWE-482) | Inspection. Read the line | = |
| C-LOG-03 | Semicolon right after if, for or while; the body always runs (CWE-670) | Inspection. Read the line | Remove it |
| C-LOG-04 | Indented line looks guarded but is not, because the braces are missing (CWE-483) | Inspection. Read the block | Braces on every branch |
| C-LOG-05 | Case falls through to the next one without a note (CWE-484) | Inspection. Read the switch | break, or [[fallthrough]] if meant |
| C-LOG-06 | switch on outside data has no default (CWE-478) | Send a value no case covers | A default that refuses the message |
| C-LOG-07 | & or \| mixed with a comparison without brackets (CWE-783) | Inspection. Read the precedence | if ((flags & MASK) == VALUE) |
| C-LOG-08 | Strings compared with == compare addresses (CWE-597) | Inspection. Read the line | strcmp |
| C-LOG-09 | Macro arguments or result without brackets (CWE-783) | Inspection. Expand it with a + b | Brackets around each argument and the whole result |
| C-LOG-10 | Code after return, break or goto can never run (CWE-561) | Inspection. Read the block | Remove it, or fix the condition |
| C-LOG-11 | ! applies to one side only, not to the whole comparison (CWE-480) | Inspection. Read the precedence | if (!(a & b)), or a != b |
| C-LOG-12 | Macro with several statements breaks under if (CWE-670) | Inspection. Expand it under an if without braces | do { ... } while (0) |

## Resources and exhaustion

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-RES-01 | File, socket or handle opened and never closed in this function (CWE-775) | Count open files over many calls | Close it on every path |
| C-RES-02 | Function calls itself with no limit on depth (CWE-674) | Input nested far deeper than normal | A depth limit, or a loop |
| C-RES-03 | Allocation sized by outside data without a limit (CWE-789) | Ask for the largest size | A maximum that fits the protocol and the device |
| C-RES-04 | Loop count taken from outside without a limit (CWE-834) | Send the largest count | Compare with the most the message can hold |

## Undefined and unspecified behavior

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-UND-01 | Variable changed twice in one expression (CWE-758) | Inspection. Read the line | Separate statements |
| C-UND-02 | String literal changed through a pointer (CWE-758) | Run the path | A char array |
| C-UND-03 | Overflow check that relies on overflow; the compiler may remove it (CWE-758) | Inspection. Look at the optimized code | Compare before the arithmetic |

## Embedded, firmware and RTOS

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-EMB-01 | Hardware register read or written through a pointer that is not volatile (CWE-758) | Inspection. Read the type | volatile, or the vendor's register definitions |
| C-EMB-02 | Waits for a hardware flag with no time limit (CWE-835) | Stub the register so the flag never comes | A counter or timer that ends the wait with an error |
| C-EMB-03 | Watchdog turned off (CWE-693) | Inspection. Read the line and whether it is turned on later | Keep it on, and feed it only when every task is healthy |
| C-EMB-04 | Debug port or read-out protection left open (CWE-1191) | Inspection. Read the option bytes or fuse settings | Lock it for production, with a controlled way to unlock |
| C-EMB-05 | Firmware or program written to flash with no signature check in this file (CWE-494) | Offer an image with one changed byte to the update function | Verify a signature before writing and again before starting |
| C-EMB-06 | RTOS stack overflow check or assert turned off (CWE-121) | Inspection. Read the configuration | configCHECK_FOR_STACK_OVERFLOW 2, and an assert that reaches a safe state |
| C-EMB-07 | Busy delay inside an interrupt handler (CWE-1322) | Inspection. Read the handler | A timer or a task |

## Kernel and drivers

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-KRN-01 | Result of copy_from_user or copy_to_user ignored (CWE-252) | Pass a bad address in a test machine | Return -EFAULT |
| C-KRN-02 | User memory read twice; it can change in between (CWE-367) | Change it between the reads in a test machine | Copy once and use the copy |
| C-KRN-03 | Device control handler without a permission check (CWE-862) | Inspection. Read the handler | capable() or a permission check for each command |
| C-KRN-04 | Structure copied to user space without clearing it first (CWE-908) | Look for old bytes in the padding | memset first, or zero the allocation |

## Boundaries with other languages

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-FFI-01 | Function called from Python, Java, Node or another language takes a pointer and length without checking them (CWE-20) | Call it from that language with wrong sizes and types | Check type, NULL and length at the boundary |
| C-FFI-02 | Result from the other language's runtime used without a check (CWE-476) | Make the call fail | Check for NULL or a pending exception |
| C-FFI-03 | Memory or reference from the other language's runtime is never released (CWE-401) | Inspection. Read the exits | Release it on every path |

## Disclosure and debug code

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-DIS-01 | Memory address or internal detail printed or logged (CWE-497) | Inspection. Read the format | Leave it out |
| C-DIS-02 | Secret written to a log or the console (CWE-532) | Inspection. Read the arguments | Leave it out, or write a fixed mark |
| C-DIS-03 | Debug, test or back door code can switch off a check (CWE-489) | Inspection. Read the condition | Remove it from the source of production builds |
| C-DIS-04 | Behavior changes on a fixed date, time or random value (CWE-511) | Inspection. Read the condition and ask who put it there | Remove it, or document it as a feature |

## Compiler, linker and compiled files

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-BLD-01 | Stack protection is not turned on (CWE-693) | Inspection. Read the build and the compiled file | -fstack-protector-strong |
| C-BLD-02 | Checked library calls (_FORTIFY_SOURCE) are not turned on (CWE-693) | Inspection. Read the build and the compiled file | -D_FORTIFY_SOURCE=2 or 3 with -O2 |
| C-BLD-03 | Program is not position independent, so addresses are predictable (CWE-693) | Inspection. Read the build and the compiled file | -fPIE -pie |
| C-BLD-04 | Function table stays writable (no full RELRO) (CWE-693) | Inspection. Read the build and the compiled file | -Wl,-z,relro,-z,now |
| C-BLD-05 | Stack or data can be run as code (CWE-693) | Inspection. Read the program headers | -Wl,-z,noexecstack, and fix the assembly file that asks for it |
| C-BLD-06 | Compiler warnings are off, or a security warning is turned off (CWE-1127) | Inspection. Read the build | -Wall -Wextra -Wformat=2 -Wconversion, and fix what they show |
| C-BLD-07 | Library search path is relative or writable by others (CWE-426) | Inspection. Read the RPATH or RUNPATH | Remove it, or use a full protected path |
| C-BLD-08 | Compiled file calls functions that cannot be used safely (CWE-477) | Inspection. Read its imports | Rebuild from source with safe calls |
| C-BLD-09 | Production build keeps debug settings or a test sanitizer (CWE-489) | Inspection. Read the build | A separate release build |
| C-BLD-10 | Compiler option that removes safety or changes arithmetic (CWE-733) | Inspection. Read the build | Remove it, or limit it to the file that needs it |

## Functional safety and control behavior

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-SAF-01 | Fault handler does not bring outputs to a safe state (CWE-636) | Trigger the fault with a stand-in for the outputs, and read them afterward | Set every output to its safe value, record the fault, then restart or stay stopped, as the safety design says |
| C-SAF-02 | Sensor value drives an output without a plausibility check (CWE-1284) | Feed the lowest, highest and a stuck value, and watch the output | Compare with the physical range and the last value, and go to a safe state when it does not fit |
| C-SAF-03 | Number from outside compared without a check for NaN or infinity (CWE-754) | Pass nan and inf; every comparison with NaN is false | isfinite() first, and treat a bad number as a fault |
| C-SAF-04 | Message acts on an output with no integrity check in this file (CWE-353) | Change one bit of a valid message and send it | Check a CRC, or a MAC where someone could change it on purpose, before use |
| C-SAF-05 | Age or quality of a value is stored but never checked (CWE-672) | Stop updating the value and see whether it is still used | Refuse values that are too old or marked bad |
| C-SAF-06 | Values in different units are mixed without a conversion (CWE-682) | Compute one known case by hand and compare | Convert once at the input, and keep the unit in every name |
| C-SAF-07 | Two locks are taken in opposite order, so two threads can stop each other (CWE-833) | Run both paths at the same time under the thread checker | One fixed order for all locks |
| C-SAF-08 | Lock without priority inheritance in code that uses priorities (CWE-667) | Hold the lock in a low priority task while a high priority task waits | A mutex with priority inheritance, not a binary semaphore |
| C-SAF-09 | Control loop waits a fixed time after its work, so its period drifts (CWE-691) | Measure the period with slow work in the loop | Wait until a fixed next time, and report a missed one |
| C-SAF-10 | Watchdog is fed from an interrupt or timer, so a stopped main loop is not noticed (CWE-754) | Stop the main loop and see whether the watchdog acts | Feed it in the main loop, only when every task has reported |
| C-SAF-11 | Safety function, interlock or alarm can be bypassed in code (CWE-693) | Inspection. Read who can set it, how long it lasts and who is told | A key or permission, a time limit, an alarm while active, and a record |
| C-SAF-12 | Memory allocated again and again in an endless loop (CWE-1325) | Run for a long time and watch the free memory and the timing | Allocate once at start |

## Access to functions

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-ACC-01 | Message can change the device or its state with no sign of a login or permission check (CWE-306) | Send the command without logging in | Check who sent it and whether they may do this, before acting |
| C-ACC-02 | Password check with no limit on attempts (CWE-307) | Send wrong passwords quickly and count them | Count failures, slow down, and lock for a time |

## Quality and maintainability

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-QLT-01 | Function has too many paths to test well (complexity above 20) (CWE-1121) | Inspection. Read the count in the note | Split it by task, and test each part |
| C-QLT-02 | Blocks nested more than five deep (CWE-1124) | Inspection. Read the line | Return early, or move inner blocks to functions |
| C-QLT-03 | Static function is never used (CWE-561) | Inspection. Search for the name | Remove it, or call it if a call is missing |
| C-QLT-04 | Result is stored but never used (CWE-563) | Inspection. Read what should happen with it | Use it, or remove it |
| C-QLT-05 | Project has tests, but none of them names this public function (CWE-1076) | Inspection. Read the coverage report of your tests | Add a test for normal, limit and wrong input |
| C-QLT-06 | Note in the code says that work or a fix is missing (CWE-546) | Inspection. Read the note | Finish it, or track it on the POA&M |

## Windows

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-WIN-01 | CreateProcess without a program name, so a path with a space can start another program (CWE-428) | Put a marker program at the first part of the path on a test machine | Pass the full path as the first argument, and quote the command line |
| C-WIN-02 | Program or document opened from variable text (ShellExecute, WinExec) (CWE-78) | Pass a name that starts a harmless marker program | A fixed program with checked arguments |
| C-WIN-03 | Object is open to everyone (security descriptor without an access list) (CWE-732) | Inspection. Read the access list on a test machine | An access list that names who needs access |
| C-WIN-04 | Named pipe can be claimed first by another program or reached over the network (CWE-284) | Create the pipe first from another account, and connect from another machine | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_REJECT_REMOTE_CLIENTS and an access list |
| C-WIN-05 | Result of an impersonation call ignored, so work continues with the service's rights (CWE-273) | Make the call fail and see which account does the work | Stop when it fails, and check RevertToSelf too |
| C-WIN-06 | Registry text used without making sure it ends (CWE-170) | Store a value with no terminator | RegGetValue with RRF_RT_REG_SZ, or add the terminator |
| C-WIN-07 | CreateFile result compared with NULL, but failure is INVALID_HANDLE_VALUE (CWE-253) | Open a file that does not exist | Compare with INVALID_HANDLE_VALUE |
| C-WIN-08 | Memory that can be written and run at the same time (CWE-693) | Inspection. Read the flags | Write first, then change it to read and run only |
| C-WIN-09 | Old Windows cryptography interface (CWE-477) | Inspection. Read the call | The CNG functions, such as BCryptGenRandom |
| C-WIN-10 | Handle asks for every right (CWE-250) | Inspection. Read what the handle is used for | Ask only for the rights that are used |
| C-WIN-11 | Driver control code that anyone may call, or that gets raw user pointers (CWE-782) | Inspection. Read the access and method in the code | FILE_READ_DATA or FILE_WRITE_DATA access, and a buffered method |
| C-WIN-12 | Wide text buffer size given in bytes where characters are expected (CWE-805) | Convert text that fills the buffer | sizeof buffer / sizeof buffer[0] |
| C-WIN-13 | Child program inherits every open handle (CWE-403) | List the handles in the child | FALSE, or a list of the handles it needs |
| C-WIN-14 | Obsolete Windows function that hides errors or has no limit (CWE-477) | Inspection. Read the call | The replacement in the note |

## macOS and iOS

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-MAC-01 | AuthorizationExecuteWithPrivileges runs a program as root without checking it (CWE-250) | Inspection. Read the call | A signed helper installed with SMAppService |
| C-MAC-02 | Certificate check in Secure Transport or Security framework turned off or ignored (CWE-295) | Connect to a local server with a wrong certificate | Use SecTrustEvaluateWithError and stop when it fails |
| C-MAC-03 | XPC service accepts every client (CWE-306) | Connect from another program on a test Mac | Set a code signing requirement for the peer |
| C-MAC-04 | Result of SecRandomCopyBytes ignored (CWE-252) | Make it fail and look at the key | Stop when it is not errSecSuccess |
| C-MAC-05 | CFStringGetCStringPtr can return NULL and is used at once (CWE-476) | Pass text with characters outside ASCII | Fall back to CFStringGetCString and check it |
| C-MAC-06 | Deprecated Apple function (CWE-477) | Inspection. Read the call | The replacement in the note |
| C-MAC-07 | Entitlement removes a protection of macOS (CWE-693) | Inspection. Read the file | Remove it, or record why it is needed |
| C-MAC-08 | Keychain item readable while the device is locked (CWE-522) | Inspection. Read the attribute | kSecAttrAccessibleWhenUnlockedThisDeviceOnly, or after first unlock if it must run in the background |

## Embedded compilers and their projects

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-TCH-01 | Embedded project does not turn on stack protection (CWE-693) | Inspection. Read the project file or the build log | IAR --stack_protection, Arm Compiler -fstack-protector-strong, or the option of your compiler |
| C-TCH-02 | Compiler message turned off in an embedded project or pragma (CWE-1127) | Inspection. Read which message, and why | Turn it on again and correct the code, or record the reason beside it |
| C-TCH-03 | Embedded compiler whose support has to be checked with its vendor (CWE-1104) | Inspection. Read the version, then the vendor's support page | A supported version, or a recorded plan with its known defects list |

## Legacy backlog

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-OLD-01 | Pre-1989 (K&R) function definition: the compiler does not check the arguments. Removed in C23 (CWE-477) | Inspection. Read the definition | Write a prototype definition |
| C-OLD-02 | Obsolete function (bcopy, bzero, index, ftime, usleep and others) (CWE-477) | Inspection. Read the call | The current standard function |
| C-OLD-03 | Function declared without its parameters; the compiler does not check calls (CWE-477) | Inspection. Read the declaration | List the parameters, or void |
| C-OLD-04 | Build fixed to an old C standard (CWE-1104) | Inspection. Read the build | C11 or newer, after a full test |
| C-OLD-05 | Compiler or toolchain without support (CWE-1104) | Inspection. Read the build, container or compiled file | A supported toolchain, after a full test |
| C-OLD-06 | Third-party C library with known vulnerabilities (CWE-1395) | Inspection. Look up the version | Upgrade, or apply the vendor's fix and record it |
| C-OLD-07 | Third-party C library that is out of support, or whose support was not checked (CWE-1104) | Inspection. Read the version | A supported version |
| C-OLD-08 | Built for an operating system or RTOS without support (CWE-1104) | Inspection. Read the build | A supported platform, or protect the device and plan its replacement |
| C-OLD-09 | Time kept in 32 bits; it fails in 2038 or 2106 (CWE-190) | Run with a date after 19 January 2038 | 64-bit time in memory, in files and in messages |
| C-OLD-10 | Third-party C code copied in without a version or source (CWE-1104) | Inspection. Read the folder | Record name, version and origin, and pin it |

## Reported by a compiler or analyzer

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| C-ANA-01 | Memory error reported by the compiler's analyzer (CWE-119) | Follow the path it gives, under the address sanitizer | As the matching memory check says |
| C-ANA-02 | Defect reported by a compiler warning (CWE-710) | Read the warning, then test it | Correct the code, not the warning |
