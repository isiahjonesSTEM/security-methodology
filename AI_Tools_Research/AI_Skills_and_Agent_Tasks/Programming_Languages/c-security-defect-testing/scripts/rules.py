#!/usr/bin/env python3
"""Every check in one table: weakness, how to prove it, how to repair it, and how serious it is by nature.

  python3 rules.py            list the checks
  python3 rules.py --write    rebuild references/checks.md from this table

kind: run      outside input here can take over the program or corrupt memory
      expose   a security control or data is weak
      rely     reliability, logic or portability
proof: T = needs a test (prove.py), I = settled by reading the line or the build
"""
import os
import sys

GROUPS = {
    "MEM": "Memory", "INT": "Integers, sizes and conversions", "FMT": "Format strings", "CMD": "Commands and programs", "SQL": "Databases and structured input",
    "FIL": "Files and paths", "PRV": "Privileges and environment", "CRY": "Cryptography", "TLS": "TLS and certificates", "SEC": "Secrets", "NET": "Network and serial input",
    "CON": "Concurrency, signals and interrupts", "ERR": "Error handling", "LOG": "Logic", "RES": "Resources and exhaustion", "UND": "Undefined and unspecified behavior",
    "EMB": "Embedded, firmware and RTOS", "KRN": "Kernel and drivers", "FFI": "Boundaries with other languages", "DIS": "Disclosure and debug code",
    "BLD": "Compiler, linker and compiled files", "SAF": "Functional safety and control behavior", "ACC": "Access to functions", "QLT": "Quality and maintainability",
    "WIN": "Windows", "MAC": "macOS and iOS", "TCH": "Embedded compilers and their projects", "OLD": "Legacy backlog", "ANA": "Reported by a compiler or analyzer"}
_ = """
MEM-01|CWE-242|run|T|gets() reads without any limit|Send more bytes than the buffer holds|fgets with the buffer size, and handle a line that did not fit
MEM-02|CWE-120|run|T|String copied into a fixed buffer without a limit (strcpy, stpcpy, wcscpy)|Pass a string one byte longer than the buffer|Check the length first and refuse, or snprintf and check its result
MEM-03|CWE-120|run|T|String appended without a limit (strcat, wcscat)|Call with inputs whose total is longer than the buffer|Track the space left, and refuse what does not fit
MEM-04|CWE-120|run|T|sprintf writes variable text without a limit|Pass a value longer than the buffer|snprintf with the buffer size, and treat a cut result as an error
MEM-05|CWE-120|run|T|scanf reads a string without a width|Type a word longer than the buffer|Give a width one smaller than the buffer, or fgets and parse
MEM-06|CWE-787|run|T|Copy length is not compared with the size of the destination|Call with a length larger than the destination|Compare with the destination size before copying, and refuse
MEM-07|CWE-193|run|T|strncat given the whole buffer size instead of the space left|Fill the buffer, then append|sizeof buf - strlen(buf) - 1
MEM-08|CWE-170|run|T|strncpy result may have no terminator|Pass a source exactly as long as the buffer|Set the last byte to zero, or use snprintf
MEM-09|CWE-467|run|T|sizeof of a pointer used as the size of what it points to|Check how many bytes are copied or cleared|sizeof *ptr times the count, or pass the size in
MEM-10|CWE-789|run|T|Stack space sized by a variable (alloca or variable length array)|Call with a very large and a negative size|A fixed maximum, or malloc with a checked size
MEM-11|CWE-562|run|T|Address of a local variable returned|Call twice and read the first result|Caller supplies the buffer, or allocate and document who frees it
MEM-12|CWE-416|run|T|Memory used after it was freed|Run the path under the address sanitizer|Set the pointer to NULL after free, and end the use before it
MEM-13|CWE-415|run|T|Memory freed twice|Run both frees under the address sanitizer|One owner and one free; set the pointer to NULL
MEM-14|CWE-590|run|T|free() called on memory that was not allocated|Run the path under the address sanitizer|Remove the free, or allocate the memory
MEM-15|CWE-401|rely|T|realloc result written over the only pointer; the memory is lost if it fails|Make realloc fail and look for the leak|Keep the result in a second pointer and check it first
MEM-16|CWE-690|rely|T|Allocation result used without a check for NULL|Make the allocation fail|Check for NULL and return an error
MEM-17|CWE-131|run|T|Space for a string without room for the terminator|Copy a string that fills it, under the address sanitizer|strlen(s) + 1
MEM-18|CWE-680|run|T|Allocation size multiplied without an overflow check|Pass a count that makes the product wrap|calloc(count, size), or compare count with SIZE_MAX / size
MEM-19|CWE-131|run|T|Allocated the size of a pointer, not of the object|Fill the object under the address sanitizer|malloc(sizeof *ptr)
MEM-20|CWE-129|run|T|Array index from outside used without a limit|Index equal to the size, far beyond it, and negative|Compare with the number of elements before use, on both sides for signed types
MEM-21|CWE-193|run|T|Loop runs one element past the end of the array|Run the loop under the address sanitizer|Use < with the number of elements
MEM-22|CWE-687|expose|T|memset arguments swapped: the length is zero|Look at the memory after the call|memset(ptr, value, size)
MEM-23|CWE-457|run|T|Pointer used before it was given a value|Run the path under the memory checker|Give it a value or NULL, and check it
MEM-24|CWE-787|run|T|snprintf result used as a position or length; it can be larger than the buffer|Pass text longer than the buffer|Compare the result with the buffer size first; negative means failure
MEM-25|CWE-193|run|T|Terminator written one byte past the end after a full read|Send exactly the buffer size|Read sizeof buf - 1 bytes
MEM-26|CWE-170|run|T|Received bytes used as a string without a terminator|Send a full buffer with no zero byte|Terminate after the received length, or use length based functions
MEM-27|CWE-468|run|T|Pointer moved by a sizeof amount, so it is scaled twice|Compare the address with the expected one|ptr + 1, or cast to a byte pointer first
MEM-28|CWE-805|run|T|Copy limit is the size of the source, not of the destination|Fill the source completely|Use the size of the destination
MEM-29|CWE-401|rely|T|Early return leaves allocated memory behind|Take the error path under the leak checker|One exit that frees everything
MEM-30|CWE-125|run|T|Fields read from a message before its length is checked|Send a message shorter than the fields it should hold|Check the received length before the first read
MEM-31|CWE-787|run|T|Sizes fixed in the source show that the write does not fit|Run the call under the address sanitizer|Make the buffer large enough, or copy only what fits
MEM-32|CWE-457|run|T|Variable read before it was given a value|Run the path under the memory checker|Give it a value where it is declared
MEM-33|CWE-476|rely|T|Pointer used where it is known to be NULL, or before it is checked for NULL|Call with NULL|Check first, then use
MEM-34|CWE-401|rely|T|Allocated memory is never released in this function or handed on|Run it many times under the leak checker|Free it on every path, or document who does
MEM-35|CWE-126|run|T|Sizes fixed in the source show that the read goes past the end|Run the call under the address sanitizer|Read only what the source holds
INT-01|CWE-20|expose|T|atoi or a similar function hides bad and out of range numbers|Pass text, an empty string and a very large number|strtol with errno, end pointer and range checks
INT-02|CWE-195|run|T|Signed length checked only against the upper limit; a negative one passes|Pass -1|Use size_t, or check for less than zero too
INT-03|CWE-1335|rely|T|Shift by a negative or too large amount, or into the sign bit|Run under the undefined behavior sanitizer|Unsigned types, and check the amount
INT-04|CWE-197|run|T|Length stored in a type too small to hold it|Pass a length of 256 or 65536|size_t, or refuse larger values
INT-05|CWE-570|expose|I|Unsigned value compared with less than zero; the check can never be true|Read the types|Compare before the subtraction or conversion
INT-06|CWE-835|rely|T|Countdown loop on an unsigned variable never ends|Run it with a time limit|while (i-- > 0)
INT-07|CWE-369|rely|T|Division by a value from outside without a check for zero|Pass 0|Refuse zero, and INT_MIN / -1 for signed types
INT-08|CWE-704|rely|T|Character function called with plain char; negative values read outside its table|Pass bytes above 127|Cast to unsigned char
INT-09|CWE-197|rely|T|getchar or fgetc result kept in a char, so end of file and byte 255 look the same|Read a file with byte 255 in it|Keep it in an int
INT-10|CWE-191|run|T|Unsigned subtraction from an outside length can wrap to a huge number|Pass a length smaller than the part taken off|Check that the length is large enough first
INT-11|CWE-843|rely|T|Byte buffer read as a wider type: alignment, byte order and aliasing are not guaranteed|Read from an odd address under the sanitizer; compare byte order|memcpy into the type, then convert the byte order
INT-12|CWE-1077|rely|I|Floating point values compared for exact equality|Read the line|Compare the difference with a tolerance
INT-13|CWE-190|run|T|Size from outside used in arithmetic that can wrap before it is checked|Pass the largest value of the type|Check with subtraction, not addition: n > max - header
INT-14|CWE-190|rely|T|Arithmetic on an outside value that can overflow|Pass the largest and smallest value of the type|Check the range before the arithmetic, or use checked arithmetic
FMT-01|CWE-134|run|T|Format string comes from a variable|Pass %x and %s sequences in a test process|printf("%s", text)
FMT-02|CWE-134|run|T|Log message comes from a variable and is used as a format|Pass %x sequences|syslog(level, "%s", text)
FMT-03|CWE-685|run|I|Number of values does not match the format string|Count them|Match them, and turn on -Wformat=2
FMT-04|CWE-134|expose|I|%n writes to memory through a format string|Read the format|Use the return value of printf
CMD-01|CWE-78|run|T|Shell command built from variable text (system, popen)|Input with a separator that creates a marker file|posix_spawn or execve with a list of arguments and no shell
CMD-02|CWE-78|run|T|Shell started with a variable command (sh -c)|Input with a separator that creates a marker file|Run the program directly with a list of arguments
CMD-03|CWE-426|expose|T|Program started by name only, so PATH decides which one runs|Put a program with that name first in PATH|Full path, and a fixed environment
SQL-01|CWE-89|run|T|SQL statement built from variable text|Input with a quote, on a temporary database|Prepared statement with bound values
SQL-02|CWE-611|expose|T|XML parser loads outside entities or files|Document that names a marker file as an entity|Remove NOENT and DTDLOAD; add XML_PARSE_NONET
FIL-01|CWE-367|expose|T|File checked by name, then used by name; it can change in between|Swap the file between the check and the use|Open first, then fstat the open file; O_NOFOLLOW
FIL-02|CWE-377|expose|T|Temporary file name that another process can claim first (mktemp, tmpnam, tempnam)|Create the returned name first|mkstemp
FIL-03|CWE-377|expose|T|Fixed file name in a shared temporary folder|Place a link with that name first|mkstemp, or a private folder
FIL-04|CWE-732|expose|I|File or folder everyone can change|Read the mode|The smallest mode that works, such as 0600 or 0640
FIL-05|CWE-22|run|T|Path from outside used to open or change a file|Path with ../ that reaches a marker file|Fixed list of names, or realpath and compare with the allowed folder
FIL-06|CWE-732|expose|T|open() creates a file without a mode, so its permissions are random|Create it and look at the mode|Give the third argument
FIL-07|CWE-243|expose|I|chroot without chdir leaves a way out|Read the calls that follow|chdir("/") at once, then drop privileges
PRV-01|CWE-273|run|T|Result of dropping privileges is ignored|Make setuid fail and see that the program goes on|Check the result and stop
PRV-02|CWE-696|run|I|User changed before the groups, so group rights stay|Read the order|setgroups, setgid, then setuid, each checked
PRV-03|CWE-807|run|T|Environment variable trusted for a path, command or size|Set the variable to a hostile value|secure_getenv, then check it like any input
PRV-04|CWE-114|run|T|Library loaded by a variable or relative name|Put a marker library first in the search path|Full path, fixed in the source
PRV-05|CWE-807|expose|I|getlogin or cuserid used to decide who the user is|Read the line|getpwuid(geteuid())
CRY-01|CWE-338|expose|T|Secret made with a predictable random generator (rand, random, drand48)|Seed twice with the same value and compare|getrandom, getentropy, RAND_bytes or the hardware generator
CRY-02|CWE-327|expose|I|Broken or weak algorithm (MD5, SHA-1, DES, RC4, ECB, crypt)|Read the call and its purpose|SHA-256 or better, AES-GCM or ChaCha20-Poly1305, Argon2 for passwords
CRY-03|CWE-208|expose|T|Secret compared with memcmp or strcmp, which stops at the first difference|Compare the work done for an early and a late difference|CRYPTO_memcmp, or a constant time compare
CRY-04|CWE-14|expose|T|Secret cleared with memset just before it goes out of use; the compiler may remove it|Look for the call in the optimized code|explicit_bzero, memset_s or OPENSSL_cleanse
CRY-05|CWE-321|expose|I|Key or initialization vector written in source|Read the line|Load the key from protected storage; make a new random vector each time
CRY-06|CWE-252|expose|T|Result of the random generator or a cryptographic call is ignored|Make the call fail and see that the program goes on|Check the result and stop
CRY-07|CWE-326|expose|I|Key too short|Read the size|RSA 3072 or more, or a current elliptic curve
TLS-01|CWE-295|expose|I|Certificate validation turned off in OpenSSL or wolfSSL|Read the call; confirm with a self-signed server|SSL_VERIFY_PEER with the right CA file
TLS-02|CWE-295|expose|I|Certificate validation turned off in libcurl|Read the call; confirm with a self-signed server|Remove the option, or set CURLOPT_CAINFO
TLS-03|CWE-297|expose|I|Host name check turned off or weakened in libcurl|Read the value; it must be 2|CURLOPT_SSL_VERIFYHOST 2
TLS-04|CWE-327|expose|I|Old protocol version allowed (SSL 2, SSL 3, TLS 1.0, TLS 1.1)|Read the call; confirm with a client limited to that version|TLS_method with a minimum of TLS 1.2
TLS-05|CWE-297|expose|I|OpenSSL client never checks the host name|Read the file; confirm with a certificate for another name|SSL_set1_host before the handshake
TLS-06|CWE-295|expose|I|Certificate validation off or optional in Mbed TLS|Read the call; confirm with a self-signed server|MBEDTLS_SSL_VERIFY_REQUIRED and a CA chain
TLS-07|CWE-295|expose|I|Verify callback accepts everything|Read the function|Return the library's own decision
SEC-01|CWE-798|expose|I|Password, key or token written in source|Read the line|Replace the secret itself first, then load it from protected storage. It stays in git history and in the compiled file
SEC-02|CWE-798|run|I|Password compared with a fixed value: a built-in account or back door|Read the line|Remove it; store a salted hash per device
NET-01|CWE-319|expose|I|Clear text network protocol|Read the address|The TLS or SSH version, or a protected conduit where the device has none
NET-02|CWE-1327|expose|I|Service listens on every network interface|Read the bind call|Bind to the interface that needs it, from configuration
NET-03|CWE-130|run|T|Received data used without checking how much arrived|Send half a message|Loop until all bytes arrive, and handle 0 and negative results
NET-04|CWE-400|rely|T|Blocking receive or connect with no time limit in this file|A peer that connects and stays silent|SO_RCVTIMEO, poll or select with a limit
NET-05|CWE-477|rely|I|Obsolete address function (gethostbyname, inet_addr, inet_ntoa)|Read the call|getaddrinfo, inet_pton and inet_ntop
NET-06|CWE-130|run|T|Length or count taken from a message and used without a limit|Send the largest value the field can hold, then one that is too small|Compare with the bytes received and the space available before use
CON-01|CWE-479|run|I|Signal handler calls a function that is not safe there|Read the handler|Set a volatile sig_atomic_t flag and do the work in the main loop
CON-02|CWE-364|rely|I|Signal handler changes a variable that is not volatile sig_atomic_t|Read the declaration|volatile sig_atomic_t, or a lock-free atomic
CON-03|CWE-667|rely|T|Return while a lock is still held|Take that path, then try the lock with a time limit|One exit that unlocks
CON-04|CWE-663|rely|T|Function with hidden shared state used in threaded code (strtok, localtime and others)|Two threads at the same time under the thread sanitizer|The _r version
CON-05|CWE-362|run|I|Variable shared with an interrupt is not volatile or atomic|Read the declaration and both users|volatile for single reads, and a critical section for anything longer
CON-06|CWE-662|rely|I|Interrupt handler calls a function that can block, allocate or wait|Read the handler|Set a flag or give a semaphore, and do the work in a task
CON-07|CWE-662|rely|I|RTOS call without FromISR inside an interrupt handler|Read the handler|The FromISR version, then portYIELD_FROM_ISR
CON-08|CWE-667|rely|I|volatile used as if it made a counter safe between threads|Read the users|_Atomic, or a lock
CON-09|CWE-252|rely|I|Thread or lock call result ignored|Read the line|Check it and handle the failure
ERR-01|CWE-252|rely|T|Result of a call that can fail is ignored|Make the call fail and see what the caller learns|Check it, report it, and decide whether to go on
ERR-02|CWE-476|rely|T|Result used as a pointer without a check for NULL|Make the call fail|Check for NULL before use
ERR-03|CWE-617|expose|I|assert checks data from outside; it stops the program, or is gone in release builds|Build with and without NDEBUG|Check in normal code and return an error
ERR-04|CWE-670|rely|I|assert with a side effect; the work disappears in release builds|Read the line|Do the work first, then assert the result
ERR-05|CWE-390|rely|I|Error detected and nothing done|Read the empty branch|Handle it or report it
ERR-06|CWE-252|rely|T|strtol result used without checking errno or the end pointer|Pass text and a very large number|Set errno to 0, check it, and check the end pointer
ERR-07|CWE-253|rely|T|Result compared with a value the call never returns, so a failure is not seen|Make the call fail|Compare with the value the manual gives for failure
LOG-01|CWE-481|expose|I|Assignment inside a condition where a comparison was likely meant|Read the line|== , or extra brackets if it is meant
LOG-02|CWE-482|rely|I|Comparison written as a statement; it does nothing|Read the line|=
LOG-03|CWE-670|expose|I|Semicolon right after if, for or while; the body always runs|Read the line|Remove it
LOG-04|CWE-483|expose|I|Indented line looks guarded but is not, because the braces are missing|Read the block|Braces on every branch
LOG-05|CWE-484|rely|I|Case falls through to the next one without a note|Read the switch|break, or [[fallthrough]] if meant
LOG-06|CWE-478|expose|T|switch on outside data has no default|Send a value no case covers|A default that refuses the message
LOG-07|CWE-783|expose|I|& or \\| mixed with a comparison without brackets|Read the precedence|if ((flags & MASK) == VALUE)
LOG-08|CWE-597|expose|I|Strings compared with == compare addresses|Read the line|strcmp
LOG-09|CWE-783|rely|I|Macro arguments or result without brackets|Expand it with a + b|Brackets around each argument and the whole result
LOG-10|CWE-561|rely|I|Code after return, break or goto can never run|Read the block|Remove it, or fix the condition
LOG-11|CWE-480|expose|I|! applies to one side only, not to the whole comparison|Read the precedence|if (!(a & b)), or a != b
LOG-12|CWE-670|rely|I|Macro with several statements breaks under if|Expand it under an if without braces|do { ... } while (0)
RES-01|CWE-775|rely|T|File, socket or handle opened and never closed in this function|Count open files over many calls|Close it on every path
RES-02|CWE-674|expose|T|Function calls itself with no limit on depth|Input nested far deeper than normal|A depth limit, or a loop
RES-03|CWE-789|expose|T|Allocation sized by outside data without a limit|Ask for the largest size|A maximum that fits the protocol and the device
RES-04|CWE-834|expose|T|Loop count taken from outside without a limit|Send the largest count|Compare with the most the message can hold
UND-01|CWE-758|rely|I|Variable changed twice in one expression|Read the line|Separate statements
UND-02|CWE-758|rely|T|String literal changed through a pointer|Run the path|A char array
UND-03|CWE-758|rely|I|Overflow check that relies on overflow; the compiler may remove it|Look at the optimized code|Compare before the arithmetic
EMB-01|CWE-758|rely|I|Hardware register read or written through a pointer that is not volatile|Read the type|volatile, or the vendor's register definitions
EMB-02|CWE-835|rely|T|Waits for a hardware flag with no time limit|Stub the register so the flag never comes|A counter or timer that ends the wait with an error
EMB-03|CWE-693|expose|I|Watchdog turned off|Read the line and whether it is turned on later|Keep it on, and feed it only when every task is healthy
EMB-04|CWE-1191|expose|I|Debug port or read-out protection left open|Read the option bytes or fuse settings|Lock it for production, with a controlled way to unlock
EMB-05|CWE-494|run|T|Firmware or program written to flash with no signature check in this file|Offer an image with one changed byte to the update function|Verify a signature before writing and again before starting
EMB-06|CWE-121|expose|I|RTOS stack overflow check or assert turned off|Read the configuration|configCHECK_FOR_STACK_OVERFLOW 2, and an assert that reaches a safe state
EMB-07|CWE-1322|rely|I|Busy delay inside an interrupt handler|Read the handler|A timer or a task
KRN-01|CWE-252|run|T|Result of copy_from_user or copy_to_user ignored|Pass a bad address in a test machine|Return -EFAULT
KRN-02|CWE-367|run|T|User memory read twice; it can change in between|Change it between the reads in a test machine|Copy once and use the copy
KRN-03|CWE-862|expose|I|Device control handler without a permission check|Read the handler|capable() or a permission check for each command
KRN-04|CWE-908|expose|T|Structure copied to user space without clearing it first|Look for old bytes in the padding|memset first, or zero the allocation
FFI-01|CWE-20|run|T|Function called from Python, Java, Node or another language takes a pointer and length without checking them|Call it from that language with wrong sizes and types|Check type, NULL and length at the boundary
FFI-02|CWE-476|rely|T|Result from the other language's runtime used without a check|Make the call fail|Check for NULL or a pending exception
FFI-03|CWE-401|rely|I|Memory or reference from the other language's runtime is never released|Read the exits|Release it on every path
DIS-01|CWE-497|expose|I|Memory address or internal detail printed or logged|Read the format|Leave it out
DIS-02|CWE-532|expose|I|Secret written to a log or the console|Read the arguments|Leave it out, or write a fixed mark
DIS-03|CWE-489|expose|I|Debug, test or back door code can switch off a check|Read the condition|Remove it from the source of production builds
DIS-04|CWE-511|expose|I|Behavior changes on a fixed date, time or random value|Read the condition and ask who put it there|Remove it, or document it as a feature
BLD-01|CWE-693|expose|I|Stack protection is not turned on|Read the build and the compiled file|-fstack-protector-strong
BLD-02|CWE-693|expose|I|Checked library calls (_FORTIFY_SOURCE) are not turned on|Read the build and the compiled file|-D_FORTIFY_SOURCE=2 or 3 with -O2
BLD-03|CWE-693|expose|I|Program is not position independent, so addresses are predictable|Read the build and the compiled file|-fPIE -pie
BLD-04|CWE-693|expose|I|Function table stays writable (no full RELRO)|Read the build and the compiled file|-Wl,-z,relro,-z,now
BLD-05|CWE-693|expose|I|Stack or data can be run as code|Read the program headers|-Wl,-z,noexecstack, and fix the assembly file that asks for it
BLD-06|CWE-1127|rely|I|Compiler warnings are off, or a security warning is turned off|Read the build|-Wall -Wextra -Wformat=2 -Wconversion, and fix what they show
BLD-07|CWE-426|expose|I|Library search path is relative or writable by others|Read the RPATH or RUNPATH|Remove it, or use a full protected path
BLD-08|CWE-477|expose|I|Compiled file calls functions that cannot be used safely|Read its imports|Rebuild from source with safe calls
BLD-09|CWE-489|expose|I|Production build keeps debug settings or a test sanitizer|Read the build|A separate release build
BLD-10|CWE-733|expose|I|Compiler option that removes safety or changes arithmetic|Read the build|Remove it, or limit it to the file that needs it
SAF-01|CWE-636|rely|T|Fault handler does not bring outputs to a safe state|Trigger the fault with a stand-in for the outputs, and read them afterward|Set every output to its safe value, record the fault, then restart or stay stopped, as the safety design says
SAF-02|CWE-1284|rely|T|Sensor value drives an output without a plausibility check|Feed the lowest, highest and a stuck value, and watch the output|Compare with the physical range and the last value, and go to a safe state when it does not fit
SAF-03|CWE-754|rely|T|Number from outside compared without a check for NaN or infinity|Pass nan and inf; every comparison with NaN is false|isfinite() first, and treat a bad number as a fault
SAF-04|CWE-353|rely|T|Message acts on an output with no integrity check in this file|Change one bit of a valid message and send it|Check a CRC, or a MAC where someone could change it on purpose, before use
SAF-05|CWE-672|rely|T|Age or quality of a value is stored but never checked|Stop updating the value and see whether it is still used|Refuse values that are too old or marked bad
SAF-06|CWE-682|rely|T|Values in different units are mixed without a conversion|Compute one known case by hand and compare|Convert once at the input, and keep the unit in every name
SAF-07|CWE-833|rely|T|Two locks are taken in opposite order, so two threads can stop each other|Run both paths at the same time under the thread checker|One fixed order for all locks
SAF-08|CWE-667|rely|T|Lock without priority inheritance in code that uses priorities|Hold the lock in a low priority task while a high priority task waits|A mutex with priority inheritance, not a binary semaphore
SAF-09|CWE-691|rely|T|Control loop waits a fixed time after its work, so its period drifts|Measure the period with slow work in the loop|Wait until a fixed next time, and report a missed one
SAF-10|CWE-754|rely|T|Watchdog is fed from an interrupt or timer, so a stopped main loop is not noticed|Stop the main loop and see whether the watchdog acts|Feed it in the main loop, only when every task has reported
SAF-11|CWE-693|expose|I|Safety function, interlock or alarm can be bypassed in code|Read who can set it, how long it lasts and who is told|A key or permission, a time limit, an alarm while active, and a record
SAF-12|CWE-1325|rely|T|Memory allocated again and again in an endless loop|Run for a long time and watch the free memory and the timing|Allocate once at start
ACC-01|CWE-306|run|T|Message can change the device or its state with no sign of a login or permission check|Send the command without logging in|Check who sent it and whether they may do this, before acting
ACC-02|CWE-307|expose|T|Password check with no limit on attempts|Send wrong passwords quickly and count them|Count failures, slow down, and lock for a time
QLT-01|CWE-1121|rely|I|Function has too many paths to test well (complexity above 20)|Read the count in the note|Split it by task, and test each part
QLT-02|CWE-1124|rely|I|Blocks nested more than five deep|Read the line|Return early, or move inner blocks to functions
QLT-03|CWE-561|rely|I|Static function is never used|Search for the name|Remove it, or call it if a call is missing
QLT-04|CWE-563|rely|I|Result is stored but never used|Read what should happen with it|Use it, or remove it
QLT-05|CWE-1076|rely|I|Project has tests, but none of them names this public function|Read the coverage report of your tests|Add a test for normal, limit and wrong input
QLT-06|CWE-546|rely|I|Note in the code says that work or a fix is missing|Read the note|Finish it, or track it on the POA&M
WIN-01|CWE-428|run|T|CreateProcess without a program name, so a path with a space can start another program|Put a marker program at the first part of the path on a test machine|Pass the full path as the first argument, and quote the command line
WIN-02|CWE-78|run|T|Program or document opened from variable text (ShellExecute, WinExec)|Pass a name that starts a harmless marker program|A fixed program with checked arguments
WIN-03|CWE-732|expose|I|Object is open to everyone (security descriptor without an access list)|Read the access list on a test machine|An access list that names who needs access
WIN-04|CWE-284|expose|T|Named pipe can be claimed first by another program or reached over the network|Create the pipe first from another account, and connect from another machine|FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_REJECT_REMOTE_CLIENTS and an access list
WIN-05|CWE-273|run|T|Result of an impersonation call ignored, so work continues with the service's rights|Make the call fail and see which account does the work|Stop when it fails, and check RevertToSelf too
WIN-06|CWE-170|run|T|Registry text used without making sure it ends|Store a value with no terminator|RegGetValue with RRF_RT_REG_SZ, or add the terminator
WIN-07|CWE-253|rely|T|CreateFile result compared with NULL, but failure is INVALID_HANDLE_VALUE|Open a file that does not exist|Compare with INVALID_HANDLE_VALUE
WIN-08|CWE-693|expose|I|Memory that can be written and run at the same time|Read the flags|Write first, then change it to read and run only
WIN-09|CWE-477|expose|I|Old Windows cryptography interface|Read the call|The CNG functions, such as BCryptGenRandom
WIN-10|CWE-250|expose|I|Handle asks for every right|Read what the handle is used for|Ask only for the rights that are used
WIN-11|CWE-782|expose|I|Driver control code that anyone may call, or that gets raw user pointers|Read the access and method in the code|FILE_READ_DATA or FILE_WRITE_DATA access, and a buffered method
WIN-12|CWE-805|run|T|Wide text buffer size given in bytes where characters are expected|Convert text that fills the buffer|sizeof buffer / sizeof buffer[0]
WIN-13|CWE-403|expose|T|Child program inherits every open handle|List the handles in the child|FALSE, or a list of the handles it needs
WIN-14|CWE-477|expose|I|Obsolete Windows function that hides errors or has no limit|Read the call|The replacement in the note
MAC-01|CWE-250|run|I|AuthorizationExecuteWithPrivileges runs a program as root without checking it|Read the call|A signed helper installed with SMAppService
MAC-02|CWE-295|run|T|Certificate check in Secure Transport or Security framework turned off or ignored|Connect to a local server with a wrong certificate|Use SecTrustEvaluateWithError and stop when it fails
MAC-03|CWE-306|run|T|XPC service accepts every client|Connect from another program on a test Mac|Set a code signing requirement for the peer
MAC-04|CWE-252|expose|T|Result of SecRandomCopyBytes ignored|Make it fail and look at the key|Stop when it is not errSecSuccess
MAC-05|CWE-476|rely|T|CFStringGetCStringPtr can return NULL and is used at once|Pass text with characters outside ASCII|Fall back to CFStringGetCString and check it
MAC-06|CWE-477|expose|I|Deprecated Apple function|Read the call|The replacement in the note
MAC-07|CWE-693|expose|I|Entitlement removes a protection of macOS|Read the file|Remove it, or record why it is needed
MAC-08|CWE-522|expose|I|Keychain item readable while the device is locked|Read the attribute|kSecAttrAccessibleWhenUnlockedThisDeviceOnly, or after first unlock if it must run in the background
TCH-01|CWE-693|expose|I|Embedded project does not turn on stack protection|Read the project file or the build log|IAR --stack_protection, Arm Compiler -fstack-protector-strong, or the option of your compiler
TCH-02|CWE-1127|expose|I|Compiler message turned off in an embedded project or pragma|Read which message, and why|Turn it on again and correct the code, or record the reason beside it
TCH-03|CWE-1104|expose|I|Embedded compiler whose support has to be checked with its vendor|Read the version, then the vendor's support page|A supported version, or a recorded plan with its known defects list
OLD-01|CWE-477|rely|I|Pre-1989 (K&R) function definition: the compiler does not check the arguments. Removed in C23|Read the definition|Write a prototype definition
OLD-02|CWE-477|rely|I|Obsolete function (bcopy, bzero, index, ftime, usleep and others)|Read the call|The current standard function
OLD-03|CWE-477|rely|I|Function declared without its parameters; the compiler does not check calls|Read the declaration|List the parameters, or void
OLD-04|CWE-1104|rely|I|Build fixed to an old C standard|Read the build|C11 or newer, after a full test
OLD-05|CWE-1104|expose|I|Compiler or toolchain without support|Read the build, container or compiled file|A supported toolchain, after a full test
OLD-06|CWE-1395|expose|I|Third-party C library with known vulnerabilities|Look up the version|Upgrade, or apply the vendor's fix and record it
OLD-07|CWE-1104|expose|I|Third-party C library that is out of support, or whose support was not checked|Read the version|A supported version
OLD-08|CWE-1104|expose|I|Built for an operating system or RTOS without support|Read the build|A supported platform, or protect the device and plan its replacement
OLD-09|CWE-190|expose|T|Time kept in 32 bits; it fails in 2038 or 2106|Run with a date after 19 January 2038|64-bit time in memory, in files and in messages
OLD-10|CWE-1104|expose|I|Third-party C code copied in without a version or source|Read the folder|Record name, version and origin, and pin it
ANA-01|CWE-119|run|T|Memory error reported by the compiler's analyzer|Follow the path it gives, under the address sanitizer|As the matching memory check says
ANA-02|CWE-710|rely|T|Defect reported by a compiler warning|Read the warning, then test it|Correct the code, not the warning
"""
RULES, PROOF, REPAIR, KIND, INSPECTION = {}, {}, {}, {}, set()
for row in _.strip().split("\n"):
    rid, cwe, kind, how, title, proof, repair = [x.replace("\\|", "|").strip() for x in __import__("re").split(r"(?<!\\)\|", row)]
    RULES["C-" + rid] = (cwe, title)
    KIND["C-" + rid], PROOF["C-" + rid], REPAIR["C-" + rid] = kind, proof, repair
    if how == "I":
        INSPECTION.add("C-" + rid)


# Closest rules of SEI CERT C and MISRA C:2012 for each check: "CERT ids | MISRA numbers". A match means the same topic, not the same coverage.
NEAREST = {k.strip(): v.strip() for k, v in (x.split("=") for x in """
MEM-01=STR31-C, MSC24-C | 21.6; MEM-02=STR31-C | 21.17, Dir 4.14; MEM-03=STR31-C | 21.17; MEM-04=STR31-C | 21.6; MEM-05=STR31-C | 21.6; MEM-06=ARR38-C | 21.18, Dir 4.14; MEM-07=STR31-C | 21.18; MEM-08=STR32-C | 21.17; MEM-09=ARR38-C, EXP01-C | 21.18; MEM-10=ARR32-C | 18.8
MEM-11=DCL30-C | 18.6; MEM-12=MEM30-C | 22.2, Dir 4.12; MEM-13=MEM30-C | 22.2; MEM-14=MEM34-C | 22.2; MEM-15=MEM31-C | 22.1; MEM-16=ERR33-C, EXP34-C | Dir 4.7; MEM-17=STR31-C, MEM35-C | 21.17; MEM-18=INT30-C, MEM35-C | 12.4; MEM-19=MEM35-C | Dir 4.12; MEM-20=ARR30-C | 18.1, Dir 4.14
MEM-21=ARR30-C | 18.1; MEM-23=EXP33-C | 9.1; MEM-24=ERR33-C | Dir 4.7; MEM-25=ARR30-C | 18.1; MEM-26=STR32-C | 21.17; MEM-27=ARR39-C | 18.1; MEM-28=ARR38-C | 21.18; MEM-29=MEM31-C | 22.1; MEM-30=ARR30-C | 18.1; MEM-31=ARR30-C, ARR38-C | 18.1, 21.18; MEM-32=EXP33-C | 9.1; MEM-33=EXP34-C | Dir 4.1; MEM-34=MEM31-C | 22.1; MEM-35=ARR30-C, ARR38-C | 18.1, 21.18
INT-01=ERR34-C | 21.7; INT-02=INT31-C | 10.4; INT-03=INT34-C | 12.2; INT-04=INT31-C | 10.3; INT-05=MSC12-C | 14.3; INT-06=INT30-C | 14.2; INT-07=INT33-C | Dir 4.1; INT-08=STR37-C | 21.13; INT-09=FIO34-C | 22.7; INT-10=INT30-C | Dir 4.1; INT-11=EXP36-C, EXP39-C | 11.3; INT-12=FLP02-C | ; INT-13=INT30-C, INT32-C | Dir 4.1; INT-14=INT32-C | Dir 4.1
FMT-01=FIO30-C | 21.6; FMT-02=FIO30-C | 21.6; FMT-03=FIO47-C | 21.6; CMD-01=ENV33-C, STR02-C | 21.21; CMD-02=ENV33-C | 21.21; FIL-01=FIO45-C | ; FIL-02=FIO21-C | 21.6; FIL-04=FIO06-C | ; FIL-05=FIO02-C | Dir 4.14; PRV-01=POS37-C | ; PRV-02=POS36-C | ; PRV-03=ENV02-C | 21.8
CRY-01=MSC30-C, MSC32-C | 21.24; CRY-04=MSC06-C | ; SEC-01=MSC41-C | ; SEC-02=MSC41-C | ; CON-01=SIG30-C | 21.5; CON-02=SIG31-C | 21.5; CON-04=CON33-C | ; CON-05=CON43-C | Dir 5.1; CON-08=CON02-C, CON43-C | Dir 5.1; CON-09=ERR33-C | 17.7; SAF-07=CON35-C, POS51-C | Dir 5.2; SAF-12=MEM31-C | 21.3; SAF-03=FLP04-C | Dir 4.15
ERR-01=ERR33-C, POS54-C | 17.7, Dir 4.7; ERR-02=EXP34-C, ERR33-C | Dir 4.7; ERR-04=EXP44-C, PRE31-C | 13.1; ERR-06=ERR30-C, ERR34-C | 22.8, 22.9; ERR-07=ERR33-C | Dir 4.7; LOG-01=EXP45-C | 13.4; LOG-02=MSC12-C | 2.2; LOG-03=EXP15-C | 15.6; LOG-04=EXP19-C | 15.6; LOG-05=MSC17-C | 16.3; LOG-06=MSC01-C | 16.4
LOG-07=EXP00-C | 12.1; LOG-09=PRE01-C, PRE02-C | 20.7; LOG-10=MSC07-C | 2.1; LOG-11=EXP00-C | 12.1; LOG-12=PRE10-C | ; RES-01=FIO42-C | 22.1; RES-02=MEM05-C | 17.2; UND-01=EXP30-C | 13.2; UND-02=STR30-C | 7.4; UND-03=INT32-C | 1.3; OLD-01=DCL07-C | 8.2; OLD-02=MSC24-C | ; OLD-03=DCL20-C, DCL07-C | 8.2; BLD-06=MSC00-C | ; TCH-02=MSC00-C | ; QLT-03=MSC12-C | 2.1; QLT-04=MSC13-C | 2.2
""".replace("\n", ";").split(";") if x.strip())}


def standards():
    out = ["# Checks and coding standards", "", "Which rule of two C coding standards covers the same topic as each check. Use it to plan a review or to explain a finding to a team that works with one of them.", "",
           "It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule. CERT entries that end in `-C` are rules or recommendations of the SEI CERT C Coding Standard. MISRA numbers are from MISRA C:2012 with its later amendments. They were written from general knowledge, so confirm each one in the edition your contract names.", "",
           "| Check | Defect | SEI CERT C | MISRA C:2012 |", "|---|---|---|---|"]
    for k, v in NEAREST.items():
        cert, misra = [x.strip() or "none" for x in v.split("|")]
        out.append(f"| C-{k} | {RULES['C-' + k][1].replace('|', '&#124;')} | {cert} | {misra} |")
    rest = [r for r in RULES if r[2:] not in NEAREST]
    out += ["", f"{len(NEAREST)} of {len(RULES)} checks have a close match. The others are about builds, platforms, devices, cryptography, access or age, where these standards say little or nothing: {', '.join(rest)}.", "",
            "This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`."]
    return "\n".join(out) + "\n"


def page():
    esc = lambda x: x.replace("|", "\\|")
    out = ["# Checks", "", f"The {len(RULES)} checks the tools make by themselves. They are the fast part of the skill, not its scope: the full scope is `language-surface.md`.", "",
           "\"Inspection\" means the line, build or compiled file settles the question and no test is needed.", "",
           "This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.", ""]
    for g, name in GROUPS.items():
        out += [f"## {name}", "", "| Check | Defect | How to prove it | Repair direction |", "|---|---|---|---|"]
        out += [f"| {r} | {esc(v[1])} ({v[0]}) | {'Inspection. ' if r in INSPECTION else ''}{esc(PROOF[r])} | {esc(REPAIR[r])} |" for r, v in RULES.items() if r[2:5] == g]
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
