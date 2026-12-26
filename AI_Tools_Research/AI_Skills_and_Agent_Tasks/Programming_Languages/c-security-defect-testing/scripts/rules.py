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
    "BLD": "Compiler, linker and compiled files", "OLD": "Legacy backlog", "ANA": "Reported by a compiler or analyzer"}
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
    else:
        for r, v in RULES.items():
            print(f"{r}  {v[0]:<9} {KIND[r]:<7} {v[1]}")
    print(f"{len(RULES)} checks, {len(INSPECTION)} settled by reading, {len(RULES) - len(INSPECTION)} need a test")
