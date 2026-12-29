#!/usr/bin/env python3
"""Every check in one table: weakness, how to prove it, how to repair it, and how serious it is by nature.

  python3 rules.py            list the checks
  python3 rules.py --write    rebuild references/checks.md and references/coding-standards.md from this table

kind: run      outside input here can take over the program, or do something it must not do
      expose   a security control or data is weak
      rely     reliability, logic or portability
proof: T = needs a test (prove.py), I = settled by reading the line, the build or the setting
The last column names the nearest rule of ESLint (core), typescript-eslint (ts/), eslint-plugin-n (n/), eslint-plugin-react (react/)
or eslint-plugin-security (security/), where there is one.
"""
import os
import re
import sys

GROUPS = {"NUL": "Missing values", "NUM": "Numbers", "TIM": "Time and dates", "TXT": "Text and patterns", "EQL": "Comparison and automatic conversion", "ARR": "Arrays, maps and sets", "OBJ": "Objects, prototypes and this", "CLS": "Functions, classes and modules",
          "BIN": "Binary data", "PRM": "Promises and async order", "EVT": "Events, timers and streams", "ERR": "Errors", "RES": "Memory, connections and a blocked program", "TSC": "TypeScript types and settings",
          "COD": "Code made from text", "CMD": "Commands and programs", "PRO": "Prototype pollution", "SQL": "SQL and NoSQL databases", "FIL": "File paths, archives and uploads", "NET": "Outgoing requests, sockets and limits", "PAR": "Parsers and stored objects",
          "INJ": "Other places where text becomes an instruction", "DOM": "Script injection in pages", "BRW": "Browser functions and page settings", "ACC": "Logins, sessions and rights", "FRM": "Server and page frameworks",
          "TLS": "TLS and certificates", "CRY": "Cryptography", "SEC": "Secrets", "LOG": "Logging, disclosure and debug code", "RED": "Node-RED", "HMI": "Web HMI and SCADA pages", "PRT": "Industrial and IoT protocols", "SAF": "Functional safety and control behavior",
          "EMB": "Small engines inside devices", "ELE": "Electron operator screens", "EXT": "Browser extensions", "MOB": "JavaScript in phone apps", "MCP": "Tool servers for AI agents", "CLD": "Cloud functions and other runtimes", "NAT": "Native add-ons and WebAssembly",
          "PKG": "Packages", "BLD": "Builds, bundles and containers", "RUN": "How the program is started", "OLD": "Legacy backlog: old versions, functions and libraries", "QLT": "Quality and maintainability", "ANA": "Reported by a compiler or analyzer"}
TABLE = """
NUL-01|CWE-476|rely|T|Value that is undefined or null on this path is used|Take the path and catch the TypeError|Handle the missing value where it arises|
NUL-02|CWE-690|rely|T|Result that can be undefined or null is used without a check (find, match, get, getElementById, exec)|Make the call find nothing|Check it, or ?. with a decision what happens then|
NUL-03|CWE-476|rely|T|Checked for null or undefined, and also used without a check on the same path|Pass undefined|One check before the first use|no-unsafe-optional-chaining
NUL-04|CWE-476|rely|T|Check for a missing value joined with the wrong operator, so the second half runs with it|Pass undefined|&& for "there and", \\|\\| for "missing or"|
NUL-05|CWE-480|rely|T|\\|\\| gives the default also for 0, false and empty text|Pass 0, false and ''|?? when only a missing value needs the default|ts/prefer-nullish-coalescing
NUL-06|CWE-476|rely|T|Optional chain that ends too early: (a?.b).c or a?.b + 1|Make the first part missing|Chain to the end, or handle the missing value|no-unsafe-optional-chaining
NUL-07|CWE-476|rely|T|Destructuring of a value that can be missing, without a default|Call it without the argument|A default: = {}|
NUL-08|CWE-394|rely|T|Function returns a value on some paths and nothing on others|Take the path without a value and use the result|A return with a value on every path|consistent-return
NUL-09|CWE-394|rely|T|Arrow function with braces and no return; the caller gets undefined|Read the result|A return, or no braces|array-callback-return
NUL-10|CWE-456|rely|T|Variable used before it gets its value|Run the path from the start|Move the use, or the declaration|no-use-before-define
NUM-01|CWE-190|rely|T|Whole number above 2^53 loses its last digits (IDs, counters, serial numbers)|Use 9007199254740993|BigInt or text|no-loss-of-precision
NUM-02|CWE-704|rely|T|Text joined with + where numbers are meant: "1" + 1 is "11"|Pass the number as text|Number() at the entrance, and Number.isFinite|
NUM-03|CWE-20|rely|T|Number made from outside text without excluding NaN|Pass letters|Number.isFinite, then the range|
NUM-04|CWE-682|rely|I|Comparison with NaN, which is always false|Inspection. Read the line|Number.isNaN|use-isnan
NUM-05|CWE-704|rely|T|parseInt or parseFloat accepts text with a wrong end, such as "12abc"|Pass 12abc|Number(), and check the text first|
NUM-06|CWE-704|rely|T|parseInt passed to map, or without the number system|["10","10","10"].map(parseInt)|x => parseInt(x, 10)|radix
NUM-07|CWE-1339|rely|T|Decimal numbers compared with == or ===|Compare 0.1 + 0.2 with 0.3|A tolerance, or whole units|
NUM-08|CWE-369|rely|T|Division or remainder by a value that can be zero gives Infinity or NaN, not an error|Pass zero|Check it first, and say what the result is then|
NUM-09|CWE-681|rely|T|Bit operation cuts a number to 32 bits with a sign|Use 2147483648 and 4294967296|>>> 0, Math.trunc or BigInt|no-bitwise
NUM-10|CWE-704|rely|I|Number with a leading 0 read as octal, or octal text|Inspection. Read the number|0o, or no zero|no-octal
NUM-11|CWE-682|rely|T|toFixed gives text, and rounds 1.005 to 1.00|Compare the result with a number, and use 1.005|Number() around it, or whole units|
NUM-12|CWE-834|rely|T|Loop counter is a decimal number|Count the rounds|Count with whole numbers|for-direction
NUM-13|CWE-704|rely|T|BigInt mixed with Number, or turned into Number|Mix them, and use a value above 2^53|One kind, and a check of the size|
NUM-14|CWE-682|rely|T|Math.max or Math.min of an empty list gives -Infinity or Infinity|Pass an empty list|Check that there is something|
NUM-15|CWE-20|rely|T|Number from outside used as size, index, time or count without a range|Pass a negative and a very large one|Lower and upper limit|
NUM-16|CWE-704|rely|T|isNaN or isFinite of the global object converts first, so '' and null pass|Pass '' and null|Number.isNaN and Number.isFinite|
NUM-17|CWE-682|rely|T|++ or -- on text or a missing value gives NaN|Start without a value|A number to begin with|
NUM-18|CWE-697|rely|T|Empty text, null, true or [] turned into 0 or 1 by Number() or +|Pass '', null and []|Check the type first|
TIM-01|CWE-682|rely|I|Month given as 1 to 12 where Date counts from 0|Inspection. Read the call|0 to 11, or Temporal|
TIM-02|CWE-682|rely|T|Date text without a time zone; the result depends on the form and the computer|Run it with TZ=America/New_York and TZ=UTC|ISO text with Z or an offset|
TIM-03|CWE-367|rely|T|Wall clock (Date.now) used to measure a time span or a timeout; it can jump|Set the clock back during the wait on a test machine|performance.now() or process.hrtime.bigint()|
TIM-04|CWE-190|rely|T|setTimeout above 2147483647 ms runs at once|Pass 25 days|A limit, or steps|
TIM-05|CWE-682|rely|T|Day added as 24 hours, wrong when summer time begins or ends|Add a day on the date of the change|setDate, or Temporal|
TIM-06|CWE-20|rely|T|Invalid Date not noticed: the value is NaN and goes on|Pass a wrong date|Check getTime() with Number.isNaN|
TIM-07|CWE-682|rely|I|getYear, getDay or a two-digit year where getFullYear or getDate is meant|Inspection. Read the call|getFullYear, getDate|
TIM-08|CWE-697|rely|T|Dates compared with == or ===, which compares objects|Compare two equal dates|getTime() on both sides|
TXT-01|CWE-1333|expose|T|Pattern that takes extremely long on some text (nested repetition), used on text from outside|Pass 30 repeated characters and one wrong one, with a time limit|A pattern without nested repetition, a length limit|security/detect-unsafe-regex
TXT-02|CWE-1333|expose|T|Pattern built from outside text|Pass .* and an expensive pattern|RegExp.escape, or a fixed list|security/detect-non-literal-regexp
TXT-03|CWE-777|expose|T|Pattern without ^ and $ used as a check, so extra text passes|Put wrong text before and after a good value|^ and $ around the whole|
TXT-04|CWE-625|expose|T|m flag or $ lets a second line pass a check|Pass a good line and a bad one|No m flag|
TXT-05|CWE-625|rely|T|Dot in an address or file pattern not escaped, so it matches everything|Put a letter where the dot is|\\\\.|
TXT-06|CWE-697|rely|T|Pattern with g or y kept between calls; test() and exec() remember the place|Call it twice with the same text|No g, or lastIndex = 0|
TXT-07|CWE-116|expose|T|replace() with text changes only the first match, used to clean something|Pass the character twice|replaceAll, or a pattern with g|
TXT-08|CWE-180|expose|T|Text checked first and changed after that (decoded, normalized, trimmed)|Pass a form that only becomes dangerous later|Change first, then check|
TXT-09|CWE-178|expose|T|Case not handled the same way on both sides of a check|Pass upper and lower case|One form before the comparison|
TXT-10|CWE-1007|expose|T|Name from outside compared without Unicode normalization|Pass the same name in two forms|normalize('NFC') or toASCII|
TXT-11|CWE-135|rely|T|length, slice or split('') cuts characters outside the basic plane|Pass an emoji at the cut|Array.from, Intl.Segmenter, or bytes|
TXT-12|CWE-176|rely|I|escape, unescape or a double encoding|Inspection. Read the call|encodeURIComponent once|no-restricted-globals
TXT-13|CWE-628|rely|T|$ in the replacement text has a meaning ($&, $1)|Pass $& as the new text|A function as the replacement|
TXT-14|CWE-248|rely|T|decodeURIComponent stops with an error on wrong text|Pass %|Catch it, and refuse the text|
TXT-15|CWE-185|expose|T|includes, startsWith or indexOf used to check an address or origin|Pass good.example.evil.example|new URL() and compare the whole host|
EQL-01|CWE-597|rely|T|== or != with a value of another kind: '' == 0 is true|Pass '', 0, null and '0'|=== and !==|eqeqeq
EQL-02|CWE-595|rely|T|Objects or arrays compared with ===, which compares places in memory|Compare two equal ones|Compare the contents|
EQL-03|CWE-480|rely|T|Condition is a value with a fixed answer: [] and {} are always true|Pass an empty list|length, or Object.keys|no-constant-condition
EQL-04|CWE-697|rely|I|typeof compared with a name that does not exist|Inspection. Read the word|The words in the standard|valid-typeof
EQL-05|CWE-843|expose|T|Type of an outside value not checked: a list or object where text is expected|Send name[]=a and name[x]=a|typeof x === 'string', or a schema|
EQL-06|CWE-783|rely|T|! binds before in and instanceof: !a in b|Run it with both answers|!(a in b)|no-unsafe-negation
EQL-07|CWE-704|rely|T|typeof null is 'object', and arrays are objects as well|Pass null and []|Check null and Array.isArray|
EQL-08|CWE-570|rely|I|Compared with itself, or both sides the same|Inspection. Read the line|Correct one side|no-self-compare
EQL-09|CWE-697|rely|T|switch compares with ===; a number case never matches text|Pass the number as text|One type before the switch|
EQL-10|CWE-704|rely|T|Text 'false' or '0' from a setting or address counts as true|Set it to false|Compare with 'true'|
ARR-01|CWE-697|rely|T|sort() without a function sorts numbers as text: 10 before 9|Sort 1, 10 and 9|(a, b) => a - b|ts/require-array-sort-compare
ARR-02|CWE-697|rely|T|Sort function returns true or false, or not the same answer both ways|Sort 20 values|A negative number, 0 or a positive one|
ARR-03|CWE-471|rely|T|sort, reverse, splice or fill changes the list of the caller|Look at the list after the call|toSorted, or a copy first|
ARR-04|CWE-834|rely|T|for...in over an array: keys are text, and added ones come along|Add a function to Array.prototype on a copy|for...of|guard-for-in
ARR-05|CWE-672|rely|T|List changed while it is walked, so elements are skipped|Remove two in a row|filter, or walk backwards|
ARR-06|CWE-125|rely|T|Index outside the list gives undefined, not an error|Use the length as the index|< instead of <=, and a check|
ARR-07|CWE-665|rely|T|fill() or a default puts the same object in every place|Change one place and look at another|Array.from with a function|
ARR-08|CWE-253|rely|T|Result of map, filter, concat, slice or replace is thrown away|Look at the value after the line|Store the result|
ARR-09|CWE-253|rely|T|indexOf used as a truth value or compared with > 0, which misses the first place|Put the match first|includes, or !== -1|
ARR-10|CWE-252|rely|T|map or forEach with an async function; nobody waits for it|Look at the result right after it|await Promise.all, or for...of|no-await-in-loop
ARR-11|CWE-131|rely|T|new Array(n) or Array(x) with one number makes empty places|Pass one number|Array.of, or Array.from|no-array-constructor
ARR-12|CWE-468|rely|T|delete on an array leaves a hole; length does not change|Look at the length|splice|no-array-delete
ARR-13|CWE-770|rely|T|Too many values spread into a call or push(...x) ends the stack|Pass 200,000 elements|A loop, or concat|
OBJ-01|CWE-471|rely|T|Copy is only one level deep (Object.assign, spread); inner objects are shared|Change an inner value of the copy|structuredClone|
OBJ-02|CWE-697|expose|T|in or obj[key] also finds inherited names such as constructor and toString|Ask for constructor|Object.hasOwn, Map, or Object.create(null)|no-prototype-builtins
OBJ-03|CWE-915|expose|T|Outside object copied into an internal one as a whole (mass assignment)|Send a field such as isAdmin|A list of the allowed fields|
OBJ-04|CWE-501|rely|T|this is lost when a method is passed on by name|Call it through the event|An arrow function, or bind|ts/unbound-method
OBJ-05|CWE-1109|rely|T|Arrow function as a method or on a prototype; this is something else|Call it and look at this|A normal function|
OBJ-06|CWE-471|rely|I|Built-in prototype changed (Array.prototype, String.prototype)|Inspection. Read the line|A function of your own|no-extend-native
OBJ-07|CWE-561|rely|I|Same key twice in an object; the last one wins|Inspection. Read the keys|Remove one|no-dupe-keys
OBJ-08|CWE-697|rely|T|Object used as a key becomes "[object Object]"|Use two different objects|Map, or an ID|
OBJ-09|CWE-471|rely|T|Shared default object or list changed by the function|Call it twice|Make a new one inside|
OBJ-10|CWE-668|expose|T|Function gives out its internal object, so the caller can change it|Change the result and ask again|A copy, or Object.freeze|
OBJ-11|CWE-502|rely|T|JSON copy loses dates, undefined, NaN, Map and functions|Copy an object with a date|structuredClone|
CLS-01|CWE-1126|rely|T|Name used without a declaration becomes global|Use strict mode and run it|const or let|no-undef
CLS-02|CWE-362|rely|T|var in a loop is one variable for all rounds; a later callback sees the last value|Run the callbacks after the loop|let|no-loop-func
CLS-03|CWE-665|rely|T|Module-level variable holds the data of one request; the next request sees it|Send two requests at the same time|Keep it in the request|
CLS-04|CWE-1047|rely|T|Two modules load each other; one of them gets an empty object|Load the other one first|Move the shared part out|import/no-cycle
CLS-05|CWE-628|rely|T|Function called with too few arguments|Run the call|Pass them, or a default|
CLS-06|CWE-665|rely|T|this used before super(), or super() missing|Create one|super() first|no-this-before-super
CLS-07|CWE-1100|rely|I|Class name called without new, or a function with this called alone|Inspection. Read the call|new|new-cap
CLS-08|CWE-1109|rely|I|Name of a parameter, import or built-in used again for something else|Inspection. Read both places|Another name|no-shadow
CLS-09|CWE-471|rely|I|const, function, import or class gets a new value|Inspection. Read the line|let, or another name|no-const-assign
CLS-10|CWE-628|rely|T|arguments object used in an arrow function or changed|Read it in a test|...args|prefer-rest-params
CLS-11|CWE-1109|rely|I|Default export and named export mixed up, or a name that the module does not have|Inspection. Read the exports|The right name|import/named
BIN-01|CWE-908|expose|T|Memory not cleared: Buffer.allocUnsafe or new Buffer(number), sent or stored before it is filled|Look for old bytes in the result|Buffer.alloc|n/no-deprecated-api
BIN-02|CWE-125|rely|T|Read or written behind the end of a buffer; undefined, or a RangeError|Pass a shorter message|Check the length first|
BIN-03|CWE-770|expose|T|Buffer size comes from outside without a limit|Pass a very large number|A limit|
BIN-04|CWE-198|rely|T|Byte order not named or mixed: DataView reads big endian, typed arrays use the computer's order|Compare with a known message|The third argument, or readUInt16BE and LE as the protocol says|
BIN-05|CWE-176|rely|T|Buffer turned into text in parts, or with the wrong encoding|Cut a character with two bytes in the middle|StringDecoder, or join first|
BIN-06|CWE-197|rely|T|Value above the range stored in a typed array is cut off without an error|Store 300 in a Uint8Array|Check the range, or Uint8ClampedArray|
BIN-07|CWE-471|rely|T|subarray, slice of a Buffer or buffer.buffer shares the memory|Change one and look at the other|Buffer.from(copy), or slice of a typed array|
BIN-08|CWE-805|rely|T|Bytes put together with + or \\| without parentheses or without >>> 0|Use bytes above 127|readUInt32BE, or >>> 0|
PRM-01|CWE-391|rely|T|Promise without await, catch or return; its error ends the program or is lost|Make it fail|await in try, or .catch|ts/no-floating-promises
PRM-02|CWE-252|rely|T|async result used as a value: a promise is always true|Make it resolve to false|await|ts/no-misused-promises
PRM-03|CWE-248|rely|T|async function given to something that ignores its promise (event, timer, Express 4 route)|Let it throw|try and catch inside, or a wrapper|ts/no-misused-promises
PRM-04|CWE-362|rely|T|Shared value read, then await, then written; another run comes in between|Start two at the same time|One statement, a queue or a lock|require-atomic-updates
PRM-05|CWE-1088|rely|T|Wait without a time limit|Let the other side never answer|AbortSignal.timeout, or Promise.race with a cleanup|
PRM-06|CWE-705|rely|T|return await missing in try, so catch and finally do not see the error|Let it fail|return await|no-return-await
PRM-07|CWE-833|rely|T|Promise that never ends: resolve or reject is missing on a path|Take the path with a time limit|Resolve or reject on every path|
PRM-08|CWE-755|rely|T|async function inside new Promise; errors in it are lost|Throw inside|No new Promise around async|no-async-promise-executor
PRM-09|CWE-390|rely|T|Error swallowed by an empty catch or .catch(() => {})|Make it fail and look for a trace|Handle, log or pass on|no-empty
PRM-10|CWE-755|rely|T|Promise.all stops at the first error while the others go on|Let one fail and look at the others|Promise.allSettled, or an abort signal|
PRM-11|CWE-770|rely|T|Unlimited work at the same time: Promise.all over a list from outside|Pass 10,000 entries|A limit of how many run at once|
PRM-12|CWE-696|rely|T|then() without return; the chain goes on before the work is done|Delay the inner step|return|promise/always-return
PRM-13|CWE-691|rely|T|Callback and promise mixed: called twice, or both error and result|Make the callback itself throw|One style, and one call|n/no-callback-literal
PRM-14|CWE-703|rely|T|Callback error (err) not looked at|Make it fail|if (err) return|n/handle-callback-err
PRM-15|CWE-834|rely|T|Repeated without a limit or a pause after an error|Let it always fail and count|A limit, and longer pauses|
PRM-16|CWE-691|rely|T|Goes on after next(err), callback(err), res.send or reject, because return is missing|Take the error path and count the answers|return|n/callback-return
EVT-01|CWE-248|rely|T|Emitter, stream, socket or child without an error listener; an error ends the program|Emit an error|on('error', ...)|
EVT-02|CWE-401|rely|T|Listener or timer added again and again and never removed|Run it 1,000 times and count the listeners|removeListener, once, or an AbortSignal|
EVT-03|CWE-770|rely|T|Backpressure ignored: write() returns false and nobody waits|Write 100 MB to a slow reader and watch the memory|pipeline, or wait for drain|
EVT-04|CWE-755|rely|T|pipe() does not pass errors on and leaves the other side open|Break the source|stream.pipeline|
EVT-05|CWE-130|rely|T|Every data event taken as one whole message; TCP and serial cut and join them|Send a message in two parts, and two in one|Collect by length or end mark|
EVT-06|CWE-770|expose|T|Received data collected without a limit|Send without an end|A limit, then close|
EVT-07|CWE-662|rely|T|setInterval starts the next round while the last one still runs|Make a round take longer than the time|setTimeout after the work, or a flag|
EVT-08|CWE-820|rely|T|Work that must be finished before exit cut off by process.exit|Write a lot, then exit|process.exitCode, and wait for finish|n/no-process-exit
EVT-09|CWE-835|rely|T|process.nextTick or a chain of promises starves input and timers|Run it with a timer beside it|setImmediate|
EVT-10|CWE-460|rely|T|No orderly stop on SIGTERM or SIGINT: connections and outputs stay as they are|Send SIGTERM to a copy|Close in order, safe state first|
ERR-01|CWE-248|rely|T|Error can leave a server, handler or start-up without being caught|Take the path that throws|Catch at the border|
ERR-02|CWE-460|rely|I|uncaughtException or unhandledRejection caught, and the program goes on|Inspection. Read the handler|Log, safe state, end, restart|
ERR-03|CWE-397|rely|I|Something other than an Error thrown or rejected; no stack|Inspection. Read the line|new Error|no-throw-literal
ERR-04|CWE-584|rely|T|return, throw or break in finally hides the error|Make the try fail|Move it out of finally|no-unsafe-finally
ERR-05|CWE-755|rely|T|Error text compared to decide what happened|Change the language or version|error.code or a class|
ERR-06|CWE-636|expose|T|Error in a check of rights or signature leads to yes|Make the check itself fail|No in catch|
ERR-07|CWE-755|rely|T|Original error lost when a new one is thrown|Look for the first cause in the log|{ cause: err }|preserve-caught-error
ERR-08|CWE-460|rely|T|Work half done when an error comes: opened, locked or started, and not undone|Throw in the middle|finally, or using|
ERR-09|CWE-703|rely|T|HTTP status not looked at: fetch does not fail for 404 or 500|Answer with 500|if (!res.ok)|
RES-01|CWE-772|rely|T|File, connection or handle not closed on every path|Repeat it 10,000 times, or make it fail|finally, using or pipeline|
RES-02|CWE-400|expose|T|Synchronous function in a request or message handler stops everything else (readFileSync, pbkdf2Sync, execSync)|Send two requests and time the second|The asynchronous form|n/no-sync
RES-03|CWE-407|expose|T|Work that grows much faster than the input from outside: nested loops, big JSON, big sort|Double the input and compare the time|A limit, or a worker|
RES-04|CWE-401|rely|T|Map, list or object used as a cache grows without a limit|Pass 100,000 different keys|A maximum size and age, or WeakMap|
RES-05|CWE-835|rely|T|Loop that waits for something that can only happen after the loop|Run it with a time limit|await, or an event|
RES-06|CWE-674|rely|T|Function calls itself without an end, or as deep as the input says|Pass 20,000 levels|A limit, or a loop|
RES-07|CWE-404|rely|T|Database client taken from the pool and not given back on every path|Make the query fail more often than the pool is large|release in finally|
RES-08|CWE-833|rely|T|Lock or flag not cleared when an error comes|Throw while it is set|finally|
RES-09|CWE-400|expose|T|Number of rounds or repeat() count comes from outside without a limit|Pass a huge number|A limit|
TSC-01|CWE-704|expose|T|Outside data given a type with as or <T>, and nothing checks it|Send another shape|A check at run time (schema)|ts/no-unsafe-type-assertion
TSC-02|CWE-1287|rely|I|any or ts-ignore switches the type check off at a border|Inspection. Read what comes in|unknown, and a check|ts/no-explicit-any
TSC-03|CWE-476|rely|T|! says "never missing" about a value that can be missing|Make it missing|A check|ts/no-non-null-assertion
TSC-04|CWE-843|rely|T|Double cast through unknown or any to an unrelated type|Use a field of the new type|A conversion|
TSC-05|CWE-697|rely|T|Type guard says yes without checking everything it promises|Pass an object with one field missing|Check every field, or a schema|
TSC-06|CWE-478|rely|T|switch over a fixed list of values misses one, and there is no default|Pass the missing one|default with never|ts/switch-exhaustiveness-check
TSC-07|CWE-704|rely|T|Numeric enum accepts every number, also from outside|Pass 99|Check with the values, or text enums|
TSC-08|CWE-1287|rely|I|Compiler setting strict or strictNullChecks is off|Inspection. Read tsconfig.json|"strict": true|
TSC-09|CWE-710|rely|I|Build goes on with type errors (noEmitOnError off, transpile only, ignoreBuildErrors)|Inspection. Read the settings|A type check in the build|
TSC-10|CWE-668|rely|T|private and readonly are only checked by the compiler; the value can be read and changed at run time|Read it from JavaScript|#name, or Object.freeze|
COD-01|CWE-95|run|T|Outside text run as code: eval, new Function, setTimeout with text|Input that creates a marker file|A parser or a fixed list|no-eval
COD-02|CWE-95|run|T|vm module or vm2 used as a sandbox for outside code; it is none|Leave the sandbox on a copy with a harmless marker|A separate process or container without rights|
COD-03|CWE-1336|run|T|Template made from outside text (Handlebars, EJS, Pug, Nunjucks, Lodash)|A template that calculates 7 * 7|A fixed template, outside text as data|
COD-04|CWE-98|run|T|require or import of a name from outside|A name that points to a marker module|A fixed list|security/detect-non-literal-require
COD-05|CWE-470|run|T|Function chosen by a name from outside: obj[name](...)|Pass constructor|A Map of allowed names|
COD-06|CWE-1336|run|T|Whole request object given to res.render as options|Send the settings of the template engine as fields|Only the fields the page needs|
COD-07|CWE-95|run|T|Expression from outside given to an evaluator (jsonata, expr-eval, mathjs, angular-expressions, jsonpath)|An expression that reaches constructor|A limited grammar without functions|
COD-08|CWE-94|run|I|Code loaded from the network and run|Inspection. Read where it comes from|Bring it along with the build|
CMD-01|CWE-78|run|T|Outside text in a command for a shell (exec, execSync, shell: true)|Input with a separator that creates a marker file|execFile or spawn with a list, no shell|security/detect-child-process
CMD-02|CWE-88|run|T|Outside text as an argument that a program can take as an option|Pass --version|-- before it, and a check|
CMD-03|CWE-426|run|T|Program started by a name only or a relative path|Put a marker first in PATH|Full path|
CMD-04|CWE-78|run|T|Batch file started on Windows, which always uses a shell (.bat, .cmd, npm)|Pass a quote and & on Windows|No outside text, or the program itself|
CMD-05|CWE-214|expose|I|Password as an argument of a command|Inspection. Read the line|Standard input, or a file with rights|
CMD-06|CWE-252|rely|T|Exit code or error of a started program not looked at|Let it end with 1|Check code and error|
CMD-07|CWE-426|expose|T|Whole environment, with its secrets, given to a started program with outside influence|Print the environment in a marker program|Only the variables it needs|
PRO-01|CWE-1321|run|T|Key from outside used to write into an object, also through __proto__|Key __proto__, then look at a new {}|Map, Object.create(null), or refuse three names|security/detect-object-injection
PRO-02|CWE-1321|run|T|Own merge, extend or clone function follows every key|JSON with __proto__|Skip __proto__, constructor and prototype|
PRO-03|CWE-1321|run|T|Function that sets a value by a path such as a.b.c from outside|Path __proto__.x|Refuse the three names at every step|
PRO-04|CWE-1321|run|T|Outside object given to a library merge (lodash merge, jQuery extend true, deepmerge)|JSON with __proto__|A version with the fix, and a schema first|
PRO-05|CWE-1321|expose|T|Setting read from an options object without a default, so a polluted prototype decides|Set Object.prototype.x on a copy|Object.hasOwn, or a null prototype|
SQL-01|CWE-89|run|T|SQL built with + or a template text|Input with a quote, on a temporary database|Placeholders and values|
SQL-02|CWE-943|run|T|Outside object given to a NoSQL query as a value ({"$gt": ""})|Send {"$ne": null}|String(), or a schema|
SQL-03|CWE-943|run|T|$where, mapReduce or $function with outside text|Text that waits|Normal operators|
SQL-04|CWE-89|run|T|Raw query of an ORM with outside text (sequelize.literal, knex.raw, $queryRawUnsafe, createQueryBuilder)|Input with a quote|The form with values|
SQL-05|CWE-89|run|T|Table, column or sort order from outside|Pass a name with a space|A fixed list|
SQL-06|CWE-89|run|T|Whole outside object given to mysql as a value; it becomes column = value|Send password[password]=1|stringifyObjects, or text only|
SQL-07|CWE-460|rely|T|Transaction not ended when an error comes|Fail between begin and commit|rollback in catch, release in finally|
SQL-08|CWE-943|run|T|Outside text in a query of another store (Redis eval, Elasticsearch query_string, Influx, Cypher)|Text with the special characters|Parameters|
FIL-01|CWE-22|run|T|Path from outside, so ../ leaves the folder|../ in every form, also ..\\\\ on Windows|resolve, then compare with the folder and a separator|security/detect-non-literal-fs-filename
FIL-02|CWE-22|run|T|Check of a path with startsWith without a separator, or before resolve|Folder name with something behind it: /data-secret|path.relative, or the folder with a separator|
FIL-03|CWE-22|run|T|Archive entry written where its name says (zip slip)|An archive with ../|Check every name after resolve|
FIL-04|CWE-409|expose|T|Archive or compressed body without a limit of its real size|A small file that grows to 1 GB|maxOutputLength, or count while reading|
FIL-05|CWE-434|run|T|Upload stored with the name or type the sender gives|Send x.html and ../x|A name of your own, a list of types, outside the web folder|
FIL-06|CWE-367|expose|T|File checked first (exists, stat) and used after that|Swap the file in between|Open it, and handle the error|n/prefer-promises/fs
FIL-07|CWE-732|expose|I|File or folder with rights for everybody (0o777, 0o666)|Inspection. Read the mode|0o600 or 0o700|
FIL-08|CWE-377|expose|T|Name in the temp folder that can be guessed|Put a link there first|fs.mkdtemp|
FIL-09|CWE-73|expose|T|sendFile, download or static with a path from outside or the whole project folder|Ask for /package.json and /.env|root, and a folder with only public files|
FIL-10|CWE-59|expose|T|Link followed out of the folder|Put a link into the folder|realpath, then compare|
FIL-11|CWE-459|rely|T|File overwritten in place; a stop in between leaves half a file|End the program while it writes|Write a new file, sync, rename|
NET-01|CWE-918|run|T|Address from outside is called by the server (SSRF)|A listener of your own on 127.0.0.1|A fixed list of hosts, and check after the lookup|
NET-02|CWE-918|run|T|Check of an inside address that can be passed by (127.1, ::ffff:, redirect, DNS that changes)|Each form, with a listener of your own|Check the address of the connection itself|
NET-03|CWE-1088|rely|T|Request or socket without a time limit|A server that never answers|timeout, AbortSignal|
NET-04|CWE-1327|expose|I|Server listens on every interface, or no host is named|Inspection. Read listen()|The interface that needs it|
NET-05|CWE-770|expose|T|Body, message or upload without a size limit|Send 1 GB|limit, maxPayload, maxFileSize|
NET-06|CWE-400|expose|I|Protection of the server against slow or endless requests switched off (headersTimeout, requestTimeout 0)|Inspection. Read the setting|The default values|
NET-07|CWE-319|expose|I|Clear text address: http, ws, ftp, telnet, mqtt|Inspection. Read the address|The protected form, or a conduit|
NET-08|CWE-444|expose|I|insecureHTTPParser, or a proxy that builds requests from outside text|Inspection. Read the setting|The strict parser|
NET-09|CWE-441|expose|T|Proxy forwards everything it is asked for|Ask for another host|A fixed target|
NET-10|CWE-350|expose|T|Sender address, Host or X-Forwarded-For believed (trust proxy true)|Send the header yourself|The number of real proxies|
NET-11|CWE-770|expose|T|No limit how often a login or an expensive address may be called|Call it 1,000 times|A rate limit|
PAR-01|CWE-248|rely|T|JSON.parse of outside text without catch|Send {|try and catch, then a schema|
PAR-02|CWE-20|expose|T|Parsed outside data used without checking its shape|Send another shape|A schema with limits|
PAR-03|CWE-502|run|T|Stored object that can run code when it is read (node-serialize, funcster, serialize-to-js, js-yaml 3 load, v8.deserialize)|A stored object with a marker function|JSON and a schema|
PAR-04|CWE-611|run|T|XML with outside entities (libxmljs noent, xmldom, xml2json)|An entity that names a marker file|noent false, or a parser without entities|
PAR-05|CWE-776|expose|T|XML or YAML that grows when it is read (entities, aliases)|A small file with nine levels|Limits, or no aliases|
PAR-06|CWE-1287|expose|T|Schema lets unknown or wrong fields pass (no additionalProperties false, passthrough, stripUnknown, allErrors)|Send one more field, and 10,000 errors|Refuse unknown fields|
PAR-07|CWE-235|expose|T|Same field several times, or name[]; the value becomes a list|Send a=1&a=2|One value, or hpp|
INJ-01|CWE-113|expose|T|Outside text in a header, cookie or redirect|%0d%0a and //evil.example|Check it, or a fixed list|
INJ-02|CWE-601|expose|T|Redirect to an address from outside|//evil.example and /\\\\evil.example|Only paths of your own, checked with new URL|
INJ-03|CWE-117|expose|T|Outside text written to a log can forge lines|Text with a line end|JSON logs, or replace line ends|
INJ-04|CWE-90|run|T|Outside text in an LDAP filter|Pass *)(uid=*|Escape it (ldap-escape)|
INJ-05|CWE-643|run|T|Outside text in an XPath or XQuery|Pass ' or '1'='1|Variables|
INJ-06|CWE-1236|expose|T|Outside text in a CSV or spreadsheet begins with = + - @|Pass =1+1 and open it|A ' in front|
INJ-07|CWE-93|expose|T|Outside text in mail headers or a mail address|A line end and Bcc:|A mail library, and a check of the address|
INJ-08|CWE-74|expose|T|Outside text joined into JSON, XML, an address or a protocol message|A quote, & or <|JSON.stringify, encodeURIComponent, a builder|
INJ-09|CWE-1427|expose|T|Outside text put into the instructions of an AI model|Text that asks for something else|Keep it apart as data, and check what the answer may do|
DOM-01|CWE-79|run|T|Outside text put into the page as HTML (innerHTML, outerHTML, insertAdjacentHTML, document.write, jQuery html)|<img src=x onerror=...> with a harmless marker|textContent, or DOMPurify|no-unsanitized/property
DOM-02|CWE-79|run|T|Outside text in an answer of the server as HTML|The same marker|Escape it, or a template that escapes|
DOM-03|CWE-79|run|T|dangerouslySetInnerHTML, v-html, bypassSecurityTrust, {@html} with data from outside|The same marker|Text, or DOMPurify|react/no-danger
DOM-04|CWE-79|run|T|Address from outside used as href, src or location (javascript:)|javascript: with a marker|Allow https only|no-script-url
DOM-05|CWE-79|run|T|Template engine told not to escape (<%-, !=, {{{, \\| safe, noEscape)|The same marker|The form that escapes|
DOM-06|CWE-79|run|T|Script or style tag, or event attribute, made with outside text|A marker|Set the property, fixed names|
DOM-07|CWE-79|run|T|Data written into a script block without escaping </script>|Data with </script>|serialize-javascript, or a JSON block with escaping|
DOM-08|CWE-1321|expose|T|Names from the page (id, name) override variables: window.x \\|\\| default|An element with that id|A variable of your own|
DOM-09|CWE-116|expose|T|Own clean function for HTML with replace|<<script> and an attribute|DOMPurify|
DOM-10|CWE-79|run|T|Outside values in setAttribute with a name from outside, or in style|The name onload|A list of names|
BRW-01|CWE-346|run|T|message event used without checking who sent it|Send one from another window|event.origin against a list|
BRW-02|CWE-359|expose|T|postMessage to '*' with data|Receive it in another window|The exact origin|
BRW-03|CWE-922|expose|I|Token or password in localStorage or sessionStorage|Inspection. Read the line|A cookie with HttpOnly|
BRW-04|CWE-1022|expose|I|New window can change this page (target=_blank with opener)|Inspection. Read the link|rel="noopener"|react/jsx-no-target-blank
BRW-05|CWE-829|expose|I|Script from another server without integrity|Inspection. Read the tag|integrity and crossorigin, or your own copy|
BRW-06|CWE-693|expose|I|Content security policy missing or with unsafe-inline, unsafe-eval or *|Inspection. Read the header|Nonces, and a list of sources|
BRW-07|CWE-1385|run|T|WebSocket server accepts connections from every page|Connect with a wrong Origin|Check Origin, and a login|
BRW-08|CWE-200|expose|T|Service worker or cache keeps private answers|Log out and load the page offline|Only public files|
BRW-09|CWE-312|expose|I|Secret in a file that goes to the browser (NEXT_PUBLIC_, VITE_, REACT_APP_)|Inspection. Read the name|Keep it on the server|
BRW-10|CWE-1021|expose|I|Sandbox of an iframe useless (allow-scripts with allow-same-origin), or frames allowed from everywhere|Inspection. Read the tag|One of the two|
BRW-11|CWE-602|expose|T|Decision about rights made only in the page|Call the address without the page|The same check on the server|
ACC-01|CWE-862|expose|T|Address that changes something has no check of login or rights|Call it without a login|The check before the handler|
ACC-02|CWE-798|run|I|Built-in account or password in the code|Inspection. Read the comparison|Remove it|
ACC-03|CWE-347|run|T|JWT read without checking it: decode instead of verify, or algorithm none|A token with a changed name|verify with a fixed algorithm|
ACC-04|CWE-347|run|T|JWT verified without a list of algorithms, or without issuer and audience|A token with another algorithm|algorithms, issuer, audience|
ACC-05|CWE-613|expose|I|Token without an end, or ignoreExpiration|Inspection. Read the options|expiresIn|
ACC-06|CWE-1004|expose|I|Cookie without HttpOnly, Secure or SameSite|Inspection. Read the options|All three|
ACC-07|CWE-384|expose|T|Session ID not changed at login|Compare the ID before and after|req.session.regenerate|
ACC-08|CWE-352|expose|T|Change by a cookie login without protection against foreign pages (CSRF)|Send the form from another origin|SameSite and a token|
ACC-09|CWE-942|expose|T|CORS allows every origin, or repeats it, with credentials|Send Origin: https://evil.example|A list|
ACC-10|CWE-639|expose|T|Record read or changed by an ID from outside without checking whose it is|Use the ID of another user|The owner in the query|
ACC-11|CWE-916|expose|I|Password stored in clear or with a fast hash, or too few rounds|Inspection. Read the call|argon2, scrypt or bcrypt with 12 or more|
ACC-12|CWE-208|expose|T|Secret compared with ===|Compare the time of early and late differences|crypto.timingSafeEqual|security/detect-possible-timing-attacks
ACC-13|CWE-287|run|T|Result of an asynchronous check of rights not awaited, so it is always true|Let the check say no|await|
ACC-14|CWE-863|expose|T|Order of middleware lets an address pass before the check|Call it without a login|The check first|
ACC-15|CWE-307|expose|I|Session store in memory, or a session secret that is short or fixed|Inspection. Read the options|A real store, and a long random secret|
FRM-01|CWE-1188|expose|I|Express without helmet, and with x-powered-by|Inspection. Read the start-up|helmet(), disable x-powered-by|
FRM-02|CWE-400|expose|T|Error handler with fewer than four parameters is a normal route; errors show the stack|Let a route throw|(err, req, res, next)|
FRM-03|CWE-915|expose|T|Body bound to a model or DTO without a whitelist (NestJS ValidationPipe, Mongoose, Sequelize)|Send one more field|whitelist and forbidNonWhitelisted|
FRM-04|CWE-770|expose|I|GraphQL without a limit of depth or cost, or with introspection and playground open|Inspection. Read the options|Limits; off in production|
FRM-05|CWE-306|run|T|Socket.IO or WebSocket events taken without a login|Send the event without a login|A check at connection and for every event|
FRM-06|CWE-862|run|T|Server action, API route or loader of Next.js, Remix or SvelteKit without its own check of rights|Call it directly|The check inside the function|
FRM-07|CWE-672|rely|T|React effect without a cleanup, or with a missing dependency; old values and double work|Unmount while it runs|Cleanup, and the full list|react-hooks/exhaustive-deps
FRM-08|CWE-471|rely|T|State changed in place (React, Redux, Vue readonly); the page does not follow|Change it and look at the page|A new object|react/no-direct-mutation-state
FRM-09|CWE-401|rely|T|Subscription in Angular or RxJS never ended|Open and close the page 100 times|takeUntilDestroyed, async pipe|
FRM-10|CWE-1188|expose|I|Development mode or debug middleware in production (errorhandler, morgan dev, NODE_ENV development)|Inspection. Read the start-up|NODE_ENV=production|
FRM-11|CWE-524|expose|T|Private answer kept by a cache (CDN, ISR, Cache-Control public)|Ask as another user|private, no-store|
TLS-01|CWE-295|expose|I|Certificate check off (rejectUnauthorized false, NODE_TLS_REJECT_UNAUTHORIZED 0, strictSSL)|Inspection. Confirm with a self-signed server|The right CA in ca|
TLS-02|CWE-297|expose|I|Host name not checked (checkServerIdentity returns nothing)|Inspection. Confirm with a certificate of another name|The default check|
TLS-03|CWE-327|expose|I|Old protocol version or weak ciphers allowed|Inspection. Read the options|TLSv1.2 or newer|
TLS-04|CWE-295|expose|T|Client certificate asked for and not refused when it is wrong|Connect without one|rejectUnauthorized true, and authorized|
TLS-05|CWE-319|expose|I|STARTTLS or TLS only "if possible" (mail, database, LDAP)|Inspection. Read the options|requireTLS, sslmode verify-full|
CRY-01|CWE-338|expose|T|Secret, token or ID made with Math.random or the time|Collect some and predict the next|crypto.randomBytes, randomUUID|
CRY-02|CWE-327|expose|I|Weak algorithm or mode (md5, sha1, des, rc4, ecb)|Inspection. Read the name|SHA-256, AES-256-GCM|
CRY-03|CWE-329|expose|T|IV or salt fixed, zero or used again|Encrypt twice and compare|New random bytes every time|
CRY-04|CWE-321|expose|I|Key or IV written in the source|Inspection. Read the line|Protected storage|
CRY-05|CWE-477|expose|I|createCipher without IV, or CryptoJS with a password text|Inspection. Read the call|createCipheriv and scrypt|n/no-deprecated-api
CRY-06|CWE-353|expose|T|Encrypted without a check that it is unchanged, or the GCM tag not checked|Change one byte|GCM with setAuthTag and authTagLength|
CRY-07|CWE-326|expose|I|Key too short, or RSA with old padding|Inspection. Read the numbers|RSA 3072, OAEP, P-256|
CRY-08|CWE-347|run|T|Signature or webhook not checked, or checked over other bytes than were received|Change one byte of the body|HMAC over the raw body, compared in constant time|
CRY-09|CWE-331|expose|T|Random number cut with %, so some values come more often, or too short|Count 100,000 values|crypto.randomInt|
SEC-01|CWE-798|expose|I|Password, key or token written in the source or a setting|Inspection. Read the line|Replace the secret, then load it from protected storage|
SEC-02|CWE-526|expose|I|Default for a missing secret in the code (process.env.X \\|\\| 'secret')|Inspection. Read the line|Stop when it is missing|
SEC-03|CWE-538|expose|I|.env, key file or .npmrc with a token in the project or in the package|Inspection. Read the file|Take it out, replace the secret|
SEC-04|CWE-522|expose|I|Password in an address: user:password@host|Inspection. Read the address|Separate, from protected storage|
LOG-01|CWE-532|expose|I|Password, token or whole request written to a log|Inspection. Read the line|Leave it out, or a redact list|
LOG-02|CWE-209|expose|T|Error with stack or inside details sent to the caller|Make it fail and read the answer|A number for the log, a general text for the caller|
LOG-03|CWE-489|expose|I|debugger, test address or back door left in|Inspection. Read the line|Remove it|no-debugger
LOG-04|CWE-778|rely|I|Refused login or right, or a write to equipment, leaves no trace|Inspection. Read the path|Who, what, when, where|
LOG-05|CWE-1295|rely|I|console.log in the product as the only log|Inspection. Read the line|A logger with levels|no-console
RED-01|CWE-306|run|I|Node-RED editor and admin API without a login (adminAuth missing)|Inspection. Read settings.js, then open the editor on a copy|adminAuth, TLS, and only the network that needs it|
RED-02|CWE-306|expose|I|http in nodes, dashboard or static files without a login (httpNodeAuth)|Inspection. Read settings.js|httpNodeAuth, or a login in front|
RED-03|CWE-321|expose|I|Credentials not encrypted, or with a key in the project (credentialSecret false or fixed)|Inspection. Read settings.js|A secret from the environment|
RED-04|CWE-78|run|T|exec node takes msg.payload as part of the command|A payload with a separator and a marker|No appended payload, or a fixed list|
RED-05|CWE-94|run|I|Function nodes may load modules or reach the system (functionExternalModules, functionGlobalContext with fs, child_process, process)|Inspection. Read settings.js|Only what a flow needs|
RED-06|CWE-1336|run|T|template node with {{{ }}} or an html answer made from the payload|A payload with a harmless tag|{{ }}|
RED-07|CWE-668|run|T|File, request or SQL node gets its path, address or query from msg|../, an inside address, a quote|Set it in the node, or a list|
RED-08|CWE-367|rely|T|Function node changes msg after node.send, or sends the same object twice|Two outputs, change one|RED.util.cloneMessage|
RED-09|CWE-362|rely|T|flow or global context read and written by several messages at once|Two messages at the same time|One node that owns it, or a lock|
RED-10|CWE-460|rely|T|Function node without node.done or node.error; a failed message disappears|Make it fail and look for a catch node|node.error(err, msg), and a catch node|
RED-11|CWE-1188|rely|I|inject node runs at start and writes to equipment|Inspection. Read the flow|A person starts it, or a check of the state first|
RED-12|CWE-829|run|I|Users may install nodes (palette, externalModules), or nodes come without a fixed version|Inspection. Read settings.js and package.json|A list, or off|
RED-13|CWE-319|expose|I|MQTT broker, OPC UA or HTTP node without TLS or login|Inspection. Read the flow|TLS and an account|
RED-14|CWE-400|expose|I|Function node without a time limit, and an endless loop stops all flows|Inspection. Read functionTimeout|functionTimeout|
HMI-01|CWE-862|run|T|Tag or setpoint written from a page or address without checking rights on the server|Write as a user who may only look|A check on the server for every write|
HMI-02|CWE-356|rely|T|Command to equipment sent with one click, without asking|Click once|Two steps: select, then operate|
HMI-03|CWE-20|rely|T|Setpoint from an input field written without a range or unit|Pass letters, a negative and a huge number|Limits in page, server and controller|
HMI-04|CWE-754|rely|T|Value shown without its quality or age; an old value looks new|Cut the connection and look at the page|Show bad, old and missing in another way|
HMI-05|CWE-755|rely|T|Lost connection not shown, or writes repeated after it comes back|Cut and restore the connection|Show it, and ask again before writing|
HMI-06|CWE-79|run|T|Tag value, alarm text or name from a device put into the page as HTML|A tag with a harmless tag in its text|textContent|
HMI-07|CWE-94|run|T|Script or expression in a screen or widget taken from tags, files or users|An expression that sets a marker|A fixed list of functions|
HMI-08|CWE-306|expose|I|Custom web control or widget loads from the internet, or talks to everybody|Inspection. Read the addresses|Files from your own server|
HMI-09|CWE-662|rely|T|Several fast writes arrive in another order than they were made|Delay the first answer|Wait for each, or a number|
HMI-10|CWE-682|rely|T|Unit or factor applied twice, not at all, or only on one side|Compare the page with a known raw value|One place that scales|
HMI-11|CWE-754|rely|T|WinCC Unified tag read or written without looking at its quality or error|Read a tag that does not exist|Check QualityCode and LastError|
HMI-12|CWE-400|rely|T|Screen script asks for tags one by one in a short cycle|Count the requests in one minute|TagSet, a subscription, a longer cycle|
HMI-13|CWE-778|rely|I|Alarm acknowledged, hidden or switched off by script without a person|Inspection. Read the script|The operator does it, with a name and reason|
PRT-01|CWE-306|expose|I|OPC UA with security None, or anonymous|Inspection. Read the options|SignAndEncrypt, and an account|
PRT-02|CWE-295|expose|I|OPC UA accepts every certificate (automaticallyAcceptUnknownCertificate)|Inspection. Read the option|A trust list|
PRT-03|CWE-306|expose|I|MQTT without login or TLS, or with rejectUnauthorized false|Inspection. Read the options|mqtts, an account, the right CA|
PRT-04|CWE-20|expose|T|MQTT message, topic or retained command used without a check|An old retained command, and another shape|Check topic, shape, age and sender|
PRT-05|CWE-20|rely|T|Modbus address, count or value from outside without a range|Address 65536, count 126, value -1|The limits of the device|
PRT-06|CWE-682|rely|T|Modbus register joined in the wrong word order, or signed read as unsigned|Compare with a known value|The order in the manual, readInt16BE|
PRT-07|CWE-754|rely|T|Answer of a device used without checking error, length or status|Answer with an exception, and too short|Check before use|
PRT-08|CWE-662|rely|T|Several requests at once on one serial line or a device with one connection|Two at the same time|A queue|
PRT-09|CWE-306|run|T|Own server or gateway passes writes to a device without a login|Write without a login on a copy|A login and a list of allowed addresses|
PRT-10|CWE-755|rely|T|No reconnect, or reconnect without a pause|Cut the connection for a minute|Reconnect with growing pauses|
PRT-11|CWE-1188|expose|I|Default account, community or key of a device or protocol (public, private, admin)|Inspection. Read the value|An account of your own|
PRT-12|CWE-294|expose|T|Command message without age or number, so it can be played again|Send a recorded one again, on a copy|A time or number, signed|
SAF-01|CWE-636|rely|T|Output stays on when an error, a timeout or a stop comes|Throw between on and off|Safe state in finally, and a watchdog in the device|
SAF-02|CWE-754|rely|T|Missing, bad or old value replaced by 0 or the last one, and control goes on|Remove the value|Treat it as bad, go to the safe state|
SAF-03|CWE-20|rely|T|Value written to equipment without limits|Pass values outside of the range|Limits here and in the controller|
SAF-04|CWE-693|run|I|Write to a safety system, bypass, inhibit or force from JavaScript|Inspection. Read the address and name|Take it out. Only the functional safety person can decide otherwise, in writing, with an end date|
SAF-05|CWE-1339|rely|T|Control loop or time-critical action with setInterval or setTimeout|Block the program for a second and measure|A controller or a real-time system|
SAF-06|CWE-1025|rely|T|Limit or alarm compared the wrong way, or NaN passes: !(x > max) and x > max differ|Pass NaN, undefined and the limit itself|Number.isFinite first, then both limits|
SAF-07|CWE-662|rely|T|Command and check of the feedback not tied together|Let the equipment not follow|Wait for the feedback with a time limit, then alarm|
SAF-08|CWE-1188|rely|T|Start or restart of the program starts equipment or resets a trip|Restart it on a copy|Come up in the safe state, a person starts it|
SAF-09|CWE-674|rely|T|Limits, delays or alarms can be changed over the network without a record|Change one without a login on a copy|Rights, limits, a record, a second person|
SAF-10|CWE-1427|run|I|Answer of an AI model used to write to equipment without a person and without limits|Inspection. Read the path|A person approves, and fixed limits|
EMB-01|CWE-306|run|I|Device runs scripts that everybody in the network can change (Shelly, Espruino, Tasmota style)|Inspection. Read the settings, then try it on a spare|A login, and only the network that needs it|
EMB-02|CWE-400|rely|T|Memory or time of the small engine used up (big text, many timers, recursion)|Run it for a day on a spare|Fixed sizes, few timers|
EMB-03|CWE-440|rely|I|Function the small engine does not have (ES5 or a part of it: no async, class, Map, regex parts)|Inspection. Read which engine runs it|The functions in its manual|
EMB-04|CWE-662|rely|T|GPIO, relay or bus written in a callback without a safe state at the end|Stop the script while it is on|Safe state at start, stop and error|
EMB-05|CWE-1104|expose|I|Small engine with known weaknesses or without maintenance (Duktape, JerryScript, mJS, MuJS, IoT.js)|Inspection. Read the version|A maintained version, and test it with the C skill|
EMB-06|CWE-319|expose|I|Script loaded or updated over http without a signature|Inspection. Read the address|https and a signature|
ELE-01|CWE-1188|run|I|nodeIntegration on, contextIsolation or sandbox off, or webSecurity off|Inspection. Read webPreferences|The default values|
ELE-02|CWE-749|run|T|ipcMain handler does what the page asks, without checking sender and values|Send it from the page with other values|Check senderFrame, and a list|
ELE-03|CWE-749|run|I|preload gives the page ipcRenderer, require or a general send function|Inspection. Read exposeInMainWorld|One function for each job|
ELE-04|CWE-601|run|T|shell.openExternal, loadURL or a new window with an address from outside|file:// and an own scheme|https and a list; setWindowOpenHandler deny|
ELE-05|CWE-319|run|I|Window loads http or a remote page|Inspection. Read loadURL|Files that come with the program|
ELE-06|CWE-494|run|I|Update without a signature, or over http|Inspection. Read the updater|Signed, and https|
ELE-07|CWE-1104|expose|I|Electron version without security fixes|Inspection. Read package.json|One of the supported versions|
ELE-08|CWE-693|expose|I|Fuses or settings left open: RunAsNode, NODE_OPTIONS, --inspect, no asar check|Inspection. Read the build|@electron/fuses|
EXT-01|CWE-250|expose|I|Extension asks for all pages or more rights than it needs|Inspection. Read manifest.json|activeTab, a list of hosts|
EXT-02|CWE-346|run|T|Message from a page or another extension used without checking the sender|Send one from a page|sender.id, sender.origin, a list|
EXT-03|CWE-79|run|T|Data of the page put into the extension as HTML|A page with a harmless tag|textContent|
EXT-04|CWE-477|expose|I|Manifest version 2, code from the internet, or unsafe-eval|Inspection. Read manifest.json|Version 3, all code inside|
MOB-01|CWE-749|run|T|WebView with JavaScript, files or a message bridge for every page|Load another page|originWhitelist, a check of the message|
MOB-02|CWE-922|expose|I|Token in AsyncStorage or Preferences|Inspection. Read the line|Keychain, Keystore, SecureStore|
MOB-03|CWE-939|expose|T|Deep link used without a check|Open the link with other values|A list, and a login before a change|
MOB-04|CWE-494|run|I|Code updated over the air without a signature|Inspection. Read the settings|Code signing|
MCP-01|CWE-78|run|T|Tool of an AI agent builds a command, path or query from its arguments|An argument with a separator and a marker|execFile, a list, a schema with patterns|
MCP-02|CWE-306|run|T|Tool server on the network without a login, or open to every page (DNS rebinding)|Call it with a wrong Origin and Host|Local only, a login, a check of Origin and Host|
MCP-03|CWE-862|run|I|Tool that writes, deletes or operates equipment without a person who approves|Inspection. Read the tool|Approval by a named person, and a dry run|
MCP-04|CWE-20|expose|T|Arguments of a tool taken without a schema, or with any|Pass another shape|A schema with limits, no extra fields|
MCP-05|CWE-1427|expose|T|Text from outside given to the model as a tool result, description or instruction|Text that asks for another tool|Mark it as data, limit what follows|
MCP-06|CWE-488|expose|T|One server or transport object shared by several clients|Two clients at once|One for each session|
CLD-01|CWE-306|run|I|Cloud function open to everybody (authorizer NONE, AuthType NONE, invoker public)|Inspection. Read the setting|A login|
CLD-02|CWE-250|expose|I|Role with * for actions or resources|Inspection. Read the policy|Only what the function does|
CLD-03|CWE-665|rely|T|Data of one call kept in a variable outside of the handler|Call it twice|Inside the handler|
CLD-04|CWE-691|rely|T|Handler ends before its work does, or mixes callback and async|Look for the work after the answer|await all of it|
CLD-05|CWE-837|rely|T|Event handled twice, because the cloud repeats it|Send the same event twice|An ID that is remembered|
CLD-06|CWE-250|expose|I|Deno or Bun with all rights (-A, --allow-all)|Inspection. Read the start command|Only the rights it needs|
NAT-01|CWE-1104|run|I|Native add-on (.node, node-gyp, ffi) loaded; memory errors there end or take over the program|Inspection. Read the call|Test it with the C and C++ skills|
NAT-02|CWE-20|run|T|Outside value given to native code or WebAssembly without a check of size and type|A longer and a negative value|Check before the call|
NAT-03|CWE-426|run|T|Library or .node file loaded by a name or path from outside|Put a marker library there|Full path, fixed name|
NAT-04|CWE-829|run|I|WebAssembly loaded from outside, or with functions that reach files and commands|Inspection. Read the imports|Bring it along, few imports|
PKG-01|CWE-1395|expose|I|Package with known vulnerabilities|Inspection. Read the list in the note|The version that has the fix|
PKG-02|CWE-1104|expose|I|Package that is deprecated or that nobody maintains|Inspection. Read the note|The successor in the note|
PKG-03|CWE-1357|expose|I|No lock file, or it does not fit package.json|Inspection. Read both|Commit it, npm ci|
PKG-04|CWE-829|run|I|Package runs a script when it is installed|Inspection. Read the script|allowScripts with a list, ignore-scripts|
PKG-05|CWE-1357|run|I|Package from git, a web address or http instead of the registry, without a fixed content|Inspection. Read the address|A version with integrity|
PKG-06|CWE-427|run|I|Private name without a scope or registry; somebody else can publish it|Inspection. Read .npmrc|A scope, and its registry|
PKG-07|CWE-1357|expose|I|Version open to anything (*, latest, >=)|Inspection. Read package.json|A lock file and exact versions|
PKG-08|CWE-506|run|I|Name that looks like a well-known package, or a known harmful version|Inspection. Read the name|Remove it, look for what it did, replace secrets|
PKG-09|CWE-345|expose|I|Lock file entry without integrity, or from another server|Inspection. Read the entry|Make the lock file again from the registry|
PKG-10|CWE-538|expose|I|Package would publish tests, keys or settings (no files list or .npmignore)|Inspection. npm pack --dry-run|"files"|
PKG-11|CWE-1357|expose|I|Long-lived npm token in the build, or publishing without provenance and a second person|Inspection. Read the build|Trusted publishing, and a release that a person approves|
PKG-12|CWE-1104|rely|I|Package used and not listed, or listed under devDependencies|Inspection. Read the import|Add it|n/no-extraneous-require
BLD-01|CWE-540|expose|I|Source map in the product, so everybody can read the source|Inspection. Read the build|Hidden maps, kept inside|
BLD-02|CWE-250|expose|I|Container runs Node.js as root, or on an image without fixes|Inspection. Read the Dockerfile|USER node, a supported image|
BLD-03|CWE-538|expose|I|Secrets in the build: ARG, ENV, DefinePlugin or COPY . . with .env|Inspection. Read the file|Secret mounts, .dockerignore|
BLD-04|CWE-829|run|I|Build runs code that anybody can change: curl and pipe, npx without a version, actions without a fixed commit|Inspection. Read the file|Fixed versions|
BLD-05|CWE-1127|rely|I|Lint, type check or tests switched off or not run|Inspection. Read the scripts|Run them in the build|
BLD-06|CWE-656|rely|I|Bundled or minified file without its source or version|Inspection. Read the file|Keep the source and how it was built|
BLD-07|CWE-1395|expose|I|Old library inside a bundled or copied file|Inspection. Read the version in the file|A supported version|
RUN-01|CWE-489|run|I|Debugger open (--inspect, --inspect=0.0.0.0, NODE_OPTIONS)|Inspection. Read the command|Remove it, or 127.0.0.1 for a test|
RUN-02|CWE-693|expose|I|Protection switched off at the start (--no-warnings, --insecure-http-parser, --tls-min-v1.0, --disable-proto off, --unhandled-rejections=none)|Inspection. Read the command|Remove the option|
RUN-03|CWE-250|expose|I|Service runs as root or SYSTEM, or with sudo|Inspection. Read the unit|An account of its own|
RUN-04|CWE-400|rely|I|Service without a restart, memory limit or watchdog|Inspection. Read the unit|Restart, limits, and a safe start|
RUN-05|CWE-489|expose|I|Development server in production (nodemon, ts-node, vite, webpack-dev-server, next dev)|Inspection. Read the start script|A build, and node|
OLD-01|CWE-1104|expose|I|Node.js version without security fixes|Inspection. Read where it is named|A supported long-term version|
OLD-02|CWE-477|expose|I|Function of Node.js that is deprecated or gone|Inspection. Read the call|The replacement in the note|n/no-deprecated-api
OLD-03|CWE-477|expose|I|Internet Explorer: attachEvent, ActiveXObject, document.all, conditional comments, VBScript, HTA|Inspection. Read the call|Standard functions|
OLD-04|CWE-1395|expose|I|Old browser library with known weaknesses (jQuery below 3.5, AngularJS, Bootstrap 3, Dojo, YUI, Prototype)|Inspection. Read the version|A supported version|
OLD-05|CWE-477|rely|I|Old language part: with, arguments.callee, __defineGetter__, String.prototype.substr, HTML functions of text|Inspection. Read the line|The replacement in the note|no-with
OLD-06|CWE-477|rely|I|Browser function that is gone: synchronous XMLHttpRequest, AppCache, WebSQL, document.domain, unload, Flash, NPAPI|Inspection. Read the call|The replacement in the note|
OLD-07|CWE-1104|expose|I|Runtime or framework without security fixes (Express 3, old Angular lines, Vue 2, Electron, Deno 1, Bower, io.js)|Inspection. Read the note|A supported version|
OLD-08|CWE-477|rely|I|JScript, Windows Script Host, ASP or Rhino script|Inspection. Read the file|A supported runtime|
OLD-09|CWE-477|rely|I|TypeScript or build settings from an old version (target ES3, module AMD, namespaces, tslint)|Inspection. Read the settings|Current settings|
QLT-01|CWE-1121|rely|I|Function too complex to test completely|Inspection. Count the branches|Split it|complexity
QLT-02|CWE-1080|rely|I|File or function very long|Inspection. Count the lines|Split it|max-lines-per-function
QLT-03|CWE-561|rely|I|Code that never runs|Inspection. Read what comes before|Remove it|no-unreachable
QLT-04|CWE-563|rely|I|Variable, import or parameter never used|Inspection. Read the name|Use it, or remove it|no-unused-vars
QLT-05|CWE-481|rely|T|= where === is meant|Run it with both values|===|no-cond-assign
QLT-06|CWE-484|rely|T|switch case runs on into the next one|Pass that case|break, or a comment that says so|no-fallthrough
QLT-07|CWE-483|rely|T|Line break after return, or a stray semicolon after if or for|Run it|Put it on one line|no-unreachable
QLT-08|CWE-1164|rely|I|Two branches or conditions are the same|Inspection. Compare them|Correct the second one|no-dupe-else-if
QLT-09|CWE-835|rely|T|Loop that never ends|Run it with a time limit|A way out|no-unmodified-loop-condition
QLT-10|CWE-1071|rely|I|Statement that does nothing: a comparison or a name alone|Inspection. Read the line|Correct it|no-unused-expressions
QLT-11|CWE-1127|rely|I|Lint switched off for a whole file, or without a reason|Inspection. Read the comment|One rule, one line, a reason|
QLT-12|CWE-1041|rely|I|Same block copied several times|Inspection. Compare them|One function|
QLT-13|CWE-546|rely|I|Note in the code says something is missing or wrong (TODO, FIXME, HACK) about safety, security or errors|Inspection. Read the note|Do it, or put it on the POA&M|no-warning-comments
ANA-01|CWE-710|rely|T|Reported by the compiler or an analyzer|Read the note, then test the line|What the note says|
"""
RULES, PROOF, REPAIR, KIND, NEAREST, INSPECTION = {}, {}, {}, {}, {}, set()
for row in TABLE.strip().split("\n"):
    rid, cwe, kind, how, title, proof, repair, lint = [x.replace("\\|", "|").strip() for x in re.split(r"(?<!\\)\|", row)]
    rid = "JS-" + rid
    RULES[rid] = (cwe, title)
    KIND[rid], PROOF[rid], REPAIR[rid] = kind, proof, repair
    if lint:
        NEAREST[rid] = lint
    if how == "I":
        INSPECTION.add(rid)


def standards():
    out = ["# Checks and the rules of common JavaScript analyzers", "", "There is no SEI CERT standard for JavaScript. Most teams use ESLint and its plug-ins, so this page names the nearest rule there. Use it to switch on the same rule in your own build, so the mistake does not come back.", "",
           "It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule.", "",
           "| Prefix | Where the rule comes from |", "|---|---|", "| none | ESLint itself |", "| `ts/` | typescript-eslint |", "| `n/` | eslint-plugin-n |", "| `import/`, `promise/` | eslint-plugin-import, eslint-plugin-promise |", "| `react/`, `react-hooks/` | eslint-plugin-react, eslint-plugin-react-hooks |",
           "| `security/`, `no-unsanitized/` | eslint-plugin-security, eslint-plugin-no-unsanitized |", "", "| Check | Defect | Nearest rule |", "|---|---|---|"]
    out += [f"| {k} | {RULES[k][1].replace('|', '&#124;').replace('<', '&lt;')} | `{v}` |" for k, v in NEAREST.items()]
    rest = [r for r in RULES if r not in NEAREST]
    out += ["", f"{len(NEAREST)} of {len(RULES)} checks have a close match. The others are about data from outside, plants, protocols, frameworks, packages, start options or age, where these rules say little or nothing: {', '.join(rest)}.", "",
            "This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`."]
    return "\n".join(out) + "\n"


def page():
    esc = lambda x: x.replace("|", "\\|").replace("<", "&lt;").replace("{{", "&#123;&#123;")
    out = ["# Checks", "", f"The {len(RULES)} checks the tools make by themselves. For each one: what is wrong, what to observe in a test, and in which direction to repair it. "
           "\"Inspection\" means the line, the build or the setting settles the question and no test is needed.", "",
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
