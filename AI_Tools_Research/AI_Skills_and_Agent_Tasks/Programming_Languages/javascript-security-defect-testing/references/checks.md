# Checks

The 428 checks the tools make by themselves. For each one: what is wrong, what to observe in a test, and in which direction to repair it. "Inspection" means the line, the build or the setting settles the question and no test is needed.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.

## Missing values

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-NUL-01 | Value that is undefined or null on this path is used (CWE-476) | Take the path and catch the TypeError | Handle the missing value where it arises |
| JS-NUL-02 | Result that can be undefined or null is used without a check (find, match, get, getElementById, exec) (CWE-690) | Make the call find nothing | Check it, or ?. with a decision what happens then |
| JS-NUL-03 | Checked for null or undefined, and also used without a check on the same path (CWE-476) | Pass undefined | One check before the first use |
| JS-NUL-04 | Check for a missing value joined with the wrong operator, so the second half runs with it (CWE-476) | Pass undefined | && for "there and", \|\| for "missing or" |
| JS-NUL-05 | \|\| gives the default also for 0, false and empty text (CWE-480) | Pass 0, false and '' | ?? when only a missing value needs the default |
| JS-NUL-06 | Optional chain that ends too early: (a?.b).c or a?.b + 1 (CWE-476) | Make the first part missing | Chain to the end, or handle the missing value |
| JS-NUL-07 | Destructuring of a value that can be missing, without a default (CWE-476) | Call it without the argument | A default: = {} |
| JS-NUL-08 | Function returns a value on some paths and nothing on others (CWE-394) | Take the path without a value and use the result | A return with a value on every path |
| JS-NUL-09 | Arrow function with braces and no return; the caller gets undefined (CWE-394) | Read the result | A return, or no braces |
| JS-NUL-10 | Variable used before it gets its value (CWE-456) | Run the path from the start | Move the use, or the declaration |

## Numbers

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-NUM-01 | Whole number above 2^53 loses its last digits (IDs, counters, serial numbers) (CWE-190) | Use 9007199254740993 | BigInt or text |
| JS-NUM-02 | Text joined with + where numbers are meant: "1" + 1 is "11" (CWE-704) | Pass the number as text | Number() at the entrance, and Number.isFinite |
| JS-NUM-03 | Number made from outside text without excluding NaN (CWE-20) | Pass letters | Number.isFinite, then the range |
| JS-NUM-04 | Comparison with NaN, which is always false (CWE-682) | Inspection. Read the line | Number.isNaN |
| JS-NUM-05 | parseInt or parseFloat accepts text with a wrong end, such as "12abc" (CWE-704) | Pass 12abc | Number(), and check the text first |
| JS-NUM-06 | parseInt passed to map, or without the number system (CWE-704) | ["10","10","10"].map(parseInt) | x => parseInt(x, 10) |
| JS-NUM-07 | Decimal numbers compared with == or === (CWE-1339) | Compare 0.1 + 0.2 with 0.3 | A tolerance, or whole units |
| JS-NUM-08 | Division or remainder by a value that can be zero gives Infinity or NaN, not an error (CWE-369) | Pass zero | Check it first, and say what the result is then |
| JS-NUM-09 | Bit operation cuts a number to 32 bits with a sign (CWE-681) | Use 2147483648 and 4294967296 | >>> 0, Math.trunc or BigInt |
| JS-NUM-10 | Number with a leading 0 read as octal, or octal text (CWE-704) | Inspection. Read the number | 0o, or no zero |
| JS-NUM-11 | toFixed gives text, and rounds 1.005 to 1.00 (CWE-682) | Compare the result with a number, and use 1.005 | Number() around it, or whole units |
| JS-NUM-12 | Loop counter is a decimal number (CWE-834) | Count the rounds | Count with whole numbers |
| JS-NUM-13 | BigInt mixed with Number, or turned into Number (CWE-704) | Mix them, and use a value above 2^53 | One kind, and a check of the size |
| JS-NUM-14 | Math.max or Math.min of an empty list gives -Infinity or Infinity (CWE-682) | Pass an empty list | Check that there is something |
| JS-NUM-15 | Number from outside used as size, index, time or count without a range (CWE-20) | Pass a negative and a very large one | Lower and upper limit |
| JS-NUM-16 | isNaN or isFinite of the global object converts first, so '' and null pass (CWE-704) | Pass '' and null | Number.isNaN and Number.isFinite |
| JS-NUM-17 | ++ or -- on text or a missing value gives NaN (CWE-682) | Start without a value | A number to begin with |
| JS-NUM-18 | Empty text, null, true or [] turned into 0 or 1 by Number() or + (CWE-697) | Pass '', null and [] | Check the type first |

## Time and dates

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-TIM-01 | Month given as 1 to 12 where Date counts from 0 (CWE-682) | Inspection. Read the call | 0 to 11, or Temporal |
| JS-TIM-02 | Date text without a time zone; the result depends on the form and the computer (CWE-682) | Run it with TZ=America/New_York and TZ=UTC | ISO text with Z or an offset |
| JS-TIM-03 | Wall clock (Date.now) used to measure a time span or a timeout; it can jump (CWE-367) | Set the clock back during the wait on a test machine | performance.now() or process.hrtime.bigint() |
| JS-TIM-04 | setTimeout above 2147483647 ms runs at once (CWE-190) | Pass 25 days | A limit, or steps |
| JS-TIM-05 | Day added as 24 hours, wrong when summer time begins or ends (CWE-682) | Add a day on the date of the change | setDate, or Temporal |
| JS-TIM-06 | Invalid Date not noticed: the value is NaN and goes on (CWE-20) | Pass a wrong date | Check getTime() with Number.isNaN |
| JS-TIM-07 | getYear, getDay or a two-digit year where getFullYear or getDate is meant (CWE-682) | Inspection. Read the call | getFullYear, getDate |
| JS-TIM-08 | Dates compared with == or ===, which compares objects (CWE-697) | Compare two equal dates | getTime() on both sides |

## Text and patterns

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-TXT-01 | Pattern that takes extremely long on some text (nested repetition), used on text from outside (CWE-1333) | Pass 30 repeated characters and one wrong one, with a time limit | A pattern without nested repetition, a length limit |
| JS-TXT-02 | Pattern built from outside text (CWE-1333) | Pass .* and an expensive pattern | RegExp.escape, or a fixed list |
| JS-TXT-03 | Pattern without ^ and $ used as a check, so extra text passes (CWE-777) | Put wrong text before and after a good value | ^ and $ around the whole |
| JS-TXT-04 | m flag or $ lets a second line pass a check (CWE-625) | Pass a good line and a bad one | No m flag |
| JS-TXT-05 | Dot in an address or file pattern not escaped, so it matches everything (CWE-625) | Put a letter where the dot is | \\. |
| JS-TXT-06 | Pattern with g or y kept between calls; test() and exec() remember the place (CWE-697) | Call it twice with the same text | No g, or lastIndex = 0 |
| JS-TXT-07 | replace() with text changes only the first match, used to clean something (CWE-116) | Pass the character twice | replaceAll, or a pattern with g |
| JS-TXT-08 | Text checked first and changed after that (decoded, normalized, trimmed) (CWE-180) | Pass a form that only becomes dangerous later | Change first, then check |
| JS-TXT-09 | Case not handled the same way on both sides of a check (CWE-178) | Pass upper and lower case | One form before the comparison |
| JS-TXT-10 | Name from outside compared without Unicode normalization (CWE-1007) | Pass the same name in two forms | normalize('NFC') or toASCII |
| JS-TXT-11 | length, slice or split('') cuts characters outside the basic plane (CWE-135) | Pass an emoji at the cut | Array.from, Intl.Segmenter, or bytes |
| JS-TXT-12 | escape, unescape or a double encoding (CWE-176) | Inspection. Read the call | encodeURIComponent once |
| JS-TXT-13 | $ in the replacement text has a meaning ($&, $1) (CWE-628) | Pass $& as the new text | A function as the replacement |
| JS-TXT-14 | decodeURIComponent stops with an error on wrong text (CWE-248) | Pass % | Catch it, and refuse the text |
| JS-TXT-15 | includes, startsWith or indexOf used to check an address or origin (CWE-185) | Pass good.example.evil.example | new URL() and compare the whole host |

## Comparison and automatic conversion

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-EQL-01 | == or != with a value of another kind: '' == 0 is true (CWE-597) | Pass '', 0, null and '0' | === and !== |
| JS-EQL-02 | Objects or arrays compared with ===, which compares places in memory (CWE-595) | Compare two equal ones | Compare the contents |
| JS-EQL-03 | Condition is a value with a fixed answer: [] and {} are always true (CWE-480) | Pass an empty list | length, or Object.keys |
| JS-EQL-04 | typeof compared with a name that does not exist (CWE-697) | Inspection. Read the word | The words in the standard |
| JS-EQL-05 | Type of an outside value not checked: a list or object where text is expected (CWE-843) | Send name[]=a and name[x]=a | typeof x === 'string', or a schema |
| JS-EQL-06 | ! binds before in and instanceof: !a in b (CWE-783) | Run it with both answers | !(a in b) |
| JS-EQL-07 | typeof null is 'object', and arrays are objects as well (CWE-704) | Pass null and [] | Check null and Array.isArray |
| JS-EQL-08 | Compared with itself, or both sides the same (CWE-570) | Inspection. Read the line | Correct one side |
| JS-EQL-09 | switch compares with ===; a number case never matches text (CWE-697) | Pass the number as text | One type before the switch |
| JS-EQL-10 | Text 'false' or '0' from a setting or address counts as true (CWE-704) | Set it to false | Compare with 'true' |

## Arrays, maps and sets

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-ARR-01 | sort() without a function sorts numbers as text: 10 before 9 (CWE-697) | Sort 1, 10 and 9 | (a, b) => a - b |
| JS-ARR-02 | Sort function returns true or false, or not the same answer both ways (CWE-697) | Sort 20 values | A negative number, 0 or a positive one |
| JS-ARR-03 | sort, reverse, splice or fill changes the list of the caller (CWE-471) | Look at the list after the call | toSorted, or a copy first |
| JS-ARR-04 | for...in over an array: keys are text, and added ones come along (CWE-834) | Add a function to Array.prototype on a copy | for...of |
| JS-ARR-05 | List changed while it is walked, so elements are skipped (CWE-672) | Remove two in a row | filter, or walk backwards |
| JS-ARR-06 | Index outside the list gives undefined, not an error (CWE-125) | Use the length as the index | &lt; instead of &lt;=, and a check |
| JS-ARR-07 | fill() or a default puts the same object in every place (CWE-665) | Change one place and look at another | Array.from with a function |
| JS-ARR-08 | Result of map, filter, concat, slice or replace is thrown away (CWE-253) | Look at the value after the line | Store the result |
| JS-ARR-09 | indexOf used as a truth value or compared with > 0, which misses the first place (CWE-253) | Put the match first | includes, or !== -1 |
| JS-ARR-10 | map or forEach with an async function; nobody waits for it (CWE-252) | Look at the result right after it | await Promise.all, or for...of |
| JS-ARR-11 | new Array(n) or Array(x) with one number makes empty places (CWE-131) | Pass one number | Array.of, or Array.from |
| JS-ARR-12 | delete on an array leaves a hole; length does not change (CWE-468) | Look at the length | splice |
| JS-ARR-13 | Too many values spread into a call or push(...x) ends the stack (CWE-770) | Pass 200,000 elements | A loop, or concat |

## Objects, prototypes and this

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-OBJ-01 | Copy is only one level deep (Object.assign, spread); inner objects are shared (CWE-471) | Change an inner value of the copy | structuredClone |
| JS-OBJ-02 | in or obj[key] also finds inherited names such as constructor and toString (CWE-697) | Ask for constructor | Object.hasOwn, Map, or Object.create(null) |
| JS-OBJ-03 | Outside object copied into an internal one as a whole (mass assignment) (CWE-915) | Send a field such as isAdmin | A list of the allowed fields |
| JS-OBJ-04 | this is lost when a method is passed on by name (CWE-501) | Call it through the event | An arrow function, or bind |
| JS-OBJ-05 | Arrow function as a method or on a prototype; this is something else (CWE-1109) | Call it and look at this | A normal function |
| JS-OBJ-06 | Built-in prototype changed (Array.prototype, String.prototype) (CWE-471) | Inspection. Read the line | A function of your own |
| JS-OBJ-07 | Same key twice in an object; the last one wins (CWE-561) | Inspection. Read the keys | Remove one |
| JS-OBJ-08 | Object used as a key becomes "[object Object]" (CWE-697) | Use two different objects | Map, or an ID |
| JS-OBJ-09 | Shared default object or list changed by the function (CWE-471) | Call it twice | Make a new one inside |
| JS-OBJ-10 | Function gives out its internal object, so the caller can change it (CWE-668) | Change the result and ask again | A copy, or Object.freeze |
| JS-OBJ-11 | JSON copy loses dates, undefined, NaN, Map and functions (CWE-502) | Copy an object with a date | structuredClone |

## Functions, classes and modules

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-CLS-01 | Name used without a declaration becomes global (CWE-1126) | Use strict mode and run it | const or let |
| JS-CLS-02 | var in a loop is one variable for all rounds; a later callback sees the last value (CWE-362) | Run the callbacks after the loop | let |
| JS-CLS-03 | Module-level variable holds the data of one request; the next request sees it (CWE-665) | Send two requests at the same time | Keep it in the request |
| JS-CLS-04 | Two modules load each other; one of them gets an empty object (CWE-1047) | Load the other one first | Move the shared part out |
| JS-CLS-05 | Function called with too few arguments (CWE-628) | Run the call | Pass them, or a default |
| JS-CLS-06 | this used before super(), or super() missing (CWE-665) | Create one | super() first |
| JS-CLS-07 | Class name called without new, or a function with this called alone (CWE-1100) | Inspection. Read the call | new |
| JS-CLS-08 | Name of a parameter, import or built-in used again for something else (CWE-1109) | Inspection. Read both places | Another name |
| JS-CLS-09 | const, function, import or class gets a new value (CWE-471) | Inspection. Read the line | let, or another name |
| JS-CLS-10 | arguments object used in an arrow function or changed (CWE-628) | Read it in a test | ...args |
| JS-CLS-11 | Default export and named export mixed up, or a name that the module does not have (CWE-1109) | Inspection. Read the exports | The right name |

## Binary data

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-BIN-01 | Memory not cleared: Buffer.allocUnsafe or new Buffer(number), sent or stored before it is filled (CWE-908) | Look for old bytes in the result | Buffer.alloc |
| JS-BIN-02 | Read or written behind the end of a buffer; undefined, or a RangeError (CWE-125) | Pass a shorter message | Check the length first |
| JS-BIN-03 | Buffer size comes from outside without a limit (CWE-770) | Pass a very large number | A limit |
| JS-BIN-04 | Byte order not named or mixed: DataView reads big endian, typed arrays use the computer's order (CWE-198) | Compare with a known message | The third argument, or readUInt16BE and LE as the protocol says |
| JS-BIN-05 | Buffer turned into text in parts, or with the wrong encoding (CWE-176) | Cut a character with two bytes in the middle | StringDecoder, or join first |
| JS-BIN-06 | Value above the range stored in a typed array is cut off without an error (CWE-197) | Store 300 in a Uint8Array | Check the range, or Uint8ClampedArray |
| JS-BIN-07 | subarray, slice of a Buffer or buffer.buffer shares the memory (CWE-471) | Change one and look at the other | Buffer.from(copy), or slice of a typed array |
| JS-BIN-08 | Bytes put together with + or \| without parentheses or without >>> 0 (CWE-805) | Use bytes above 127 | readUInt32BE, or >>> 0 |

## Promises and async order

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-PRM-01 | Promise without await, catch or return; its error ends the program or is lost (CWE-391) | Make it fail | await in try, or .catch |
| JS-PRM-02 | async result used as a value: a promise is always true (CWE-252) | Make it resolve to false | await |
| JS-PRM-03 | async function given to something that ignores its promise (event, timer, Express 4 route) (CWE-248) | Let it throw | try and catch inside, or a wrapper |
| JS-PRM-04 | Shared value read, then await, then written; another run comes in between (CWE-362) | Start two at the same time | One statement, a queue or a lock |
| JS-PRM-05 | Wait without a time limit (CWE-1088) | Let the other side never answer | AbortSignal.timeout, or Promise.race with a cleanup |
| JS-PRM-06 | return await missing in try, so catch and finally do not see the error (CWE-705) | Let it fail | return await |
| JS-PRM-07 | Promise that never ends: resolve or reject is missing on a path (CWE-833) | Take the path with a time limit | Resolve or reject on every path |
| JS-PRM-08 | async function inside new Promise; errors in it are lost (CWE-755) | Throw inside | No new Promise around async |
| JS-PRM-09 | Error swallowed by an empty catch or .catch(() => {}) (CWE-390) | Make it fail and look for a trace | Handle, log or pass on |
| JS-PRM-10 | Promise.all stops at the first error while the others go on (CWE-755) | Let one fail and look at the others | Promise.allSettled, or an abort signal |
| JS-PRM-11 | Unlimited work at the same time: Promise.all over a list from outside (CWE-770) | Pass 10,000 entries | A limit of how many run at once |
| JS-PRM-12 | then() without return; the chain goes on before the work is done (CWE-696) | Delay the inner step | return |
| JS-PRM-13 | Callback and promise mixed: called twice, or both error and result (CWE-691) | Make the callback itself throw | One style, and one call |
| JS-PRM-14 | Callback error (err) not looked at (CWE-703) | Make it fail | if (err) return |
| JS-PRM-15 | Repeated without a limit or a pause after an error (CWE-834) | Let it always fail and count | A limit, and longer pauses |
| JS-PRM-16 | Goes on after next(err), callback(err), res.send or reject, because return is missing (CWE-691) | Take the error path and count the answers | return |

## Events, timers and streams

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-EVT-01 | Emitter, stream, socket or child without an error listener; an error ends the program (CWE-248) | Emit an error | on('error', ...) |
| JS-EVT-02 | Listener or timer added again and again and never removed (CWE-401) | Run it 1,000 times and count the listeners | removeListener, once, or an AbortSignal |
| JS-EVT-03 | Backpressure ignored: write() returns false and nobody waits (CWE-770) | Write 100 MB to a slow reader and watch the memory | pipeline, or wait for drain |
| JS-EVT-04 | pipe() does not pass errors on and leaves the other side open (CWE-755) | Break the source | stream.pipeline |
| JS-EVT-05 | Every data event taken as one whole message; TCP and serial cut and join them (CWE-130) | Send a message in two parts, and two in one | Collect by length or end mark |
| JS-EVT-06 | Received data collected without a limit (CWE-770) | Send without an end | A limit, then close |
| JS-EVT-07 | setInterval starts the next round while the last one still runs (CWE-662) | Make a round take longer than the time | setTimeout after the work, or a flag |
| JS-EVT-08 | Work that must be finished before exit cut off by process.exit (CWE-820) | Write a lot, then exit | process.exitCode, and wait for finish |
| JS-EVT-09 | process.nextTick or a chain of promises starves input and timers (CWE-835) | Run it with a timer beside it | setImmediate |
| JS-EVT-10 | No orderly stop on SIGTERM or SIGINT: connections and outputs stay as they are (CWE-460) | Send SIGTERM to a copy | Close in order, safe state first |

## Errors

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-ERR-01 | Error can leave a server, handler or start-up without being caught (CWE-248) | Take the path that throws | Catch at the border |
| JS-ERR-02 | uncaughtException or unhandledRejection caught, and the program goes on (CWE-460) | Inspection. Read the handler | Log, safe state, end, restart |
| JS-ERR-03 | Something other than an Error thrown or rejected; no stack (CWE-397) | Inspection. Read the line | new Error |
| JS-ERR-04 | return, throw or break in finally hides the error (CWE-584) | Make the try fail | Move it out of finally |
| JS-ERR-05 | Error text compared to decide what happened (CWE-755) | Change the language or version | error.code or a class |
| JS-ERR-06 | Error in a check of rights or signature leads to yes (CWE-636) | Make the check itself fail | No in catch |
| JS-ERR-07 | Original error lost when a new one is thrown (CWE-755) | Look for the first cause in the log | { cause: err } |
| JS-ERR-08 | Work half done when an error comes: opened, locked or started, and not undone (CWE-460) | Throw in the middle | finally, or using |
| JS-ERR-09 | HTTP status not looked at: fetch does not fail for 404 or 500 (CWE-703) | Answer with 500 | if (!res.ok) |

## Memory, connections and a blocked program

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-RES-01 | File, connection or handle not closed on every path (CWE-772) | Repeat it 10,000 times, or make it fail | finally, using or pipeline |
| JS-RES-02 | Synchronous function in a request or message handler stops everything else (readFileSync, pbkdf2Sync, execSync) (CWE-400) | Send two requests and time the second | The asynchronous form |
| JS-RES-03 | Work that grows much faster than the input from outside: nested loops, big JSON, big sort (CWE-407) | Double the input and compare the time | A limit, or a worker |
| JS-RES-04 | Map, list or object used as a cache grows without a limit (CWE-401) | Pass 100,000 different keys | A maximum size and age, or WeakMap |
| JS-RES-05 | Loop that waits for something that can only happen after the loop (CWE-835) | Run it with a time limit | await, or an event |
| JS-RES-06 | Function calls itself without an end, or as deep as the input says (CWE-674) | Pass 20,000 levels | A limit, or a loop |
| JS-RES-07 | Database client taken from the pool and not given back on every path (CWE-404) | Make the query fail more often than the pool is large | release in finally |
| JS-RES-08 | Lock or flag not cleared when an error comes (CWE-833) | Throw while it is set | finally |
| JS-RES-09 | Number of rounds or repeat() count comes from outside without a limit (CWE-400) | Pass a huge number | A limit |

## TypeScript types and settings

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-TSC-01 | Outside data given a type with as or &lt;T>, and nothing checks it (CWE-704) | Send another shape | A check at run time (schema) |
| JS-TSC-02 | any or ts-ignore switches the type check off at a border (CWE-1287) | Inspection. Read what comes in | unknown, and a check |
| JS-TSC-03 | ! says "never missing" about a value that can be missing (CWE-476) | Make it missing | A check |
| JS-TSC-04 | Double cast through unknown or any to an unrelated type (CWE-843) | Use a field of the new type | A conversion |
| JS-TSC-05 | Type guard says yes without checking everything it promises (CWE-697) | Pass an object with one field missing | Check every field, or a schema |
| JS-TSC-06 | switch over a fixed list of values misses one, and there is no default (CWE-478) | Pass the missing one | default with never |
| JS-TSC-07 | Numeric enum accepts every number, also from outside (CWE-704) | Pass 99 | Check with the values, or text enums |
| JS-TSC-08 | Compiler setting strict or strictNullChecks is off (CWE-1287) | Inspection. Read tsconfig.json | "strict": true |
| JS-TSC-09 | Build goes on with type errors (noEmitOnError off, transpile only, ignoreBuildErrors) (CWE-710) | Inspection. Read the settings | A type check in the build |
| JS-TSC-10 | private and readonly are only checked by the compiler; the value can be read and changed at run time (CWE-668) | Read it from JavaScript | #name, or Object.freeze |

## Code made from text

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-COD-01 | Outside text run as code: eval, new Function, setTimeout with text (CWE-95) | Input that creates a marker file | A parser or a fixed list |
| JS-COD-02 | vm module or vm2 used as a sandbox for outside code; it is none (CWE-95) | Leave the sandbox on a copy with a harmless marker | A separate process or container without rights |
| JS-COD-03 | Template made from outside text (Handlebars, EJS, Pug, Nunjucks, Lodash) (CWE-1336) | A template that calculates 7 * 7 | A fixed template, outside text as data |
| JS-COD-04 | require or import of a name from outside (CWE-98) | A name that points to a marker module | A fixed list |
| JS-COD-05 | Function chosen by a name from outside: obj[name](...) (CWE-470) | Pass constructor | A Map of allowed names |
| JS-COD-06 | Whole request object given to res.render as options (CWE-1336) | Send the settings of the template engine as fields | Only the fields the page needs |
| JS-COD-07 | Expression from outside given to an evaluator (jsonata, expr-eval, mathjs, angular-expressions, jsonpath) (CWE-95) | An expression that reaches constructor | A limited grammar without functions |
| JS-COD-08 | Code loaded from the network and run (CWE-94) | Inspection. Read where it comes from | Bring it along with the build |

## Commands and programs

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-CMD-01 | Outside text in a command for a shell (exec, execSync, shell: true) (CWE-78) | Input with a separator that creates a marker file | execFile or spawn with a list, no shell |
| JS-CMD-02 | Outside text as an argument that a program can take as an option (CWE-88) | Pass --version | -- before it, and a check |
| JS-CMD-03 | Program started by a name only or a relative path (CWE-426) | Put a marker first in PATH | Full path |
| JS-CMD-04 | Batch file started on Windows, which always uses a shell (.bat, .cmd, npm) (CWE-78) | Pass a quote and & on Windows | No outside text, or the program itself |
| JS-CMD-05 | Password as an argument of a command (CWE-214) | Inspection. Read the line | Standard input, or a file with rights |
| JS-CMD-06 | Exit code or error of a started program not looked at (CWE-252) | Let it end with 1 | Check code and error |
| JS-CMD-07 | Whole environment, with its secrets, given to a started program with outside influence (CWE-426) | Print the environment in a marker program | Only the variables it needs |

## Prototype pollution

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-PRO-01 | Key from outside used to write into an object, also through __proto__ (CWE-1321) | Key __proto__, then look at a new {} | Map, Object.create(null), or refuse three names |
| JS-PRO-02 | Own merge, extend or clone function follows every key (CWE-1321) | JSON with __proto__ | Skip __proto__, constructor and prototype |
| JS-PRO-03 | Function that sets a value by a path such as a.b.c from outside (CWE-1321) | Path __proto__.x | Refuse the three names at every step |
| JS-PRO-04 | Outside object given to a library merge (lodash merge, jQuery extend true, deepmerge) (CWE-1321) | JSON with __proto__ | A version with the fix, and a schema first |
| JS-PRO-05 | Setting read from an options object without a default, so a polluted prototype decides (CWE-1321) | Set Object.prototype.x on a copy | Object.hasOwn, or a null prototype |

## SQL and NoSQL databases

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-SQL-01 | SQL built with + or a template text (CWE-89) | Input with a quote, on a temporary database | Placeholders and values |
| JS-SQL-02 | Outside object given to a NoSQL query as a value ({"$gt": ""}) (CWE-943) | Send {"$ne": null} | String(), or a schema |
| JS-SQL-03 | $where, mapReduce or $function with outside text (CWE-943) | Text that waits | Normal operators |
| JS-SQL-04 | Raw query of an ORM with outside text (sequelize.literal, knex.raw, $queryRawUnsafe, createQueryBuilder) (CWE-89) | Input with a quote | The form with values |
| JS-SQL-05 | Table, column or sort order from outside (CWE-89) | Pass a name with a space | A fixed list |
| JS-SQL-06 | Whole outside object given to mysql as a value; it becomes column = value (CWE-89) | Send password[password]=1 | stringifyObjects, or text only |
| JS-SQL-07 | Transaction not ended when an error comes (CWE-460) | Fail between begin and commit | rollback in catch, release in finally |
| JS-SQL-08 | Outside text in a query of another store (Redis eval, Elasticsearch query_string, Influx, Cypher) (CWE-943) | Text with the special characters | Parameters |

## File paths, archives and uploads

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-FIL-01 | Path from outside, so ../ leaves the folder (CWE-22) | ../ in every form, also ..\\ on Windows | resolve, then compare with the folder and a separator |
| JS-FIL-02 | Check of a path with startsWith without a separator, or before resolve (CWE-22) | Folder name with something behind it: /data-secret | path.relative, or the folder with a separator |
| JS-FIL-03 | Archive entry written where its name says (zip slip) (CWE-22) | An archive with ../ | Check every name after resolve |
| JS-FIL-04 | Archive or compressed body without a limit of its real size (CWE-409) | A small file that grows to 1 GB | maxOutputLength, or count while reading |
| JS-FIL-05 | Upload stored with the name or type the sender gives (CWE-434) | Send x.html and ../x | A name of your own, a list of types, outside the web folder |
| JS-FIL-06 | File checked first (exists, stat) and used after that (CWE-367) | Swap the file in between | Open it, and handle the error |
| JS-FIL-07 | File or folder with rights for everybody (0o777, 0o666) (CWE-732) | Inspection. Read the mode | 0o600 or 0o700 |
| JS-FIL-08 | Name in the temp folder that can be guessed (CWE-377) | Put a link there first | fs.mkdtemp |
| JS-FIL-09 | sendFile, download or static with a path from outside or the whole project folder (CWE-73) | Ask for /package.json and /.env | root, and a folder with only public files |
| JS-FIL-10 | Link followed out of the folder (CWE-59) | Put a link into the folder | realpath, then compare |
| JS-FIL-11 | File overwritten in place; a stop in between leaves half a file (CWE-459) | End the program while it writes | Write a new file, sync, rename |

## Outgoing requests, sockets and limits

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-NET-01 | Address from outside is called by the server (SSRF) (CWE-918) | A listener of your own on 127.0.0.1 | A fixed list of hosts, and check after the lookup |
| JS-NET-02 | Check of an inside address that can be passed by (127.1, ::ffff:, redirect, DNS that changes) (CWE-918) | Each form, with a listener of your own | Check the address of the connection itself |
| JS-NET-03 | Request or socket without a time limit (CWE-1088) | A server that never answers | timeout, AbortSignal |
| JS-NET-04 | Server listens on every interface, or no host is named (CWE-1327) | Inspection. Read listen() | The interface that needs it |
| JS-NET-05 | Body, message or upload without a size limit (CWE-770) | Send 1 GB | limit, maxPayload, maxFileSize |
| JS-NET-06 | Protection of the server against slow or endless requests switched off (headersTimeout, requestTimeout 0) (CWE-400) | Inspection. Read the setting | The default values |
| JS-NET-07 | Clear text address: http, ws, ftp, telnet, mqtt (CWE-319) | Inspection. Read the address | The protected form, or a conduit |
| JS-NET-08 | insecureHTTPParser, or a proxy that builds requests from outside text (CWE-444) | Inspection. Read the setting | The strict parser |
| JS-NET-09 | Proxy forwards everything it is asked for (CWE-441) | Ask for another host | A fixed target |
| JS-NET-10 | Sender address, Host or X-Forwarded-For believed (trust proxy true) (CWE-350) | Send the header yourself | The number of real proxies |
| JS-NET-11 | No limit how often a login or an expensive address may be called (CWE-770) | Call it 1,000 times | A rate limit |

## Parsers and stored objects

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-PAR-01 | JSON.parse of outside text without catch (CWE-248) | Send { | try and catch, then a schema |
| JS-PAR-02 | Parsed outside data used without checking its shape (CWE-20) | Send another shape | A schema with limits |
| JS-PAR-03 | Stored object that can run code when it is read (node-serialize, funcster, serialize-to-js, js-yaml 3 load, v8.deserialize) (CWE-502) | A stored object with a marker function | JSON and a schema |
| JS-PAR-04 | XML with outside entities (libxmljs noent, xmldom, xml2json) (CWE-611) | An entity that names a marker file | noent false, or a parser without entities |
| JS-PAR-05 | XML or YAML that grows when it is read (entities, aliases) (CWE-776) | A small file with nine levels | Limits, or no aliases |
| JS-PAR-06 | Schema lets unknown or wrong fields pass (no additionalProperties false, passthrough, stripUnknown, allErrors) (CWE-1287) | Send one more field, and 10,000 errors | Refuse unknown fields |
| JS-PAR-07 | Same field several times, or name[]; the value becomes a list (CWE-235) | Send a=1&a=2 | One value, or hpp |

## Other places where text becomes an instruction

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-INJ-01 | Outside text in a header, cookie or redirect (CWE-113) | %0d%0a and //evil.example | Check it, or a fixed list |
| JS-INJ-02 | Redirect to an address from outside (CWE-601) | //evil.example and /\\evil.example | Only paths of your own, checked with new URL |
| JS-INJ-03 | Outside text written to a log can forge lines (CWE-117) | Text with a line end | JSON logs, or replace line ends |
| JS-INJ-04 | Outside text in an LDAP filter (CWE-90) | Pass *)(uid=* | Escape it (ldap-escape) |
| JS-INJ-05 | Outside text in an XPath or XQuery (CWE-643) | Pass ' or '1'='1 | Variables |
| JS-INJ-06 | Outside text in a CSV or spreadsheet begins with = + - @ (CWE-1236) | Pass =1+1 and open it | A ' in front |
| JS-INJ-07 | Outside text in mail headers or a mail address (CWE-93) | A line end and Bcc: | A mail library, and a check of the address |
| JS-INJ-08 | Outside text joined into JSON, XML, an address or a protocol message (CWE-74) | A quote, & or &lt; | JSON.stringify, encodeURIComponent, a builder |
| JS-INJ-09 | Outside text put into the instructions of an AI model (CWE-1427) | Text that asks for something else | Keep it apart as data, and check what the answer may do |

## Script injection in pages

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-DOM-01 | Outside text put into the page as HTML (innerHTML, outerHTML, insertAdjacentHTML, document.write, jQuery html) (CWE-79) | &lt;img src=x onerror=...> with a harmless marker | textContent, or DOMPurify |
| JS-DOM-02 | Outside text in an answer of the server as HTML (CWE-79) | The same marker | Escape it, or a template that escapes |
| JS-DOM-03 | dangerouslySetInnerHTML, v-html, bypassSecurityTrust, {@html} with data from outside (CWE-79) | The same marker | Text, or DOMPurify |
| JS-DOM-04 | Address from outside used as href, src or location (javascript:) (CWE-79) | javascript: with a marker | Allow https only |
| JS-DOM-05 | Template engine told not to escape (&lt;%-, !=, &#123;&#123;{, \| safe, noEscape) (CWE-79) | The same marker | The form that escapes |
| JS-DOM-06 | Script or style tag, or event attribute, made with outside text (CWE-79) | A marker | Set the property, fixed names |
| JS-DOM-07 | Data written into a script block without escaping &lt;/script> (CWE-79) | Data with &lt;/script> | serialize-javascript, or a JSON block with escaping |
| JS-DOM-08 | Names from the page (id, name) override variables: window.x \|\| default (CWE-1321) | An element with that id | A variable of your own |
| JS-DOM-09 | Own clean function for HTML with replace (CWE-116) | &lt;&lt;script> and an attribute | DOMPurify |
| JS-DOM-10 | Outside values in setAttribute with a name from outside, or in style (CWE-79) | The name onload | A list of names |

## Browser functions and page settings

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-BRW-01 | message event used without checking who sent it (CWE-346) | Send one from another window | event.origin against a list |
| JS-BRW-02 | postMessage to '*' with data (CWE-359) | Receive it in another window | The exact origin |
| JS-BRW-03 | Token or password in localStorage or sessionStorage (CWE-922) | Inspection. Read the line | A cookie with HttpOnly |
| JS-BRW-04 | New window can change this page (target=_blank with opener) (CWE-1022) | Inspection. Read the link | rel="noopener" |
| JS-BRW-05 | Script from another server without integrity (CWE-829) | Inspection. Read the tag | integrity and crossorigin, or your own copy |
| JS-BRW-06 | Content security policy missing or with unsafe-inline, unsafe-eval or * (CWE-693) | Inspection. Read the header | Nonces, and a list of sources |
| JS-BRW-07 | WebSocket server accepts connections from every page (CWE-1385) | Connect with a wrong Origin | Check Origin, and a login |
| JS-BRW-08 | Service worker or cache keeps private answers (CWE-200) | Log out and load the page offline | Only public files |
| JS-BRW-09 | Secret in a file that goes to the browser (NEXT_PUBLIC_, VITE_, REACT_APP_) (CWE-312) | Inspection. Read the name | Keep it on the server |
| JS-BRW-10 | Sandbox of an iframe useless (allow-scripts with allow-same-origin), or frames allowed from everywhere (CWE-1021) | Inspection. Read the tag | One of the two |
| JS-BRW-11 | Decision about rights made only in the page (CWE-602) | Call the address without the page | The same check on the server |

## Logins, sessions and rights

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-ACC-01 | Address that changes something has no check of login or rights (CWE-862) | Call it without a login | The check before the handler |
| JS-ACC-02 | Built-in account or password in the code (CWE-798) | Inspection. Read the comparison | Remove it |
| JS-ACC-03 | JWT read without checking it: decode instead of verify, or algorithm none (CWE-347) | A token with a changed name | verify with a fixed algorithm |
| JS-ACC-04 | JWT verified without a list of algorithms, or without issuer and audience (CWE-347) | A token with another algorithm | algorithms, issuer, audience |
| JS-ACC-05 | Token without an end, or ignoreExpiration (CWE-613) | Inspection. Read the options | expiresIn |
| JS-ACC-06 | Cookie without HttpOnly, Secure or SameSite (CWE-1004) | Inspection. Read the options | All three |
| JS-ACC-07 | Session ID not changed at login (CWE-384) | Compare the ID before and after | req.session.regenerate |
| JS-ACC-08 | Change by a cookie login without protection against foreign pages (CSRF) (CWE-352) | Send the form from another origin | SameSite and a token |
| JS-ACC-09 | CORS allows every origin, or repeats it, with credentials (CWE-942) | Send Origin: https://evil.example | A list |
| JS-ACC-10 | Record read or changed by an ID from outside without checking whose it is (CWE-639) | Use the ID of another user | The owner in the query |
| JS-ACC-11 | Password stored in clear or with a fast hash, or too few rounds (CWE-916) | Inspection. Read the call | argon2, scrypt or bcrypt with 12 or more |
| JS-ACC-12 | Secret compared with === (CWE-208) | Compare the time of early and late differences | crypto.timingSafeEqual |
| JS-ACC-13 | Result of an asynchronous check of rights not awaited, so it is always true (CWE-287) | Let the check say no | await |
| JS-ACC-14 | Order of middleware lets an address pass before the check (CWE-863) | Call it without a login | The check first |
| JS-ACC-15 | Session store in memory, or a session secret that is short or fixed (CWE-307) | Inspection. Read the options | A real store, and a long random secret |

## Server and page frameworks

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-FRM-01 | Express without helmet, and with x-powered-by (CWE-1188) | Inspection. Read the start-up | helmet(), disable x-powered-by |
| JS-FRM-02 | Error handler with fewer than four parameters is a normal route; errors show the stack (CWE-400) | Let a route throw | (err, req, res, next) |
| JS-FRM-03 | Body bound to a model or DTO without a whitelist (NestJS ValidationPipe, Mongoose, Sequelize) (CWE-915) | Send one more field | whitelist and forbidNonWhitelisted |
| JS-FRM-04 | GraphQL without a limit of depth or cost, or with introspection and playground open (CWE-770) | Inspection. Read the options | Limits; off in production |
| JS-FRM-05 | Socket.IO or WebSocket events taken without a login (CWE-306) | Send the event without a login | A check at connection and for every event |
| JS-FRM-06 | Server action, API route or loader of Next.js, Remix or SvelteKit without its own check of rights (CWE-862) | Call it directly | The check inside the function |
| JS-FRM-07 | React effect without a cleanup, or with a missing dependency; old values and double work (CWE-672) | Unmount while it runs | Cleanup, and the full list |
| JS-FRM-08 | State changed in place (React, Redux, Vue readonly); the page does not follow (CWE-471) | Change it and look at the page | A new object |
| JS-FRM-09 | Subscription in Angular or RxJS never ended (CWE-401) | Open and close the page 100 times | takeUntilDestroyed, async pipe |
| JS-FRM-10 | Development mode or debug middleware in production (errorhandler, morgan dev, NODE_ENV development) (CWE-1188) | Inspection. Read the start-up | NODE_ENV=production |
| JS-FRM-11 | Private answer kept by a cache (CDN, ISR, Cache-Control public) (CWE-524) | Ask as another user | private, no-store |

## TLS and certificates

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-TLS-01 | Certificate check off (rejectUnauthorized false, NODE_TLS_REJECT_UNAUTHORIZED 0, strictSSL) (CWE-295) | Inspection. Confirm with a self-signed server | The right CA in ca |
| JS-TLS-02 | Host name not checked (checkServerIdentity returns nothing) (CWE-297) | Inspection. Confirm with a certificate of another name | The default check |
| JS-TLS-03 | Old protocol version or weak ciphers allowed (CWE-327) | Inspection. Read the options | TLSv1.2 or newer |
| JS-TLS-04 | Client certificate asked for and not refused when it is wrong (CWE-295) | Connect without one | rejectUnauthorized true, and authorized |
| JS-TLS-05 | STARTTLS or TLS only "if possible" (mail, database, LDAP) (CWE-319) | Inspection. Read the options | requireTLS, sslmode verify-full |

## Cryptography

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-CRY-01 | Secret, token or ID made with Math.random or the time (CWE-338) | Collect some and predict the next | crypto.randomBytes, randomUUID |
| JS-CRY-02 | Weak algorithm or mode (md5, sha1, des, rc4, ecb) (CWE-327) | Inspection. Read the name | SHA-256, AES-256-GCM |
| JS-CRY-03 | IV or salt fixed, zero or used again (CWE-329) | Encrypt twice and compare | New random bytes every time |
| JS-CRY-04 | Key or IV written in the source (CWE-321) | Inspection. Read the line | Protected storage |
| JS-CRY-05 | createCipher without IV, or CryptoJS with a password text (CWE-477) | Inspection. Read the call | createCipheriv and scrypt |
| JS-CRY-06 | Encrypted without a check that it is unchanged, or the GCM tag not checked (CWE-353) | Change one byte | GCM with setAuthTag and authTagLength |
| JS-CRY-07 | Key too short, or RSA with old padding (CWE-326) | Inspection. Read the numbers | RSA 3072, OAEP, P-256 |
| JS-CRY-08 | Signature or webhook not checked, or checked over other bytes than were received (CWE-347) | Change one byte of the body | HMAC over the raw body, compared in constant time |
| JS-CRY-09 | Random number cut with %, so some values come more often, or too short (CWE-331) | Count 100,000 values | crypto.randomInt |

## Secrets

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-SEC-01 | Password, key or token written in the source or a setting (CWE-798) | Inspection. Read the line | Replace the secret, then load it from protected storage |
| JS-SEC-02 | Default for a missing secret in the code (process.env.X \|\| 'secret') (CWE-526) | Inspection. Read the line | Stop when it is missing |
| JS-SEC-03 | .env, key file or .npmrc with a token in the project or in the package (CWE-538) | Inspection. Read the file | Take it out, replace the secret |
| JS-SEC-04 | Password in an address: user:password@host (CWE-522) | Inspection. Read the address | Separate, from protected storage |

## Logging, disclosure and debug code

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-LOG-01 | Password, token or whole request written to a log (CWE-532) | Inspection. Read the line | Leave it out, or a redact list |
| JS-LOG-02 | Error with stack or inside details sent to the caller (CWE-209) | Make it fail and read the answer | A number for the log, a general text for the caller |
| JS-LOG-03 | debugger, test address or back door left in (CWE-489) | Inspection. Read the line | Remove it |
| JS-LOG-04 | Refused login or right, or a write to equipment, leaves no trace (CWE-778) | Inspection. Read the path | Who, what, when, where |
| JS-LOG-05 | console.log in the product as the only log (CWE-1295) | Inspection. Read the line | A logger with levels |

## Node-RED

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-RED-01 | Node-RED editor and admin API without a login (adminAuth missing) (CWE-306) | Inspection. Read settings.js, then open the editor on a copy | adminAuth, TLS, and only the network that needs it |
| JS-RED-02 | http in nodes, dashboard or static files without a login (httpNodeAuth) (CWE-306) | Inspection. Read settings.js | httpNodeAuth, or a login in front |
| JS-RED-03 | Credentials not encrypted, or with a key in the project (credentialSecret false or fixed) (CWE-321) | Inspection. Read settings.js | A secret from the environment |
| JS-RED-04 | exec node takes msg.payload as part of the command (CWE-78) | A payload with a separator and a marker | No appended payload, or a fixed list |
| JS-RED-05 | Function nodes may load modules or reach the system (functionExternalModules, functionGlobalContext with fs, child_process, process) (CWE-94) | Inspection. Read settings.js | Only what a flow needs |
| JS-RED-06 | template node with &#123;&#123;{ }}} or an html answer made from the payload (CWE-1336) | A payload with a harmless tag | &#123;&#123; }} |
| JS-RED-07 | File, request or SQL node gets its path, address or query from msg (CWE-668) | ../, an inside address, a quote | Set it in the node, or a list |
| JS-RED-08 | Function node changes msg after node.send, or sends the same object twice (CWE-367) | Two outputs, change one | RED.util.cloneMessage |
| JS-RED-09 | flow or global context read and written by several messages at once (CWE-362) | Two messages at the same time | One node that owns it, or a lock |
| JS-RED-10 | Function node without node.done or node.error; a failed message disappears (CWE-460) | Make it fail and look for a catch node | node.error(err, msg), and a catch node |
| JS-RED-11 | inject node runs at start and writes to equipment (CWE-1188) | Inspection. Read the flow | A person starts it, or a check of the state first |
| JS-RED-12 | Users may install nodes (palette, externalModules), or nodes come without a fixed version (CWE-829) | Inspection. Read settings.js and package.json | A list, or off |
| JS-RED-13 | MQTT broker, OPC UA or HTTP node without TLS or login (CWE-319) | Inspection. Read the flow | TLS and an account |
| JS-RED-14 | Function node without a time limit, and an endless loop stops all flows (CWE-400) | Inspection. Read functionTimeout | functionTimeout |

## Web HMI and SCADA pages

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-HMI-01 | Tag or setpoint written from a page or address without checking rights on the server (CWE-862) | Write as a user who may only look | A check on the server for every write |
| JS-HMI-02 | Command to equipment sent with one click, without asking (CWE-356) | Click once | Two steps: select, then operate |
| JS-HMI-03 | Setpoint from an input field written without a range or unit (CWE-20) | Pass letters, a negative and a huge number | Limits in page, server and controller |
| JS-HMI-04 | Value shown without its quality or age; an old value looks new (CWE-754) | Cut the connection and look at the page | Show bad, old and missing in another way |
| JS-HMI-05 | Lost connection not shown, or writes repeated after it comes back (CWE-755) | Cut and restore the connection | Show it, and ask again before writing |
| JS-HMI-06 | Tag value, alarm text or name from a device put into the page as HTML (CWE-79) | A tag with a harmless tag in its text | textContent |
| JS-HMI-07 | Script or expression in a screen or widget taken from tags, files or users (CWE-94) | An expression that sets a marker | A fixed list of functions |
| JS-HMI-08 | Custom web control or widget loads from the internet, or talks to everybody (CWE-306) | Inspection. Read the addresses | Files from your own server |
| JS-HMI-09 | Several fast writes arrive in another order than they were made (CWE-662) | Delay the first answer | Wait for each, or a number |
| JS-HMI-10 | Unit or factor applied twice, not at all, or only on one side (CWE-682) | Compare the page with a known raw value | One place that scales |
| JS-HMI-11 | WinCC Unified tag read or written without looking at its quality or error (CWE-754) | Read a tag that does not exist | Check QualityCode and LastError |
| JS-HMI-12 | Screen script asks for tags one by one in a short cycle (CWE-400) | Count the requests in one minute | TagSet, a subscription, a longer cycle |
| JS-HMI-13 | Alarm acknowledged, hidden or switched off by script without a person (CWE-778) | Inspection. Read the script | The operator does it, with a name and reason |

## Industrial and IoT protocols

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-PRT-01 | OPC UA with security None, or anonymous (CWE-306) | Inspection. Read the options | SignAndEncrypt, and an account |
| JS-PRT-02 | OPC UA accepts every certificate (automaticallyAcceptUnknownCertificate) (CWE-295) | Inspection. Read the option | A trust list |
| JS-PRT-03 | MQTT without login or TLS, or with rejectUnauthorized false (CWE-306) | Inspection. Read the options | mqtts, an account, the right CA |
| JS-PRT-04 | MQTT message, topic or retained command used without a check (CWE-20) | An old retained command, and another shape | Check topic, shape, age and sender |
| JS-PRT-05 | Modbus address, count or value from outside without a range (CWE-20) | Address 65536, count 126, value -1 | The limits of the device |
| JS-PRT-06 | Modbus register joined in the wrong word order, or signed read as unsigned (CWE-682) | Compare with a known value | The order in the manual, readInt16BE |
| JS-PRT-07 | Answer of a device used without checking error, length or status (CWE-754) | Answer with an exception, and too short | Check before use |
| JS-PRT-08 | Several requests at once on one serial line or a device with one connection (CWE-662) | Two at the same time | A queue |
| JS-PRT-09 | Own server or gateway passes writes to a device without a login (CWE-306) | Write without a login on a copy | A login and a list of allowed addresses |
| JS-PRT-10 | No reconnect, or reconnect without a pause (CWE-755) | Cut the connection for a minute | Reconnect with growing pauses |
| JS-PRT-11 | Default account, community or key of a device or protocol (public, private, admin) (CWE-1188) | Inspection. Read the value | An account of your own |
| JS-PRT-12 | Command message without age or number, so it can be played again (CWE-294) | Send a recorded one again, on a copy | A time or number, signed |

## Functional safety and control behavior

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-SAF-01 | Output stays on when an error, a timeout or a stop comes (CWE-636) | Throw between on and off | Safe state in finally, and a watchdog in the device |
| JS-SAF-02 | Missing, bad or old value replaced by 0 or the last one, and control goes on (CWE-754) | Remove the value | Treat it as bad, go to the safe state |
| JS-SAF-03 | Value written to equipment without limits (CWE-20) | Pass values outside of the range | Limits here and in the controller |
| JS-SAF-04 | Write to a safety system, bypass, inhibit or force from JavaScript (CWE-693) | Inspection. Read the address and name | Take it out. Only the functional safety person can decide otherwise, in writing, with an end date |
| JS-SAF-05 | Control loop or time-critical action with setInterval or setTimeout (CWE-1339) | Block the program for a second and measure | A controller or a real-time system |
| JS-SAF-06 | Limit or alarm compared the wrong way, or NaN passes: !(x > max) and x > max differ (CWE-1025) | Pass NaN, undefined and the limit itself | Number.isFinite first, then both limits |
| JS-SAF-07 | Command and check of the feedback not tied together (CWE-662) | Let the equipment not follow | Wait for the feedback with a time limit, then alarm |
| JS-SAF-08 | Start or restart of the program starts equipment or resets a trip (CWE-1188) | Restart it on a copy | Come up in the safe state, a person starts it |
| JS-SAF-09 | Limits, delays or alarms can be changed over the network without a record (CWE-674) | Change one without a login on a copy | Rights, limits, a record, a second person |
| JS-SAF-10 | Answer of an AI model used to write to equipment without a person and without limits (CWE-1427) | Inspection. Read the path | A person approves, and fixed limits |

## Small engines inside devices

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-EMB-01 | Device runs scripts that everybody in the network can change (Shelly, Espruino, Tasmota style) (CWE-306) | Inspection. Read the settings, then try it on a spare | A login, and only the network that needs it |
| JS-EMB-02 | Memory or time of the small engine used up (big text, many timers, recursion) (CWE-400) | Run it for a day on a spare | Fixed sizes, few timers |
| JS-EMB-03 | Function the small engine does not have (ES5 or a part of it: no async, class, Map, regex parts) (CWE-440) | Inspection. Read which engine runs it | The functions in its manual |
| JS-EMB-04 | GPIO, relay or bus written in a callback without a safe state at the end (CWE-662) | Stop the script while it is on | Safe state at start, stop and error |
| JS-EMB-05 | Small engine with known weaknesses or without maintenance (Duktape, JerryScript, mJS, MuJS, IoT.js) (CWE-1104) | Inspection. Read the version | A maintained version, and test it with the C skill |
| JS-EMB-06 | Script loaded or updated over http without a signature (CWE-319) | Inspection. Read the address | https and a signature |

## Electron operator screens

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-ELE-01 | nodeIntegration on, contextIsolation or sandbox off, or webSecurity off (CWE-1188) | Inspection. Read webPreferences | The default values |
| JS-ELE-02 | ipcMain handler does what the page asks, without checking sender and values (CWE-749) | Send it from the page with other values | Check senderFrame, and a list |
| JS-ELE-03 | preload gives the page ipcRenderer, require or a general send function (CWE-749) | Inspection. Read exposeInMainWorld | One function for each job |
| JS-ELE-04 | shell.openExternal, loadURL or a new window with an address from outside (CWE-601) | file:// and an own scheme | https and a list; setWindowOpenHandler deny |
| JS-ELE-05 | Window loads http or a remote page (CWE-319) | Inspection. Read loadURL | Files that come with the program |
| JS-ELE-06 | Update without a signature, or over http (CWE-494) | Inspection. Read the updater | Signed, and https |
| JS-ELE-07 | Electron version without security fixes (CWE-1104) | Inspection. Read package.json | One of the supported versions |
| JS-ELE-08 | Fuses or settings left open: RunAsNode, NODE_OPTIONS, --inspect, no asar check (CWE-693) | Inspection. Read the build | @electron/fuses |

## Browser extensions

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-EXT-01 | Extension asks for all pages or more rights than it needs (CWE-250) | Inspection. Read manifest.json | activeTab, a list of hosts |
| JS-EXT-02 | Message from a page or another extension used without checking the sender (CWE-346) | Send one from a page | sender.id, sender.origin, a list |
| JS-EXT-03 | Data of the page put into the extension as HTML (CWE-79) | A page with a harmless tag | textContent |
| JS-EXT-04 | Manifest version 2, code from the internet, or unsafe-eval (CWE-477) | Inspection. Read manifest.json | Version 3, all code inside |

## JavaScript in phone apps

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-MOB-01 | WebView with JavaScript, files or a message bridge for every page (CWE-749) | Load another page | originWhitelist, a check of the message |
| JS-MOB-02 | Token in AsyncStorage or Preferences (CWE-922) | Inspection. Read the line | Keychain, Keystore, SecureStore |
| JS-MOB-03 | Deep link used without a check (CWE-939) | Open the link with other values | A list, and a login before a change |
| JS-MOB-04 | Code updated over the air without a signature (CWE-494) | Inspection. Read the settings | Code signing |

## Tool servers for AI agents

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-MCP-01 | Tool of an AI agent builds a command, path or query from its arguments (CWE-78) | An argument with a separator and a marker | execFile, a list, a schema with patterns |
| JS-MCP-02 | Tool server on the network without a login, or open to every page (DNS rebinding) (CWE-306) | Call it with a wrong Origin and Host | Local only, a login, a check of Origin and Host |
| JS-MCP-03 | Tool that writes, deletes or operates equipment without a person who approves (CWE-862) | Inspection. Read the tool | Approval by a named person, and a dry run |
| JS-MCP-04 | Arguments of a tool taken without a schema, or with any (CWE-20) | Pass another shape | A schema with limits, no extra fields |
| JS-MCP-05 | Text from outside given to the model as a tool result, description or instruction (CWE-1427) | Text that asks for another tool | Mark it as data, limit what follows |
| JS-MCP-06 | One server or transport object shared by several clients (CWE-488) | Two clients at once | One for each session |

## Cloud functions and other runtimes

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-CLD-01 | Cloud function open to everybody (authorizer NONE, AuthType NONE, invoker public) (CWE-306) | Inspection. Read the setting | A login |
| JS-CLD-02 | Role with * for actions or resources (CWE-250) | Inspection. Read the policy | Only what the function does |
| JS-CLD-03 | Data of one call kept in a variable outside of the handler (CWE-665) | Call it twice | Inside the handler |
| JS-CLD-04 | Handler ends before its work does, or mixes callback and async (CWE-691) | Look for the work after the answer | await all of it |
| JS-CLD-05 | Event handled twice, because the cloud repeats it (CWE-837) | Send the same event twice | An ID that is remembered |
| JS-CLD-06 | Deno or Bun with all rights (-A, --allow-all) (CWE-250) | Inspection. Read the start command | Only the rights it needs |

## Native add-ons and WebAssembly

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-NAT-01 | Native add-on (.node, node-gyp, ffi) loaded; memory errors there end or take over the program (CWE-1104) | Inspection. Read the call | Test it with the C and C++ skills |
| JS-NAT-02 | Outside value given to native code or WebAssembly without a check of size and type (CWE-20) | A longer and a negative value | Check before the call |
| JS-NAT-03 | Library or .node file loaded by a name or path from outside (CWE-426) | Put a marker library there | Full path, fixed name |
| JS-NAT-04 | WebAssembly loaded from outside, or with functions that reach files and commands (CWE-829) | Inspection. Read the imports | Bring it along, few imports |

## Packages

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-PKG-01 | Package with known vulnerabilities (CWE-1395) | Inspection. Read the list in the note | The version that has the fix |
| JS-PKG-02 | Package that is deprecated or that nobody maintains (CWE-1104) | Inspection. Read the note | The successor in the note |
| JS-PKG-03 | No lock file, or it does not fit package.json (CWE-1357) | Inspection. Read both | Commit it, npm ci |
| JS-PKG-04 | Package runs a script when it is installed (CWE-829) | Inspection. Read the script | allowScripts with a list, ignore-scripts |
| JS-PKG-05 | Package from git, a web address or http instead of the registry, without a fixed content (CWE-1357) | Inspection. Read the address | A version with integrity |
| JS-PKG-06 | Private name without a scope or registry; somebody else can publish it (CWE-427) | Inspection. Read .npmrc | A scope, and its registry |
| JS-PKG-07 | Version open to anything (*, latest, >=) (CWE-1357) | Inspection. Read package.json | A lock file and exact versions |
| JS-PKG-08 | Name that looks like a well-known package, or a known harmful version (CWE-506) | Inspection. Read the name | Remove it, look for what it did, replace secrets |
| JS-PKG-09 | Lock file entry without integrity, or from another server (CWE-345) | Inspection. Read the entry | Make the lock file again from the registry |
| JS-PKG-10 | Package would publish tests, keys or settings (no files list or .npmignore) (CWE-538) | Inspection. npm pack --dry-run | "files" |
| JS-PKG-11 | Long-lived npm token in the build, or publishing without provenance and a second person (CWE-1357) | Inspection. Read the build | Trusted publishing, and a release that a person approves |
| JS-PKG-12 | Package used and not listed, or listed under devDependencies (CWE-1104) | Inspection. Read the import | Add it |

## Builds, bundles and containers

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-BLD-01 | Source map in the product, so everybody can read the source (CWE-540) | Inspection. Read the build | Hidden maps, kept inside |
| JS-BLD-02 | Container runs Node.js as root, or on an image without fixes (CWE-250) | Inspection. Read the Dockerfile | USER node, a supported image |
| JS-BLD-03 | Secrets in the build: ARG, ENV, DefinePlugin or COPY . . with .env (CWE-538) | Inspection. Read the file | Secret mounts, .dockerignore |
| JS-BLD-04 | Build runs code that anybody can change: curl and pipe, npx without a version, actions without a fixed commit (CWE-829) | Inspection. Read the file | Fixed versions |
| JS-BLD-05 | Lint, type check or tests switched off or not run (CWE-1127) | Inspection. Read the scripts | Run them in the build |
| JS-BLD-06 | Bundled or minified file without its source or version (CWE-656) | Inspection. Read the file | Keep the source and how it was built |
| JS-BLD-07 | Old library inside a bundled or copied file (CWE-1395) | Inspection. Read the version in the file | A supported version |

## How the program is started

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-RUN-01 | Debugger open (--inspect, --inspect=0.0.0.0, NODE_OPTIONS) (CWE-489) | Inspection. Read the command | Remove it, or 127.0.0.1 for a test |
| JS-RUN-02 | Protection switched off at the start (--no-warnings, --insecure-http-parser, --tls-min-v1.0, --disable-proto off, --unhandled-rejections=none) (CWE-693) | Inspection. Read the command | Remove the option |
| JS-RUN-03 | Service runs as root or SYSTEM, or with sudo (CWE-250) | Inspection. Read the unit | An account of its own |
| JS-RUN-04 | Service without a restart, memory limit or watchdog (CWE-400) | Inspection. Read the unit | Restart, limits, and a safe start |
| JS-RUN-05 | Development server in production (nodemon, ts-node, vite, webpack-dev-server, next dev) (CWE-489) | Inspection. Read the start script | A build, and node |

## Legacy backlog: old versions, functions and libraries

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-OLD-01 | Node.js version without security fixes (CWE-1104) | Inspection. Read where it is named | A supported long-term version |
| JS-OLD-02 | Function of Node.js that is deprecated or gone (CWE-477) | Inspection. Read the call | The replacement in the note |
| JS-OLD-03 | Internet Explorer: attachEvent, ActiveXObject, document.all, conditional comments, VBScript, HTA (CWE-477) | Inspection. Read the call | Standard functions |
| JS-OLD-04 | Old browser library with known weaknesses (jQuery below 3.5, AngularJS, Bootstrap 3, Dojo, YUI, Prototype) (CWE-1395) | Inspection. Read the version | A supported version |
| JS-OLD-05 | Old language part: with, arguments.callee, __defineGetter__, String.prototype.substr, HTML functions of text (CWE-477) | Inspection. Read the line | The replacement in the note |
| JS-OLD-06 | Browser function that is gone: synchronous XMLHttpRequest, AppCache, WebSQL, document.domain, unload, Flash, NPAPI (CWE-477) | Inspection. Read the call | The replacement in the note |
| JS-OLD-07 | Runtime or framework without security fixes (Express 3, old Angular lines, Vue 2, Electron, Deno 1, Bower, io.js) (CWE-1104) | Inspection. Read the note | A supported version |
| JS-OLD-08 | JScript, Windows Script Host, ASP or Rhino script (CWE-477) | Inspection. Read the file | A supported runtime |
| JS-OLD-09 | TypeScript or build settings from an old version (target ES3, module AMD, namespaces, tslint) (CWE-477) | Inspection. Read the settings | Current settings |

## Quality and maintainability

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-QLT-01 | Function too complex to test completely (CWE-1121) | Inspection. Count the branches | Split it |
| JS-QLT-02 | File or function very long (CWE-1080) | Inspection. Count the lines | Split it |
| JS-QLT-03 | Code that never runs (CWE-561) | Inspection. Read what comes before | Remove it |
| JS-QLT-04 | Variable, import or parameter never used (CWE-563) | Inspection. Read the name | Use it, or remove it |
| JS-QLT-05 | = where === is meant (CWE-481) | Run it with both values | === |
| JS-QLT-06 | switch case runs on into the next one (CWE-484) | Pass that case | break, or a comment that says so |
| JS-QLT-07 | Line break after return, or a stray semicolon after if or for (CWE-483) | Run it | Put it on one line |
| JS-QLT-08 | Two branches or conditions are the same (CWE-1164) | Inspection. Compare them | Correct the second one |
| JS-QLT-09 | Loop that never ends (CWE-835) | Run it with a time limit | A way out |
| JS-QLT-10 | Statement that does nothing: a comparison or a name alone (CWE-1071) | Inspection. Read the line | Correct it |
| JS-QLT-11 | Lint switched off for a whole file, or without a reason (CWE-1127) | Inspection. Read the comment | One rule, one line, a reason |
| JS-QLT-12 | Same block copied several times (CWE-1041) | Inspection. Compare them | One function |
| JS-QLT-13 | Note in the code says something is missing or wrong (TODO, FIXME, HACK) about safety, security or errors (CWE-546) | Inspection. Read the note | Do it, or put it on the POA&M |

## Reported by a compiler or analyzer

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JS-ANA-01 | Reported by the compiler or an analyzer (CWE-710) | Read the note, then test the line | What the note says |
