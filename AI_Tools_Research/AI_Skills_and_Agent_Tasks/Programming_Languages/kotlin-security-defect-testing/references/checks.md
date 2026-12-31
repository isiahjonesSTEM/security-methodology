# Checks

The 436 checks the tools make by themselves. For each one: what is wrong, what to observe in a test, and in which direction to repair it. "Inspection" means the line, the build, the setting or the compiled file settles the question and no test is needed.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.

## Null and values from Java

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-NUL-01 | !! on a value that can be null: from a map, a search, a stored setting or another device; the app ends there (CWE-476) | Leave the value out | ?: with a safe way out, or requireNotNull with a text that names the value |
| KT-NUL-02 | Result of a Java function that can be null is used as if it were always there; Kotlin cannot see it (CWE-476) | Take the case in which Java gives null | Write the type with ?, and handle null |
| KT-NUL-03 | Value of a Java function is stored in a type without ?; it throws at once when Java gives null (CWE-476) | Take the case in which Java gives null | The type with ?, and a check |
| KT-NUL-04 | lateinit value is read on a way on which nobody has set it (CWE-908) | Call it before the start, or after a restart of the screen | A value from the constructor, or ::name.isInitialized |
| KT-NUL-05 | Cast with as to a type without ? of a value that can be null or another type; it throws (CWE-476) | Pass null and another type | as?, and handle null |
| KT-NUL-06 | A missing value becomes 0, false or an empty text with ?: or orEmpty, and is then used as a measurement, setpoint or permission (CWE-754) | Leave the value out and look at what is written | Stop, and say which value is missing |
| KT-NUL-07 | A command or a stored value is silently skipped with ?. when the object is missing; nobody learns that nothing was done (CWE-754) | Take away the connection and send the command | Report it when the object is null |
| KT-NUL-08 | Text of a value that can be null is shown or stored with toString() or a template; it becomes the word null (CWE-697) | Leave the value out | ?: with a text that says "no value" |
| KT-NUL-09 | Two reads of a changeable field: checked in the first, used in the second with !!; another thread sets it to null in between (CWE-476) | Set it to null between the two reads | val local = field, then check and use local |
| KT-NUL-10 | Value from a function of the platform that gives null without a sender or a service, such as an extra of an Intent or a system service, is used with !! (CWE-476) | Start it without the extra | Check, answer, and end the screen |
| KT-NUL-11 | Property of a class is used by init or by another property above the line where it gets its value; it is still null or 0 (CWE-665) | Create the object | Move it up, or use by lazy |
| KT-NUL-12 | Constructor of an open class calls a function that a class below replaces; its properties are still null (CWE-665) | Create an object of the class below | Call it after the creation, or make it final |

## Exceptions and results

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-EXC-01 | Exception is caught and nothing is done (CWE-390) | Let the call fail and look at what the program says | Handle it, or do not catch it |
| KT-EXC-02 | Exception is only written to the log, and the program goes on as if it had worked (CWE-390) | Let the call fail and look at the next step | Return, retry, or tell the caller |
| KT-EXC-03 | Throwable or Error is caught, also lack of memory and defects of the program (CWE-396) | Throw an OutOfMemoryError in the block | Catch what can be handled |
| KT-EXC-04 | Exception, runCatching or catch takes the CancellationException of a coroutine; it goes on although it was told to stop (CWE-755) | Cancel it in the middle and look whether it goes on | catch (e: CancellationException) { throw e } first, or catch a nearer type |
| KT-EXC-05 | Result of runCatching or of a function with Result is not looked at; the failure is gone (CWE-252) | Let the call fail | onFailure, getOrElse or getOrThrow |
| KT-EXC-06 | Failure becomes null, false or an empty list, and the caller cannot tell it from a true answer (CWE-390) | Let the call fail and compare with an empty answer | Result, a sealed class, or let the exception pass |
| KT-EXC-07 | New exception without the first one as its cause (CWE-755) | Let the call fail and read the report | Pass e as cause |
| KT-EXC-08 | return or throw in finally hides the exception and the result (CWE-584) | Let the block fail | No return and no throw in finally |
| KT-EXC-09 | Number or enum is made from outside text with toInt, toDouble, valueOf or enumValueOf without a way out; it throws (CWE-248) | Pass abc, an empty text and a name that does not exist | toIntOrNull, entries.find, and an answer |
| KT-EXC-10 | assert checks something that must hold; it does nothing without -ea and on Android (CWE-617) | Run it without -ea with a wrong value | require, check, or an answer |
| KT-EXC-11 | TODO(), error() or a not-null check in a way that can be reached in service; it ends the app (CWE-248) | Take that way | Write the missing part, or answer safely |
| KT-EXC-12 | exitProcess, System.exit, killProcess or halt in a library, service or screen; nothing is put into a safe state (CWE-705) | Run that path and look at files and outputs | Return an error, and end in main |
| KT-EXC-13 | Exception that Java code must catch is not announced: @Throws is missing on a function that Java calls (CWE-248) | Call it from Java with catch | @Throws(IOException::class) |
| KT-EXC-14 | State is changed in steps, and an exception in the middle leaves it half done (CWE-460) | Let the second step fail and look at the state | Prepare first, change at the end, or undo in catch |
| KT-EXC-15 | Result of a call that says whether it worked is not looked at: delete, mkdirs, commit, tryLock, offer, waitFor (CWE-754) | Let it fail | Check it, and report |
| KT-EXC-16 | Tries again at once and without end after an error; it loads the device and the network (CWE-835) | Keep the other side away and count the tries | A limit, and a pause that grows |
| KT-EXC-17 | use, close or unlock is missing on the way of the exception (CWE-460) | Let the call in between fail | use { }, withLock { } or finally |
| KT-EXC-18 | Handler for all exceptions keeps the process alive after a failure that nobody understands (CWE-755) | Throw in a thread and look at what goes on | Report, safe state, and end |

## Numbers and sizes

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-NUM-01 | Calculation with a value from outside can overflow; Kotlin goes on with the wrong number (CWE-190) | Pass values near the end of the range | Math.addExact and its family, or check the range first |
| KT-NUM-02 | Value from outside is cut off with toInt, toShort or toByte (CWE-197) | Pass a value above the smaller range | Check the range first |
| KT-NUM-03 | Product is calculated as Int and only then becomes Long, such as days * 86400000 (CWE-190) | Use values above the smaller range | Make one side Long first |
| KT-NUM-04 | Division or remainder by a value that can be zero; whole numbers throw, decimal numbers become infinite (CWE-369) | Pass zero | Check it first, and say what the result is then |
| KT-NUM-05 | Whole numbers are divided, and the result is then used as a decimal number (CWE-681) | Divide 1 by 2 | a.toDouble() / b |
| KT-NUM-06 | Decimal numbers compared with == or != (CWE-1077) | Compare 0.1 + 0.2 with 0.3 | abs(a - b) &lt; limit |
| KT-NUM-07 | Number from text or a device is not checked for NaN or infinity, and then used as a limit, setpoint or money (CWE-754) | Pass NaN and Infinity | isFinite(), then the range |
| KT-NUM-08 | Comparison with NaN, which is always false or depends on the type (CWE-682) | Run the line | isNaN() |
| KT-NUM-09 | Byte of a device used as a number without "and 0xFF" or toUByte; values above 127 become negative (CWE-194) | Send 0x80 and 0xFF | toUByte().toInt(), or and 0xFF |
| KT-NUM-10 | shl, shr, and, or without brackets beside + or ==; Kotlin calculates + first and == last (CWE-783) | Use 0x12 and 0x34 | Brackets around each step |
| KT-NUM-11 | Decimal number becomes a whole number that cannot hold it; NaN becomes 0, large values become the largest number (CWE-681) | Pass 1e20, -1 and NaN | Check the range first |
| KT-NUM-12 | toInt cuts off the digits after the point where rounding was meant (CWE-682) | Convert 2.9 | roundToInt() |
| KT-NUM-13 | Money or a counted amount in Double or Float (CWE-1339) | Add 0.1 ten times | BigDecimal, or whole cents |
| KT-NUM-14 | BigDecimal made from a Double, compared with ==, or divided without a rule for rounding (CWE-682) | Divide 1 by 3, and compare 1.0 with 1.00 | From text, compareTo, and a RoundingMode |
| KT-NUM-15 | Shift by as many bits as the type has, or more; the count starts again at 0 (CWE-1335) | Run it | Correct the number, or use Long |
| KT-NUM-16 | Subtraction of UInt, ULong, UShort or UByte goes below zero and becomes very large (CWE-191) | Pass a smaller first value | Compare first, or use a signed type |
| KT-NUM-17 | Comparison that is always true or always false for these types or values (CWE-570) | Inspection. Read the line | Compare with what was meant |
| KT-NUM-18 | abs of the smallest number, or a negative remainder, is used as a position (CWE-190) | Pass Int.MIN_VALUE | Math.floorMod, or mod() |
| KT-NUM-19 | Numbers compared with ===; it asks for the same object and fails above 127 (CWE-595) | Compare 1000 with 1000 as Int? | == |

## Text and patterns

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-STR-01 | Text is cut or read at a position without checking its length; it throws (CWE-129) | Pass a shorter text | getOrNull, take, drop, substringAfter, or check the length |
| KT-STR-02 | Part of split is read without checking how many there are; it throws (CWE-129) | Pass a text without the separator | getOrNull, or check size |
| KT-STR-03 | Result of indexOf is used as a position without checking for -1 (CWE-129) | Pass a text without the mark | Check for -1, or substringBefore and substringAfter |
| KT-STR-04 | Text is changed or formatted with the language of the device: String.format, or lowercase of Java; numbers get a comma and an i changes (CWE-474) | Set the device to Turkish and German | Locale.ROOT for machines, the language of the user for people |
| KT-STR-05 | Check with a regular expression that does not cover the whole text: containsMatchIn or find (CWE-625) | Pass good text with something added | matches, or matchEntire |
| KT-STR-06 | Regular expression whose time explodes, on text from outside (CWE-1333) | Pass 30 and 60 letters that almost fit | A pattern without nested repeats, and a limit for the length |
| KT-STR-07 | Text from outside used as a regular expression (CWE-625) | Pass ( and a slow pattern | Regex.escape, or a fixed list |
| KT-STR-08 | Regular expression is made again in each round or call (CWE-1050) | Measure the time | One val outside |
| KT-STR-09 | Bytes become text, or text becomes bytes, with the character set of the machine or a wrong one (CWE-838) | Use a name with ä and €, on Windows with Java 8 to 17 | Charsets.UTF_8 on both sides |
| KT-STR-10 | Bytes of a key, hash or message are made into text without an encoding; bytes get lost (CWE-116) | Compare bytes, text and bytes again | Base64 or toHexString |
| KT-STR-11 | Text built with += in a loop; the time grows with the square of the length (CWE-1046) | Measure 10,000 and 20,000 rounds | buildString |
| KT-STR-12 | Format and values do not fit: too few values, or another kind (CWE-685) | Run the line | One value of the right kind for each place, or a template |
| KT-STR-13 | Text from outside used as the format of String.format or a logger (CWE-134) | Pass %s%s%d | A fixed format, with the text as a value |
| KT-STR-14 | Letter becomes its code with toInt or .code where its value as a number was meant (CWE-682) | Pass 7 | digitToInt() |
| KT-STR-15 | Result of a function that gives a new text, list or date is thrown away; the old one does not change (CWE-252) | Run it and look at the value | Store the result |
| KT-STR-16 | Dollar sign in a text that Kotlin takes as the begin of a value, or that is missing: "$name.field" and "{name}" (CWE-135) | Print the text | ${name.field} |
| KT-STR-17 | Texts of people or devices are compared with ==, although large and small letters or spaces may differ (CWE-697) | Pass Open, OPEN and "open " | equals(ignoreCase = true), trim |

## Time and dates

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-TIM-01 | Duration or timeout calculated from the clock of the device; it jumps when the clock is set (CWE-682) | Set the clock back during the run | SystemClock.elapsedRealtime, System.nanoTime or measureTime |
| KT-TIM-02 | Seconds and milliseconds mixed up in a delay, timeout or time stamp (CWE-682) | Measure the wait | 10.seconds, or a name with the unit |
| KT-TIM-03 | Date and time without a zone, or in the zone of the device, sent or stored for others (CWE-682) | Set the device to another zone | Instant, or OffsetDateTime with a zone |
| KT-TIM-04 | Date pattern with YYYY, hh, mm or DD in the wrong place (CWE-682) | Format December 31, 13:05 | yyyy, HH, MM, dd |
| KT-TIM-05 | SimpleDateFormat, DecimalFormat or Calendar shared by several threads (CWE-362) | Use it from four threads | DateTimeFormatter, or one for each call |
| KT-TIM-06 | A day counted as 24 hours; on two days of the year it is not (CWE-682) | Use the night of the change to summer time | plusDays(1) with a zone |
| KT-TIM-07 | Date pattern or number format without a language; the text changes with the settings of the device (CWE-474) | Set the device to Arabic | Locale.ROOT for machines |
| KT-TIM-08 | Time stamp of a value from outside is taken over without asking whether it is old, missing or in the future (CWE-20) | Send a time of last year and one of next year | Check the age, and mark the value |
| KT-TIM-09 | Date from outside is read without a way out for a wrong text; it throws (CWE-754) | Pass 31.02. and an empty text | catch DateTimeParseException, and answer |

## Lists, maps and sequences

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-COL-01 | Entry of a list or array is read with a position from outside or without a check; it throws (CWE-129) | Pass -1 and the size | getOrNull, and handle null |
| KT-COL-02 | first, last, single, max, min, reduce or average of a list that can be empty; it throws or gives NaN (CWE-754) | Use an empty list | firstOrNull, maxOrNull, and handle null |
| KT-COL-03 | Loop goes one step too far: 0..size instead of indices, until size or ..&lt; (CWE-193) | Run it with one entry | indices, or 0..&lt;size |
| KT-COL-04 | Range that counts down with ..; the loop never runs (CWE-835) | Run it | downTo |
| KT-COL-05 | List or map is changed while a loop goes over it; it throws ConcurrentModificationException (CWE-664) | Remove an entry in the loop | removeAll, removeIf, or a copy |
| KT-COL-06 | Changeable list of the class is handed out as List; the caller sees changes, and can cast and change it (CWE-374) | Change it from outside | toList() |
| KT-COL-07 | map, filter, sorted, plus or another function that gives a new list is called without using the result (CWE-252) | Run it and look at the list | Store the result, or forEach |
| KT-COL-08 | Sequence without a last step such as toList or forEach; nothing runs (CWE-1100) | Run it and look for the effect | toList, forEach |
| KT-COL-09 | getValue, or [ ] with !!, for a key from outside that is not there (CWE-754) | Ask for a key that does not exist | get and handle null |
| KT-COL-10 | List, map or cache that lives as long as the app only grows (CWE-770) | Add for a while and measure the memory | A limit, or LruCache |
| KT-COL-11 | Two lists put together with zip; the longer one is cut without a word (CWE-697) | Use lists of 3 and 4 | require(a.size == b.size) |
| KT-COL-12 | associateBy, toMap or associate with the same key twice; the first entry is gone without a word (CWE-1023) | Use two entries with the same key | groupBy, or check the size |
| KT-COL-13 | Arrays compared with ==, or used as a key or in a data class; it asks for the same object (CWE-697) | Compare two arrays with the same content | contentEquals, or List |
| KT-COL-14 | Asks a list for a value of another type; the answer is always no (CWE-561) | Run it | The right type |
| KT-COL-15 | Size of an array, list or buffer comes from outside without an upper limit (CWE-789) | Pass 2,000,000,000 and -1 | Check the size against a limit first |
| KT-COL-16 | remove, contains or add at the front of a large list inside of a loop; the time grows with the square (CWE-1050) | Measure 10,000 and 20,000 entries | A set, a map, or ArrayDeque |

## Classes, equality and data classes

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-CLS-01 | equals without hashCode, or the other way round (CWE-581) | Put two equal objects into a set | Both, or a data class |
| KT-CLS-02 | Data class with a property outside of its brackets; equals, hashCode, copy and toString ignore it (CWE-1025) | Compare two objects that differ only there | Put it into the brackets, or write equals |
| KT-CLS-03 | Data class with var or a changeable list; copy shares it, and a key in a map gets lost (CWE-374) | Copy it, change one, and look at the other | val and List |
| KT-CLS-04 | Data class with a password, key or token; toString writes it into every log (CWE-200) | Print the object | Own toString, or a class for secrets |
| KT-CLS-05 | Values of a data class are taken apart by their order, or two values of the same type stand side by side; they get mixed up (CWE-704) | Swap two fields in the class | Named access, or a value class for each |
| KT-CLS-06 | Call with several values of the same type or true and false without names; two of them are swapped (CWE-628) | Compare the names in the call with those of the function | Names in the call |
| KT-CLS-07 | Property that reads or sets itself in get or set; it calls itself without an end (CWE-674) | Read it | field |
| KT-CLS-08 | object or companion object keeps a connection, a screen or changeable data for the whole life of the app (CWE-772) | Inspection. Read who changes it and when it ends | A class with an owner |
| KT-CLS-09 | Comparison of a value with itself, or both sides of an assignment are the same, such as name = name (CWE-1025) | Run it | this.name = name |
| KT-CLS-10 | Values compared with === where the content was meant (CWE-595) | Compare two equal objects | == |
| KT-CLS-11 | Default value or constant that can be changed is shared by all: an array or MutableList in a companion (CWE-374) | Change it in one place and look in the other | A function that makes a new one |
| KT-CLS-12 | compareTo or a comparator that subtracts, forgets equality, or gives other answers than equals (CWE-1023) | Sort Int.MIN_VALUE and 1 | compareBy, compareValues |

## Control flow and functions such as let and apply

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-CTL-01 | when over a value from outside without else, or with an else that does nothing; an unknown state passes without a word (CWE-478) | Pass an unknown value | else that reports it, or a sealed class |
| KT-CTL-02 | else in a when over a sealed class or an enum of the project; a new state is taken for an old one, and the compiler cannot warn (CWE-478) | Inspection. Add a state and build | Every state by name |
| KT-CTL-03 | Lambda is written but never called: { ... } as a statement, or = { ... } where { ... } was meant (CWE-561) | Run it and look for the effect | Without =, or call it with () |
| KT-CTL-04 | return inside of forEach, let or another { ... } leaves the whole function, or only one round, against the meaning (CWE-670) | Run it with three entries | return@forEach, a for loop, or a label |
| KT-CTL-05 | x?.let { ... } ?: run { ... }: the second part also runs when the first one gives null (CWE-670) | Let the first part give null | if and else |
| KT-CTL-06 | The same condition twice, or two branches that do the same (CWE-570) | Run both cases | Correct the second one |
| KT-CTL-07 | Loop whose condition never changes inside (CWE-835) | Run it with a time limit | A condition that ends it |
| KT-CTL-08 | Function that calls itself without an end, or as deep as outside data says (CWE-674) | Pass data nested 100,000 times | A limit for the depth, or a loop |
| KT-CTL-09 | this, it or a name means another object than expected: apply inside of apply, or it inside of it (CWE-664) | Run it and look which object changed | A name for each: also { user -> } |
| KT-CTL-10 | and, or, xor instead of && and \|\|: both sides are always calculated (CWE-480) | Pass null in the first part | && and \|\| |
| KT-CTL-11 | Code behind return, throw or a call that never comes back (CWE-484) | Inspection. Read the lines | Move or remove it |
| KT-CTL-12 | Condition is the wrong way round or joined with the wrong operator, such as x != a \|\| x != b (CWE-480) | Run each case | && for "none of them" |
| KT-CTL-13 | takeIf, takeUnless or ifEmpty is used the wrong way round, or its null is not handled (CWE-484) | Run both cases | if and else |

## JSON, XML and other stored data

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-JSN-01 | Gson, Moshi without Kotlin support or another Java reader fills a class without its default values; a value without ? becomes null (CWE-476) | Leave a field out, and read it | kotlinx.serialization, KotlinJsonAdapterFactory, jackson-module-kotlin, or fields with ? |
| KT-JSN-02 | Missing field gets 0, false or an empty text as default, and nobody can tell it from a sent value; a setpoint or permission becomes 0 (CWE-754) | Leave the field out | A field with ? and a check |
| KT-JSN-03 | ignoreUnknownKeys, isLenient or coerceInputValues hides wrong names and values in data that commands something (CWE-20) | Send a wrong field name | Strict for commands |
| KT-JSN-04 | Values from JSON are used without checking their range or meaning (CWE-20) | Send -1, 1e9 and an empty text | require in init, and an answer |
| KT-JSN-05 | Java serialization, XMLDecoder, XStream, Kryo or SnakeYAML makes objects from outside data (CWE-502) | Send an object of another class | JSON or protobuf, with fixed classes |
| KT-JSN-06 | Class name in the data decides which object is made: default typing of Jackson, or a polymorphic reader that is open (CWE-502) | Send another class name | Sealed classes, or a fixed list |
| KT-JSN-07 | JSON, XML, YAML or CSV is put together from text (CWE-116) | Pass a value with " and a line break | A writer such as Json.encodeToString |
| KT-JSN-08 | XML is read with outside entities or DTD switched on (CWE-611) | Send a file with an entity that names another file | disallow-doctype-decl, or a reader without DTD |
| KT-JSN-09 | Data from outside is read without a limit for its size or depth (CWE-400) | Send 1 GB, and 100,000 brackets | A limit before reading |
| KT-JSN-10 | Name of a field depends on the name in the code; shrinking with R8 or a rename changes it (CWE-665) | Build the release version and read it | @SerialName, @SerializedName, @Json |
| KT-JSN-11 | Large numbers, IDs or decimal numbers lose digits on the way through Double or Float (CWE-681) | Send 9007199254740993 and 0.1 | Long, BigDecimal or text |
| KT-JSN-12 | Outside data goes straight into a stored object, with fields that only the program may set (CWE-915) | Send role, id or price too | An own class for the request |
| KT-JSN-13 | Enum from JSON or stored as its number; a new or moved entry breaks reading or means another state (CWE-1023) | Send an unknown name, and swap two entries | Names, and an entry UNKNOWN that is reported |

## Coroutines

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-COR-01 | runBlocking on the screen thread, in a request, or inside of a coroutine; it stops everything until the work ends (CWE-833) | Let the partner be slow | suspend, or launch in a scope |
| KT-COR-02 | GlobalScope, or an own CoroutineScope that nobody cancels; the work goes on after the screen or service is gone (CWE-772) | Close it and look whether the work goes on | viewModelScope, lifecycleScope, or cancel in close |
| KT-COR-03 | Call that blocks, such as a file, socket, database, sleep or lock, in a coroutine on Main or Default (CWE-1088) | Let it be slow, and use the screen | withContext(Dispatchers.IO) |
| KT-COR-04 | Exception of async is lost or arrives in another place, because nobody calls await (CWE-390) | Let it fail | await, or launch with a handler |
| KT-COR-05 | try around launch or async; the exception does not come there (CWE-755) | Let the inside fail | try inside of launch, or supervisorScope and a handler |
| KT-COR-06 | One failed child stops all others, because the scope has no SupervisorJob or supervisorScope (CWE-705) | Let one of three fail | SupervisorJob, and a report for each |
| KT-COR-07 | Job() or SupervisorJob() passed to launch, async or withContext; cancel of the scope does not reach it any more (CWE-672) | Cancel the scope and look whether it goes on | Without it, or supervisorScope |
| KT-COR-08 | Long loop in a coroutine without delay, yield, ensureActive or isActive; it cannot be stopped (CWE-835) | Cancel it in the middle | ensureActive() in each round |
| KT-COR-09 | Clean-up in finally that waits (suspend) without NonCancellable; it is skipped when the coroutine was cancelled, and the output stays on (CWE-459) | Cancel it and look whether the output goes off | withContext(NonCancellable) |
| KT-COR-10 | Shared value is read, changed and written by several coroutines, also on Dispatchers.Default (CWE-362) | Run it from 100 coroutines and count | Mutex, atomic update, or one owner |
| KT-COR-11 | Steps that belong together, such as start and stop of an output, can be cut in two by a cancel or a timeout (CWE-672) | Cancel it between the two steps | try and finally with NonCancellable |
| KT-COR-12 | withTimeout throws and nobody expects it, or its result null is taken for an answer (CWE-754) | Let the time run out | catch TimeoutCancellationException, or handle null |
| KT-COR-13 | One coroutine for each message or entry from outside, without a limit (CWE-770) | Send 100,000 | Semaphore, limitedParallelism, or a channel with workers |
| KT-COR-14 | Screen is changed from a thread that is not the main thread (CWE-362) | Run it and look for CalledFromWrongThreadException | withContext(Dispatchers.Main), or runOnUiThread |
| KT-COR-15 | suspendCoroutine around a callback: no way to cancel, a way on which nobody resumes, or resume twice (CWE-755) | Let the partner stay silent, and let it answer twice | suspendCancellableCoroutine with invokeOnCancellation |
| KT-COR-16 | Waits for an answer of a device or server without a time limit (CWE-833) | Leave the partner out | withTimeout, and a safe result |
| KT-COR-17 | Lock of Java or synchronized is held across a point that waits (suspend); another thread goes on without it (CWE-667) | Run it on Dispatchers.Default | Mutex.withLock |
| KT-COR-18 | Mutex is locked again by a function called inside of withLock; it waits for itself (CWE-833) | Call it with a time limit | One function that expects the lock, and one that takes it |
| KT-COR-19 | main or a script ends without waiting for its coroutines (CWE-705) | Run it and look at what is missing | join, or coroutineScope |
| KT-COR-20 | Endless work is started again while the earlier one still runs; both ask, count or send (CWE-764) | Call it twice, and count what arrives | Cancel the old job first, or leave when it is active |

## Flows and channels

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-FLW-01 | Flow is built but never collected; nothing runs (CWE-1100) | Run it and look for the effect | collect or launchIn |
| KT-FLW-02 | Values are dropped without a word: conflate, collectLatest, DROP_OLDEST, or StateFlow for alarms or commands (CWE-223) | Send 100 quickly and count them | Channel or buffer that keeps all, and a count of what is lost |
| KT-FLW-03 | SharedFlow without replay or a listener, or tryEmit whose answer is not read; the event is gone (CWE-223) | Send it before anybody listens | Channel, replay, or check the answer |
| KT-FLW-04 | callbackFlow without awaitClose, or whose awaitClose does not remove the listener (CWE-772) | Collect and stop 100 times, and count the listeners | awaitClose { remove } |
| KT-FLW-05 | Exception in a flow ends it, and nobody restarts or reports it; the values stop coming (CWE-755) | Let one value fail | catch, retryWhen with a limit, and a mark for old values |
| KT-FLW-06 | MutableStateFlow or MutableLiveData is given out, so everybody can change the state (CWE-664) | Change it from outside | asStateFlow(), or a type without Mutable |
| KT-FLW-07 | List or object inside of a StateFlow is changed in place; it is equal to the old one, and nobody is told (CWE-697) | Add an entry and look at the screen | value = value + entry, or update { } |
| KT-FLW-08 | StateFlow is read, changed and written in steps by several coroutines (CWE-362) | Run it from 100 coroutines | update { } |
| KT-FLW-09 | Flow is collected in a screen without repeatOnLifecycle; it goes on in the background (CWE-772) | Send the app to the background and count | repeatOnLifecycle, or collectAsStateWithLifecycle |
| KT-FLW-10 | Code behind collect of a flow that never ends; it is never reached (CWE-664) | Run it with a time limit | One launch for each collect |
| KT-FLW-11 | Channel with no upper limit for data from outside (CWE-770) | Send faster than it reads | A size, and a rule for what is lost |
| KT-FLW-12 | Channel that nobody closes, or that is closed while others still send (CWE-833) | End the sender and look at the reader | close in finally by the only sender |

## Threads, locks and shared data

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-THR-01 | Variable is used by several threads or requests, and at least one writes, without a lock (CWE-362) | Run it from four threads | A lock, an atomic type, or one owner |
| KT-THR-02 | HashMap, ArrayList or another type that is not made for it is shared by threads (CWE-362) | Write from four threads | ConcurrentHashMap, or a lock |
| KT-THR-03 | Lock is not given back on one way out (CWE-667) | Take that way and lock again | withLock { } |
| KT-THR-04 | Lock is held while waiting for the network, a file, a device or a pause (CWE-833) | Let the partner be slow | Copy what is needed, unlock, then wait |
| KT-THR-05 | Two locks are taken in one order here and in the other order there (CWE-833) | Run both ways at the same time | One order everywhere |
| KT-THR-06 | ++, += or "check, then set" on a @Volatile or atomic value; two threads both do it (CWE-366) | Count from many threads | incrementAndGet, updateAndGet, compareAndSet |
| KT-THR-07 | synchronized on a text, a number, a value that changes, or this of another object (CWE-662) | Change the value while another thread waits | private val lock = Any() |
| KT-THR-08 | wait, notify or await of a condition without a loop or a time limit (CWE-764) | Wake it without the condition | while (!ready), with a limit |
| KT-THR-09 | Object is made on first use without protection; two threads both make it (CWE-609) | Call it from many threads at once | by lazy, or @Volatile with synchronized |
| KT-THR-10 | InterruptedException is swallowed; the thread cannot be stopped (CWE-390) | Interrupt it | Thread.currentThread().interrupt(), or pass it on |
| KT-THR-11 | One thread for each request or message, or a pool without a limit or an end (CWE-770) | Send 10,000 | A fixed pool, and shutdown |
| KT-THR-12 | Exception in a thread, a Future or a planned task is lost; scheduleAtFixedRate never runs again (CWE-390) | Let one round fail | try inside, and a report |
| KT-THR-13 | run() instead of start(), stop, suspend or resume of a thread (CWE-572) | Run it and look at the name of the thread | start(), and a flag to end |
| KT-THR-14 | LazyThreadSafetyMode.NONE or a value in ThreadLocal used by several threads or coroutines (CWE-820) | Call it from many threads | The default mode, or asContextElement |

## Files, connections and listeners

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-RES-01 | File, stream, socket or cursor is not closed on every way out (CWE-772) | Take that way many times and count the open files | use { } |
| KT-RES-02 | Answer of OkHttp, Ktor or a client is not closed; connections run out (CWE-772) | Call it many times and count the connections | use { } |
| KT-RES-03 | Statement, result or connection of a database is not closed (CWE-772) | Call it many times | use { } |
| KT-RES-04 | Transaction stays open or half done when a step fails (CWE-460) | Let the second step fail | transaction { }, withTransaction, or rollback |
| KT-RES-05 | HTTP client, thread pool or database is made for each call (CWE-772) | Call it many times and count the connections | One for the program |
| KT-RES-06 | Temporary file is not removed (CWE-459) | Run it, also with an error, and look at the folder | try and finally with delete |
| KT-RES-07 | Listener, receiver, callback or sensor is registered and never taken away (CWE-401) | Open and close it 100 times and count | Remove it in the matching function |
| KT-RES-08 | Important work is left to finalize, a Cleaner or onDestroy, which may never run (CWE-404) | End the process | Do it at once, or in onStop |
| KT-RES-09 | Something is used after its use block or after close, such as a lazy sequence of lines (CWE-672) | Run it | Read all inside of the block |
| KT-RES-10 | Data is written but not flushed or synced before the power can go (CWE-404) | Cut the power right after the message "saved" | flush and fd.sync(), or AtomicFile |

## Border to Java, reflection and scripts

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-JVA-01 | Class or function is chosen by a name from outside: Class.forName, callBy, loadClass (CWE-470) | Pass another class name | A fixed map from name to function |
| KT-JVA-02 | Script engine, SpEL, Groovy, Kotlin script or another interpreter runs text from outside (CWE-94) | Pass 1+1 and a call | A fixed set of commands |
| KT-JVA-03 | internal, or a function with a backing field, is open to Java; the name in Java looks like name$module (CWE-749) | Inspection. Read what Java can call | private, or @JvmSynthetic |
| KT-JVA-04 | Unchecked cast to a type with &lt; >, such as as List&lt;Setpoint>; it fails later in another place (CWE-843) | Pass a list with another content | filterIsInstance, or check each entry |
| KT-JVA-05 | List from Java is taken as read-only, although Java can change it, or the other way round (CWE-374) | Change it in Java | toList() |
| KT-JVA-06 | Reflection opens private members or depends on names that R8 changes (CWE-470) | Build the release version and run it | A public function, or a keep rule |
| KT-JVA-07 | @Suppress, @OptIn or suppress of a warning that points to a real problem (CWE-489) | Inspection. Read what was switched off, and why | Repair the cause |
| KT-JVA-08 | Function with default values is called from Java or by a framework without @JvmOverloads or @JvmStatic (CWE-628) | Inspection. Call it from Java | @JvmOverloads, @JvmStatic, @JvmField |

## Kotlin/Native, iOS, browser and C

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-NAT-01 | Memory of Kotlin/Native is used after memScoped, or nativeHeap is never freed (CWE-416) | Run it with the address sanitizer | Inside of memScoped, or free in finally |
| KT-NAT-02 | Pointer or length from C or for C is not checked: readBytes, usePinned, memcpy (CWE-787) | Pass a length that is too large | Check the length against the array first |
| KT-NAT-03 | StableRef is not disposed, or is used after dispose (CWE-672) | Run it many times and measure the memory | dispose once, by the owner |
| KT-NAT-04 | Native library is loaded by a path or name from outside (CWE-114) | Pass another path | A fixed name inside of the app |
| KT-NAT-05 | external function without a check of what C does with the value (CWE-1104) | Inspection. Read the C side | Check in Kotlin before the call |
| KT-NAT-06 | Exception of Kotlin reaches Swift or Objective-C without @Throws; the app ends (CWE-248) | Call it from Swift and let it fail | @Throws |
| KT-NAT-07 | js(...), eval or innerHTML with text from outside in Kotlin/JS or Wasm (CWE-94) | Pass a text with quotes and brackets | textContent, or a typed function |
| KT-NAT-08 | dynamic or unsafeCast in Kotlin/JS; a missing field is found only later (CWE-704) | Leave a field out | external interface with ?, and a check |
| KT-NAT-09 | expect and actual behave differently: one platform checks, limits or encrypts, and the other does not (CWE-1059) | Inspection. Compare each actual | The same rules, and one test for all |
| KT-NAT-10 | Old memory model or freeze of Kotlin/Native before 1.7.20; objects cannot be shared as today (CWE-1104) | Inspection. Read the version and gradle.properties | Kotlin 1.9 or later, without the old model |

## Android: open parts, messages and rights

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-AND-01 | Screen, service, receiver or provider is open to all apps on the device (exported) without a permission (CWE-926) | Start it from another app | exported="false", or a permission with protectionLevel signature |
| KT-AND-02 | Data of an Intent from another app is used without a check (CWE-925) | Start it with wrong, missing and very large values | Check each value, and refuse |
| KT-AND-03 | Intent inside of an Intent is started or its result is given back; another app reaches closed parts (CWE-940) | Send an Intent that names a closed screen | A fixed target, or IntentSanitizer |
| KT-AND-04 | PendingIntent that others can change: FLAG_MUTABLE, no flag, or an Intent without a target (CWE-927) | Fill it in from another app | FLAG_IMMUTABLE and a target class |
| KT-AND-05 | Message to all apps (sendBroadcast, sticky, or an Intent without a package) with data or a command (CWE-927) | Listen from another app | setPackage, a permission, or a function call |
| KT-AND-06 | Receiver is registered at run time without RECEIVER_NOT_EXPORTED or a permission (CWE-925) | Send the message from another app | RECEIVER_NOT_EXPORTED |
| KT-AND-07 | App asks for more rights than it needs, or for rights over the whole device (CWE-250) | Inspection. Compare the list with the code | Remove what is not used |
| KT-AND-08 | Result of a permission request is not checked, or the call is made without asking; it throws or does nothing (CWE-280) | Refuse the permission, and take it back later | Check before each use, and tell the user |
| KT-AND-09 | Content provider gives files or rows with a path or selection from outside (CWE-276) | Ask with ../ and with an added condition | A fixed list of columns, and a check of the path |
| KT-AND-10 | Button that commands something can be covered by another app (CWE-1021) | Cover it with a test app | filterTouchesWhenObscured, or setHideOverlayWindows |
| KT-AND-11 | Service with a binder or AIDL does not check who calls (CWE-749) | Call it from another app | checkCallingPermission, or getCallingUid with a fixed list |
| KT-AND-12 | debuggable, testOnly or a debug screen in the version for the plant (CWE-489) | Inspection. Read the manifest of the finished file | false in release |
| KT-AND-13 | minSdk or targetSdk so old that protections of Android are missing (CWE-1104) | Inspection. Read the build file | A newer targetSdk, and a decision for minSdk |
| KT-AND-14 | Custom permission with protectionLevel normal or dangerous, or without a definition; every app can get it (CWE-925) | Ask for it in another app | signature |
| KT-AND-15 | Task of the app can be taken over: launchMode singleTask with a taskAffinity, or no lock for a device in kiosk mode (CWE-287) | Open it from a test app with the same affinity | taskAffinity="", and lock task mode for a panel |
| KT-AND-16 | Command or data in the notification, widget or lock screen without asking who is there (CWE-200) | Lock the device and use it | setAuthenticationRequired, VISIBILITY_PRIVATE |

## Screens

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-UIS-01 | Screen, view or Context of a screen is kept in a companion, object, ViewModel or long work; it is never freed (CWE-401) | Turn the device ten times and measure the memory | applicationContext, or clear it in onDestroy |
| KT-UIS-02 | State of the screen is lost when the device is turned or the app is stopped; the operator sees a default or an old value (CWE-665) | Turn the device, and end the process in the background | SavedStateHandle, rememberSaveable, or read it again |
| KT-UIS-03 | Result of long work goes to a screen that is gone: getView!!, requireContext or binding!! after the wait (CWE-672) | Close the screen during the wait | viewLifecycleOwner.lifecycleScope, and check |
| KT-UIS-04 | Work, a command or a new object directly in a @Composable; it runs again each time the screen is drawn (CWE-664) | Count how often it runs | LaunchedEffect, remember, or the click |
| KT-UIS-05 | remember or LaunchedEffect without the key on which it depends; it keeps the first device or value (CWE-664) | Change the device and look at the screen | remember(id), LaunchedEffect(id) |
| KT-UIS-06 | Long work on the main thread: network, file, database, or a large picture; Android ends the app (CWE-1088) | Let it be slow, and use the screen | withContext(Dispatchers.IO) |
| KT-UIS-07 | Button that commands something can be pressed twice before the first command is done (CWE-837) | Press it twice quickly | Switch it off until the answer is there, and a number for each command |
| KT-UIS-08 | Command is sent without asking, or the question does not name the device, the old and the new value (CWE-357) | Read the screen with two similar devices | A question with device, old and new value |
| KT-UIS-09 | Screen shows a wish as the state: the switch changes before the device has answered (CWE-451) | Take away the connection and press the switch | Show "sent", and the state only when it is read back |
| KT-UIS-10 | Entry field for a number without a check of range, unit and decimal comma (CWE-1024) | Enter 1,5 and 1.5 and -1 | A check that names the range and the unit |
| KT-UIS-11 | Screen with secrets or plant pictures can be recorded, or shows in the list of open apps (CWE-200) | Take a picture of it | FLAG_SECURE |
| KT-UIS-12 | Secret or command is put on the clipboard, or a password field shows and learns its text (CWE-200) | Read the clipboard from another app | EXTRA_IS_SENSITIVE, or no copy; textPassword |
| KT-UIS-13 | Quality, age or loss of a value is shown only by color, or not at all (CWE-451) | Look at it in gray, in the sun and with gloves | Text and a sign beside the value |

## Web views and links

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-WVW-01 | Web view loads an address or page from outside, or over http (CWE-79) | Pass another address | A fixed list of hosts, and https |
| KT-WVW-02 | Program is open to the page: addJavascriptInterface with pages that are not all your own (CWE-749) | Call it from another page | WebMessageListener with a list of origins |
| KT-WVW-03 | JavaScript is on for pages that do not need it or come from outside (CWE-79) | Load a page with a script | Leave it off |
| KT-WVW-04 | Page can read files or content of the app: allowFileAccess, allowUniversalAccessFromFileURLs (CWE-200) | Load a page that asks for a file | false, and WebViewAssetLoader |
| KT-WVW-05 | onReceivedSslError goes on with proceed() (CWE-295) | Use a wrong certificate | cancel() |
| KT-WVW-06 | Text from outside is put into evaluateJavascript, loadUrl("javascript:...") or loadData (CWE-94) | Pass a text with quotes | JSONObject.quote, or a message |
| KT-WVW-07 | Link from outside (deep link) opens a screen or does something without login or a check (CWE-939) | Open the link on a new device | autoVerify, a check of each part, and the login first |
| KT-WVW-08 | shouldOverrideUrlLoading or a host check with contains, startsWith or endsWith; a similar name passes (CWE-346) | Use plant.example.com.other.net | Uri.parse(url).host == "..." |
| KT-WVW-09 | Debugging of web views is on in every version (CWE-489) | Inspection. Read when it is switched on | Only with BuildConfig.DEBUG |

## Storage, keys and backup on the device

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-STO-01 | Secret or plant data is stored without protection: SharedPreferences, DataStore, file or database (CWE-312) | Read the folder of the app on a test device | Android Keystore with AES-GCM |
| KT-STO-02 | File is stored where other apps can read or change it: external storage, MODE_WORLD_READABLE, Downloads (CWE-276) | Read it from another app | filesDir, and an own export with a question |
| KT-STO-03 | Backup or transfer to a new device takes secrets and device keys with it (CWE-530) | Make a backup and read it | allowBackup="false", or rules that leave them out |
| KT-STO-04 | FileProvider gives away more than one folder, such as path="." or root-path (CWE-927) | Ask for another file | One folder for what is shared |
| KT-STO-05 | Key in the Keystore without a login, without hardware, or that stays valid after a new fingerprint (CWE-311) | Read the attributes of the key | setUserAuthenticationRequired, setInvalidatedByBiometricEnrollment, StrongBox |
| KT-STO-06 | Fingerprint or face is only asked, and the answer true opens everything; no key depends on it (CWE-287) | Call the success function directly in a test | CryptoObject, and a key that needs the login |
| KT-STO-07 | Settings are written with apply, and the app ends right after it; or read and written in steps (CWE-662) | End the process right after apply | commit off the main thread, or DataStore |
| KT-STO-08 | Database is thrown away when its version changes: fallbackToDestructiveMigration (CWE-1066) | Update with old data on the device | A migration, and a test for it |
| KT-STO-09 | EncryptedSharedPreferences or another part of security-crypto; it has no further versions (CWE-1104) | Inspection. Read the list of libraries | Keystore with an own cipher, or Tink |
| KT-STO-10 | Data stays on the device after logout, change of shift or loss of the device (CWE-212) | Log out and look at the folder | Clear it at logout, and remote wipe |

## Bluetooth, NFC, USB and serial

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-BLE-01 | Commands over Bluetooth without a login or encryption above the pairing; everybody near can send (CWE-306) | Connect from another phone | Login with a one-time value, and encryption in the app |
| KT-BLE-02 | Device is known only by its name or address, which another one can use (CWE-290) | Start a second device with the same name | A key or certificate of the device |
| KT-BLE-03 | Status of a Bluetooth callback is not checked: onCharacteristicRead, onConnectionStateChange, onServicesDiscovered (CWE-754) | Switch the device off in the middle | status == GATT_SUCCESS, or an error on the screen |
| KT-BLE-04 | Next Bluetooth operation starts before the last one is done; Android drops it without a word (CWE-362) | Send two writes in a row and count | A queue, and wait for the callback |
| KT-BLE-05 | BluetoothGatt, USB, NFC or serial connection is not closed (CWE-772) | Connect 40 times | close() on every way out |
| KT-BLE-06 | Bytes of a tag, beacon or device are read without checking the length (CWE-130) | Send an empty and a short message | Check size first |
| KT-BLE-07 | Write without response or without reading back is taken as done (CWE-353) | Switch the device off during the write | WRITE_TYPE_DEFAULT, and read back |
| KT-BLE-08 | Text of an NFC tag, QR code or bar code decides which device, address or command is used (CWE-345) | Use a tag that you wrote yourself | Signature, and a question that shows the device |
| KT-BLE-09 | Order of bytes, UUID or handle is fixed by a guess and not checked against the version of the device (CWE-693) | Use a device with another firmware | Read the version first |
| KT-BLE-10 | Scan runs without an end or a filter, or is started again and again; Android stops it without a word (CWE-400) | Run it for an hour | A filter, a limit, and a message |

## Work in the background and lost connections

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-BGW-01 | Work in the background is taken as certain: Android delays or ends it in Doze, and the maker of the phone ends it earlier (CWE-754) | Put the device into Doze | A foreground service, push from the server, and a mark for old values |
| KT-BGW-02 | Alarm reaches the person only through a notification that can be off, late or silent (CWE-223) | Switch notifications off, and use Do Not Disturb | A second way, and a confirmation |
| KT-BGW-03 | Command is kept without a connection and sent later, when it is no longer right (CWE-837) | Send it without a connection, wait, and connect | An end time for each command, and a question again |
| KT-BGW-04 | Worker or retry sends a command again that was already done (CWE-837) | Cut the connection after the command and before the answer | A number for each command that the other side checks |
| KT-BGW-05 | doWork gives success although something failed, or retries without an end (CWE-754) | Let the upload fail | Result.retry with a limit, and Result.failure |
| KT-BGW-06 | Same work is started several times: enqueue without a unique name (CWE-662) | Start the app five times and count | enqueueUniqueWork |
| KT-BGW-07 | Loss of the network is not noticed: a check with isConnected once, or no answer to a lost connection (CWE-754) | Take the network away for a minute | registerDefaultNetworkCallback, and a mark on the screen |
| KT-BGW-08 | Service is started from the background, or without a type for a foreground service; newer Android ends the app (CWE-665) | Start it on Android 14 or later in the background | foregroundServiceType, and a start from the screen |
| KT-BGW-09 | Android starts the service again with an empty Intent (START_STICKY), and the code uses it with !! (CWE-672) | End the process and wait | Handle null, or START_NOT_STICKY |

## File paths and archives

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-FIL-01 | Path from outside without a check that it stays in the folder (CWE-22) | Pass ../ and an absolute path | canonicalFile and startsWith with the folder |
| KT-FIL-02 | Archive is unpacked with the names inside of it (CWE-22) | Unpack an archive with ../ in a name | Check the canonical path for each entry |
| KT-FIL-03 | Archive or compressed data is unpacked without a limit for size and number (CWE-409) | Unpack a small file that becomes very large | A limit for each and for all |
| KT-FIL-04 | Uploaded file keeps its name and kind, or lands where the server gives out or runs files (CWE-434) | Send a file with another ending | Own name, a list of kinds, and another folder |
| KT-FIL-05 | Temporary file in a shared folder with a fixed or guessable name (CWE-377) | Create it first as another user | Files.createTempFile |
| KT-FIL-06 | File is checked first and used later; it can change in between (CWE-367) | Change it between the two | Open it once and work with that |
| KT-FIL-07 | File or folder is made readable or writable for everybody (CWE-732) | Look at the rights | Only the owner |
| KT-FIL-08 | Name of a file from another app (DISPLAY_NAME, lastPathSegment) is used for the own file (CWE-22) | Give a name with ../ | Own name |

## Commands and programs

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-CMD-01 | Command line is put together with a value from outside, or run by a shell (CWE-78) | Pass a value with ; and spaces | ProcessBuilder with a list, and a fixed program |
| KT-CMD-02 | Value from outside can become an option of the program (CWE-88) | Pass a value that begins with - | -- before it, and a check |
| KT-CMD-03 | Program is started without a time limit, or its output is not read (CWE-833) | Run a program that writes a lot or never ends | waitFor(10, SECONDS), and read both outputs |
| KT-CMD-04 | Exit code of a program is not checked (CWE-252) | Let it fail | exitValue() == 0 |
| KT-CMD-05 | App runs commands with su or as root (CWE-250) | Read who can reach it | A small service with one task |

## Databases

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-SQL-01 | Statement is put together with a value from outside: $value or + in rawQuery, execSQL, exec, createStatement (CWE-89) | Pass a ' and an added condition | ? and values, :name in @Query, or the DSL |
| KT-SQL-02 | Name of a table, column or order comes from outside (CWE-89) | Pass another column | A fixed list |
| KT-SQL-03 | Statement is put together from text, although no outside value was found on the way (CWE-89) | Read where the value comes from | ? and values |
| KT-SQL-04 | % and _ in a search text act as placeholders (CWE-150) | Search for % | ESCAPE |
| KT-SQL-05 | One statement for each row of another one (CWE-1049) | Count the statements for 100 rows | A join, IN, or @Relation |
| KT-SQL-06 | Steps that belong together run without a transaction (CWE-662) | Let the second one fail | transaction { }, @Transaction |
| KT-SQL-07 | All rows are read without a limit (CWE-770) | Use a table with a million rows | limit, or paging |
| KT-SQL-08 | @RawQuery, SimpleSQLiteQuery or a sort order with a value from outside (CWE-89) | Pass an added condition | @Query with values |
| KT-SQL-09 | UPDATE or DELETE without a condition, or whose number of changed rows is not checked (CWE-662) | Use an ID that does not exist | WHERE, and check the number |

## Other places where text becomes an instruction

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-INJ-01 | Text from outside goes into HTML without being made harmless: unsafe { }, respondText, raw (CWE-79) | Pass &lt;b>x&lt;/b> | The HTML DSL, or escapeHTML() |
| KT-INJ-02 | Text from outside in a header, cookie or address with line breaks (CWE-113) | Pass a line break | Check for \r and \n |
| KT-INJ-03 | Text from outside in an LDAP, XPath, NoSQL or search query (CWE-90) | Pass * and ) | The escaping of the library, or values |
| KT-INJ-04 | Text from outside in a table file; the first letter makes it a formula (CWE-1236) | Pass =1+1 | A ' before =, +, -, @ |
| KT-INJ-05 | Text from outside is used as a template (FreeMarker, Thymeleaf, Mustache) (CWE-1336) | Pass ${7*7} | A fixed template, with the text as a value |
| KT-INJ-06 | Text from outside is put into the instructions of an AI model (CWE-1427) | Text that asks for something else, with a marker | Keep it apart as data, and check what the answer may do |

## Web servers

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-WEB-01 | Route that changes or commands something without a login (CWE-306) | Call it without a login | authenticate { }, or a filter for all routes |
| KT-WEB-02 | Login is there, but nobody asks whether this person may use this device or record (CWE-862) | Use the ID of another person | Check the right for each object |
| KT-WEB-03 | Change by a login in a cookie without a token against foreign pages (CWE-352) | Send the form from another page | CSRF plugin, or SameSite=Strict |
| KT-WEB-04 | Every page may call the server: anyHost(), *, or the Origin is sent back (CWE-942) | Call it from another page | A fixed list |
| KT-WEB-05 | Server fetches an address from outside (CWE-918) | Pass an address inside of the plant network | A fixed list of hosts |
| KT-WEB-06 | Sends the person on to an address from outside (CWE-601) | Pass another address | A fixed list, or only own paths |
| KT-WEB-07 | Text or trace of an exception goes back to the caller (CWE-209) | Send wrong data | An own text and a number, and the rest into the log |
| KT-WEB-08 | Request, upload or web socket has no limit for size, time or number (CWE-770) | Send 1 GB, and open 10,000 | Limits, and the RateLimit plugin |
| KT-WEB-09 | Cookie or session without Secure, HttpOnly, SameSite, signature or an end (CWE-614) | Read the cookie in the browser | secure, httpOnly, SameSite, transform with a key |
| KT-WEB-10 | GET changes or commands something (CWE-650) | Open the address in a browser | POST |
| KT-WEB-11 | Server gives out a whole folder, its settings or its own help pages: staticFiles, actuator, h2-console, swagger (CWE-425) | Ask for .env and /actuator/env | Only the folder with pages, and a login |
| KT-WEB-12 | Parameter is taken with !! or toInt; a wrong request ends in error 500 (CWE-20) | Leave it out, and pass abc | toIntOrNull, and answer 400 |
| KT-WEB-13 | Web socket accepts every page and every message without a login (CWE-1385) | Connect from another page | Check Origin and login before the first message |
| KT-WEB-14 | Address passes a rule because of a / at the end, large letters or an order of routes that is wrong (CWE-863) | Call /admin/ and /Admin | One rule for all, and deny first |

## Logins, sessions and rights

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-ACC-01 | Login or a way around it is written into the code (CWE-798) | Log in with it | Accounts of the server, without a way around |
| KT-ACC-02 | Password, token or check value is compared with ==, which takes longer the more is right (CWE-208) | Measure the time | MessageDigest.isEqual |
| KT-ACC-03 | Password is stored as it is, or with a quick hash (CWE-916) | Look at the stored value | Argon2, bcrypt, or PBKDF2 with many rounds |
| KT-ACC-04 | Token (JWT) is only read and not checked: decode without verify, none, or without issuer and end (CWE-347) | Change one letter in the token | verify with the key, issuer, audience and end |
| KT-ACC-05 | Login or PIN without a limit for wrong tries (CWE-307) | Try 1,000 wrong ones | A limit and a pause |
| KT-ACC-06 | Right or limit is checked only in the app; the server or controller takes everything (CWE-602) | Send the request without the app | Check it where the command is done |
| KT-ACC-07 | Login or token has no end, or stays valid after logout (CWE-613) | Use it after logout | A short time, and an end at the server |
| KT-ACC-08 | Role or name comes from the request, a header or a setting on the phone (CWE-287) | Send role=admin | From the checked login |
| KT-ACC-09 | Command or change is not recorded with person, device, time, old and new value (CWE-778) | Send one and look for the record | A record at the server that nobody can change |

## Network

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-NET-01 | Data or logins go over the network without encryption: http, ws, tcp, ftp (CWE-319) | Record the network of the test zone | https, wss, tls |
| KT-NET-02 | Service listens on all addresses (CWE-1327) | Call it from the other network | The address of one network |
| KT-NET-03 | Connection or client without a time limit; one dead partner stops it (CWE-833) | Leave the partner out | connectTimeout, readTimeout, callTimeout, soTimeout |
| KT-NET-04 | Read gives fewer bytes than asked for, and nobody looks at the number (CWE-754) | Send the message in two parts | readFully, readExactly, or a loop |
| KT-NET-05 | Data from UDP, broadcast or discovery is trusted without a check of the sender (CWE-346) | Send it from another device | A signature, or ask back over TLS |
| KT-NET-06 | Status of an HTTP answer is not checked; an error page is taken for data (CWE-754) | Answer with 500 | isSuccessful, expectSuccess |
| KT-NET-07 | Name or address of the caller decides about a right (CWE-350) | Use another address | A login or certificate |
| KT-NET-08 | Android lets the app talk without encryption: usesCleartextTraffic, cleartextTrafficPermitted (CWE-319) | Inspection. Read the network settings of the app | false, and one named exception for a device that cannot do more |

## TLS, certificates and SSH

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-TLS-01 | Certificate is not checked: an own TrustManager that accepts all (CWE-295) | Use a wrong certificate | The trust store of the system, or an own authority |
| KT-TLS-02 | Name in the certificate is not checked: HostnameVerifier that gives true (CWE-297) | Use a certificate of another host | The default |
| KT-TLS-03 | Old TLS or SSL version, or weak ciphers (CWE-327) | Offer only TLS 1.2 and 1.3 and look | TLS 1.2 or 1.3 |
| KT-TLS-04 | Network settings of the app trust certificates that the user adds, or an old test authority (CWE-295) | Inspection. Read network_security_config.xml | Only system, or the authority of the plant |
| KT-TLS-05 | SSH takes every host key: StrictHostKeyChecking no, PromiscuousVerifier (CWE-322) | Use a server with another key | known_hosts |
| KT-TLS-06 | Socket of SSLSocketFactory without a check of the name (CWE-295) | Use a certificate of another host | endpointIdentificationAlgorithm = "HTTPS" |
| KT-TLS-07 | Pinned certificate without a second one or an end date; the app stops working when it changes (CWE-295) | Inspection. Read the pins and their dates | Two pins, and a plan |

## Cryptography

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-CRY-01 | Weak or broken cipher or hash for protection: DES, RC4, MD5, SHA-1 (CWE-327) | Inspection of the name, and compare with a known value | AES-GCM, SHA-256 |
| KT-CRY-02 | Cipher without a mode or with ECB; the same parts look the same (CWE-327) | Encrypt 32 equal bytes | AES/GCM/NoPadding |
| KT-CRY-03 | Fixed or repeated start value (IV, nonce) (CWE-329) | Encrypt the same text twice | SecureRandom for each message |
| KT-CRY-04 | Key is written into the code or made from a fixed text (CWE-321) | Search the finished app for it | Keystore, or a key from the server |
| KT-CRY-05 | Random, Math.random or a seed for a token, key or password (CWE-338) | Start it twice with the same seed | SecureRandom |
| KT-CRY-06 | Encrypted without a check for changes: CBC or CTR without a MAC (CWE-353) | Change one byte and decrypt | AES-GCM |
| KT-CRY-07 | Key or number of rounds too small: RSA 1024, PBKDF2 with 1,000 (CWE-326) | Read the numbers | RSA 3072, PBKDF2 with 600,000 and SHA-256 |
| KT-CRY-08 | Answer of a signature check is not used (CWE-347) | Change the data | if (!verify) throw |
| KT-CRY-09 | Checksum such as CRC32 is used as protection against people (CWE-353) | Change the data and the checksum | HMAC or a signature |

## Secrets

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-SEC-01 | Password, key or token in the code (CWE-798) | Search the finished app for it | From the server after login, Keystore, or a vault |
| KT-SEC-02 | Secret in gradle files, resources, manifest, properties or pipeline files (CWE-798) | Search the repository and the finished app | Environment or vault, and a new secret |
| KT-SEC-03 | Secret in BuildConfig, buildConfigField, resValue or strings.xml; everybody can read it in the app (CWE-522) | Unpack the app and read it | A secret for each person or device, from the server |
| KT-SEC-04 | Secret or personal data is written to the log (CWE-532) | Read the log | Leave it out |
| KT-SEC-05 | Secret in an address, where proxies and logs keep it (CWE-598) | Read the log of the server | A header or the body |
| KT-SEC-06 | Password that comes with the product or a well-known one (CWE-1392) | Try it on a test device | A new one at the first start |
| KT-SEC-07 | Private key or keystore file in the project (CWE-321) | Look for the file | Outside of the project, and a new key |

## Logging and debug code

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-LOG-01 | Text from outside goes into the log with its line breaks (CWE-117) | Pass a line break | Replace \r and \n |
| KT-LOG-02 | Logging of whole requests and answers is on in every version: HttpLoggingInterceptor BODY, Logging ALL (CWE-532) | Read the log of the release version | Only in debug, and without headers |
| KT-LOG-03 | Log.d, println or printStackTrace in the version for the plant (CWE-489) | Inspection. Read the log of the release version | A logger with levels, or remove it with R8 |
| KT-LOG-04 | Error is written without the exception or without which device and value (CWE-778) | Let it fail and read the line | log.error(e) { "device, value" } |
| KT-LOG-05 | Debug switch, test address or hidden screen is in the version for the plant (CWE-489) | Look for it in the finished app | Own code for debug builds |

## SCADA, operator apps and gateways

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-SCD-01 | Value from outside is written to a plant without a check of range and unit (CWE-20) | Send a value above and below the range | Limits for each tag, checked at the last place before the write |
| KT-SCD-02 | Command to a plant without a login or right on this way (CWE-862) | Call it without a login | Login, right and record for each command |
| KT-SCD-03 | Result of a write to a plant is not checked or read back (CWE-252) | Let the device refuse | Check the answer, and read back |
| KT-SCD-04 | Value is used without asking for its quality or age (CWE-754) | Take the sensor away | Quality and time with every value |
| KT-SCD-05 | Old value is shown or used as if it were live after the connection is lost (CWE-672) | Take the connection away for a minute | A time for each value, and a mark |
| KT-SCD-06 | App can write to many devices or a whole plant with one call (CWE-693) | Inspection. Read what one call can reach | One device, a list, and a second person |
| KT-SCD-07 | Device is chosen by its place in a list, its name or the last one used; the command reaches a wrong one (CWE-706) | Sort the list while the question is open | The number of the device with every command, shown in the question |
| KT-SCD-08 | Command and state come from different times: a screen that is not up to date sends the opposite (CWE-362) | Open two screens and use both | Send the wanted state and the state that was seen |
| KT-SCD-09 | Unit is not clear: °C and °F, bar and psi, %, or raw value and engineering value (CWE-1287) | Compare app and device | A type or name with the unit |
| KT-SCD-10 | Code of a SCADA or gateway module (Ignition, Kindling, Niagara) runs actions without a check of the role (CWE-693) | Call it as a person with few rights | The role check of the platform |
| KT-SCD-11 | Test or simulation mode writes to a real plant, or a fixed address of a real device stands in the code (CWE-1041) | Inspection. Read what the switch changes | Another address for tests, and a sign on the screen |

## Industrial and IoT protocols

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-PRT-01 | Modbus, S7, BACnet/IP, KNX or another protocol without a login is reached directly from a phone or office network (CWE-306) | Look where the packets go | A gateway with login and a list of what may be written |
| KT-PRT-02 | MQTT without TLS or a login (CWE-319) | Connect without a login | ssl:// with a login for each device |
| KT-PRT-03 | Command is stored in the broker (retain); it is done again at each connection (CWE-672) | Connect again and look | retain only for states |
| KT-PRT-04 | OPC UA with SecurityPolicy None, an anonymous login, or every certificate accepted (CWE-319) | Connect without a certificate | Basic256Sha256 or better, and a list of certificates |
| KT-PRT-05 | Bytes of a message are read without checking length, function code or address (CWE-130) | Send a short and a wrong answer | Check each field before use |
| KT-PRT-06 | Checksum, sequence number or transaction ID of an answer is not checked (CWE-354) | Change one byte, and answer twice | Check, and throw away |
| KT-PRT-07 | Order of the words or bytes, or the number type of a register, is guessed (CWE-1286) | Compare with a known value | From the list of the maker, and a test value |
| KT-PRT-08 | Register address is one off, or a mix of 40001 and 0 (CWE-193) | Read a known register | One way of counting, in one place |
| KT-PRT-09 | Value of several registers is read or written in several steps (CWE-662) | Change it in between | One request for all |
| KT-PRT-10 | Device is asked too often, or by every phone on its own (CWE-400) | Count the requests with ten phones | One reader that shares the values |
| KT-PRT-11 | Error answer of the protocol (Modbus exception, BACnet reject, OPC UA status) is taken for a value (CWE-754) | Ask for an address that does not exist | Check for the error first |

## Functional safety and control behavior

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-SAF-01 | App, script or service can write to a safety system, or switch a bypass, force or trip off (CWE-693) | Look at every way to it. A person for functional safety decides | No way from a phone. The safety system is changed only at its own tool |
| KT-SAF-02 | Interlock, trip or limit is checked or done in an app or a Kotlin service (CWE-693) | Take the app away and look at the plant | In the controller or safety system; the app only shows |
| KT-SAF-03 | Two commands that exclude each other can be sent at the same time, such as open and close, or forward and reverse (CWE-1041) | Send both | One command with one state, and an interlock in the controller |
| KT-SAF-04 | After an error, cancel or lost connection the output stays as it was (CWE-636) | Cut the connection while the output is on | A time limit in the controller that leads to the safe state |
| KT-SAF-05 | Emergency stop, alarm or limit depends on a phone, the network or a coroutine being in time (CWE-1088) | Load the phone, and take the network away | A wired stop, and the controller |
| KT-SAF-06 | Pulse, dose or movement ends only when the app sends the second command: on, delay, off (CWE-670) | End the app during the delay | A pulse with its length in one command to the controller |
| KT-SAF-07 | Alarm can be hidden, deleted or confirmed without a record or a reason (CWE-778) | Confirm one and look for the record | Person, time and reason, at the server |
| KT-SAF-08 | Output is written at the start of the app, screen or service, or with a default value (CWE-665) | Start the app during operation | Read first, and write only after a command |
| KT-SAF-09 | Command is done without asking for the state of the plant: running, local, maintenance, or somebody on site (CWE-754) | Send it in local mode | The controller checks the state; the app shows it first |
| KT-SAF-10 | Limit of a setpoint can be changed by the same person and on the same screen as the setpoint (CWE-693) | Raise the limit and then the value | Limits in the controller, and another role |
| KT-SAF-11 | Answer of an AI model, or a tool that an AI can call, writes to the plant without a person or a fixed limit in between (CWE-1384) | Inspection. Follow the value | Fixed limits in the controller, and a person who confirms |

## Packages

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-PKG-01 | Library in a version with a known weakness (CWE-1104) | Inspection. Read the notice of the maker | The version that repairs it |
| KT-PKG-02 | Library without further versions, or replaced by another one (CWE-1104) | Inspection. Look for the last version and the notice | The one that follows |
| KT-PKG-03 | Library without a fixed version: +, latest.release, a range, or SNAPSHOT (CWE-1357) | Inspection. Build it twice on different days | A fixed version, and dependency locking |
| KT-PKG-04 | Repository without encryption, open to everybody, or in an order in which a foreign package wins (CWE-829) | Inspection. Read the list | https, and content { includeGroup } |
| KT-PKG-05 | No checksums or signatures for packages and for Gradle itself (CWE-494) | Inspection. Look for verification-metadata.xml and distributionSha256Sum | gradle --write-verification-metadata sha256 |
| KT-PKG-06 | JAR or AAR file without a source in the project (CWE-829) | Inspection. Ask where it comes from | From a repository, with a version |
| KT-PKG-07 | Versions of Kotlin, its libraries, Compose or KSP that do not belong together (CWE-1104) | Inspection. Read the list of the maker | A BOM or a version catalog |
| KT-PKG-08 | Compiler or Gradle plugin from an unknown source; it runs on every computer that builds (CWE-1357) | Inspection. Read who makes it | A fixed version from the maker |

## Builds, signing and pipelines

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-BLD-01 | Release version is built with debuggable, without shrinking, or signed with the debug key (CWE-489) | Inspection. Read the build file and the finished app | Own keys, isMinifyEnabled, isDebuggable = false |
| KT-BLD-02 | Passwords for signing stand in the build file (CWE-522) | Inspection. Read signingConfigs | Environment, or a file outside of the project |
| KT-BLD-03 | Rule for R8 keeps everything (-keep class **), hides warnings (-dontwarn **), or is missing for reflection (CWE-1104) | Inspection. Build the release version and run it | Rules for what is needed |
| KT-BLD-04 | Script is fetched and run during the build: curl and sh, apply from a http address (CWE-829) | Inspection. Read what is run | A fixed copy with a checksum |
| KT-BLD-05 | Container runs as root, with a floating image, or with secrets inside (CWE-250) | Inspection. Read the Dockerfile | USER, a fixed version with a digest |
| KT-BLD-06 | Pipeline uses steps without a fixed version, or gives secrets to foreign changes (CWE-1357) | Inspection. Read the pipeline | A fixed commit, and few rights |
| KT-BLD-07 | Warnings or checks are switched off for the whole build: allWarningsAsErrors false, abortOnError false, ignoreFailures (CWE-703) | Inspection. Switch it on and look | Switch them on, and a list of exceptions |

## Finished apps and compiled files

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-APK-01 | Finished app is debuggable, for tests only, or signed with a debug or old key (v1 only) (CWE-489) | Inspection. Read the manifest and the signature | A release build with v2 or newer and an own key |
| KT-APK-02 | Finished app has open parts, clear text or backup that the source does not show; a library added them (CWE-926) | Inspection. Compare the manifest inside with the source | tools:node="remove", or a permission |
| KT-APK-03 | Finished file contains old libraries or an old version of Kotlin (CWE-1104) | Inspection. Read the versions inside | Build it again |
| KT-APK-04 | Secret, key or address of a plant in the finished file (CWE-798) | Inspection. Read the texts inside | Take it out, and use a new secret |
| KT-APK-05 | Native library without protection, with a known weakness, or not for 16 KB pages (CWE-1104) | Inspection. Read the parts of the file | Build it again with a new NDK |
| KT-APK-06 | Compiled file without a source in the project; nobody can say what it does (CWE-1104) | Inspection. Read its functions and texts | Ask for the source |

## Legacy backlog: old versions, functions and settings

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-OLD-01 | Version of Kotlin that gets no more repairs (CWE-1104) | Inspection. Read the build file | A version with support |
| KT-OLD-02 | Version of Java, Gradle, the Android plugin or the build tools without support (CWE-1104) | Inspection. Read the build files | A version with support |
| KT-OLD-03 | Language feature or function that is gone or changes in a newer version of Kotlin (CWE-477) | Build it with the new version | The new form |
| KT-OLD-04 | Kotlin Android Extensions (kotlinx.android.synthetic), Anko, kapt only parts, or another retired plugin (CWE-477) | Inspection. Read the build file | View binding, Compose, KSP |
| KT-OLD-05 | Coroutines from the time of experiments (kotlin.coroutines.experimental), or old channel functions such as offer and poll (CWE-477) | Build it with the new version | kotlinx.coroutines 1.x, trySend |
| KT-OLD-06 | Old Android function: AsyncTask, startActivityForResult, IntentService, onBackPressed, Handler() (CWE-477) | Run it on the newest Android | Coroutines, Activity Result, WorkManager |
| KT-OLD-07 | Android version of the device without security repairs, or an app that needs it (CWE-1104) | Inspection. Read minSdk and the version of the devices | New devices, or a separated network |
| KT-OLD-08 | Old login, map, push or cloud service that was switched off or will be (CWE-477) | Inspection. Read the notice of the maker | The service that follows |
| KT-OLD-09 | Old way to build for other platforms: Kotlin/JS legacy compiler, old Native memory, Kotlin Synthetics, JVM target 1.6 (CWE-1104) | Inspection. Read the build files | IR compiler, new memory, JVM 11 or later |

## Settings of the running service or device

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-RUN-01 | Service is started with debugging open (jdwp), JMX without a login, or development mode of Ktor or Spring (CWE-489) | Inspection. Read the start command | Without it, or only local |
| KT-RUN-02 | Service runs as root or administrator, or its unit file has no limits (CWE-250) | Inspection. Read the unit file | An own user, NoNewPrivileges, ProtectSystem |
| KT-RUN-03 | Service has no limit for memory, restarts or log files (CWE-400) | Inspection. Read the start command | -Xmx, Restart with a pause, rotation |
| KT-RUN-04 | Setting of the server that opens more than needed: actuator, h2, show errors, cors * (CWE-1188) | Inspection. Read application.yaml or application.conf | Only what is needed |
| KT-RUN-05 | Device of the plant runs without an owner: no management (MDM), lock, update or list of apps (CWE-1059) | Inspection. Ask who manages the devices | Managed devices with lock task mode |

## Quality and maintainability

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-QLT-01 | Function is too long, too deep or has too many ways to be tested (CWE-1121) | Inspection. Count the ways | Parts with one task each |
| KT-QLT-02 | Code that nobody calls, or that is switched off as a comment (CWE-1164) | Inspection. Look for a caller | Remove it |
| KT-QLT-03 | The same code stands in several places; a repair reaches only one (CWE-1041) | Inspection. Compare them | One function |
| KT-QLT-04 | TODO, FIXME or HACK in code that commands, checks or protects (CWE-546) | Inspection. Read what is missing | Finish it, or a written decision |
| KT-QLT-05 | Letters that look alike or turn the direction of the text (CWE-1099) | Inspection. Show the hidden letters | Remove them |
| KT-QLT-06 | Number without a name or unit decides about time, limits or addresses (CWE-1106) | Inspection. Ask what it means | const val with the unit |
| KT-QLT-07 | Test without a check, a test that is switched off, or that depends on the time (CWE-1053) | Inspection. Break the code and run the test | A check, and a fixed clock |
| KT-QLT-08 | File could not be read as a whole; the rest is not checked (CWE-710) | Inspection. Read the place | Correct the file, or check it by hand |
| KT-QLT-09 | Checks of detekt, ktlint or lint are switched off for a file or the project (CWE-1085) | Inspection. Read what and why | Switch them on, and a list of exceptions |
| KT-QLT-10 | Several devices, screens or tasks in one object that all can change (CWE-1061) | Inspection. Read who changes what | One owner for each state |

## Other analyzers

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| KT-ANA-01 | Another analyzer found something that no check here covers (CWE-710) | Read the text of the analyzer | As the analyzer says |
