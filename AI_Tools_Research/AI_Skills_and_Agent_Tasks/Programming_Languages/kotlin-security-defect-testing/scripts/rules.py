#!/usr/bin/env python3
"""Every check in one table: weakness, how to prove it, how to repair it, and how serious it is by nature.

  python3 rules.py            list the checks
  python3 rules.py --write    rebuild references/checks.md and references/coding-standards.md from this table

kind: run      outside input here can take over the program, or do something it must not do
      expose   a security control or data is weak
      rely     reliability, logic or portability
proof: T = needs a test (prove.py), I = settled by reading the line, the build, the setting or the finished app
The last column names the nearest rules of detekt, of Android lint or of the Kotlin compiler, where there is one.
"""
import os
import re
import sys

GROUPS = {"NUL": "Null and values from Java", "EXC": "Exceptions and results", "NUM": "Numbers and sizes", "STR": "Text and patterns", "TIM": "Time and dates", "COL": "Lists, maps and sequences",
          "CLS": "Classes, equality and data classes", "CTL": "Control flow and functions such as let and apply", "JSN": "JSON, XML and other stored data", "COR": "Coroutines", "FLW": "Flows and channels",
          "THR": "Threads, locks and shared data", "RES": "Files, connections and listeners", "JVA": "Border to Java, reflection and scripts", "NAT": "Kotlin/Native, iOS, browser and C", "AND": "Android: open parts, messages and rights",
          "UIS": "Screens", "WVW": "Web views and links", "STO": "Storage, keys and backup on the device", "BLE": "Bluetooth, NFC, USB and serial", "BGW": "Work in the background and lost connections",
          "FIL": "File paths and archives", "CMD": "Commands and programs", "SQL": "Databases", "INJ": "Other places where text becomes an instruction", "WEB": "Web servers",
          "ACC": "Logins, sessions and rights", "NET": "Network", "TLS": "TLS, certificates and SSH", "CRY": "Cryptography", "SEC": "Secrets",
          "LOG": "Logging and debug code", "SCD": "SCADA, operator apps and gateways", "PRT": "Industrial and IoT protocols", "SAF": "Functional safety and control behavior", "PKG": "Packages",
          "BLD": "Builds, signing and pipelines", "APK": "Finished apps and compiled files", "OLD": "Legacy backlog: old versions, functions and settings", "RUN": "Settings of the running service or device", "QLT": "Quality and maintainability",
          "ANA": "Other analyzers"}
TABLE = """
NUL-01|CWE-476|rely|T|!! on a value that can be null: from a map, a search, a stored setting or another device; the app ends there|Leave the value out|?: with a safe way out, or requireNotNull with a text that names the value|detekt UnsafeCallOnNullableType, MapGetWithNotNullAssertionOperator
NUL-02|CWE-476|rely|T|Result of a Java function that can be null is used as if it were always there; Kotlin cannot see it|Take the case in which Java gives null|Write the type with ?, and handle null|detekt HasPlatformType
NUL-03|CWE-476|rely|T|Value of a Java function is stored in a type without ?; it throws at once when Java gives null|Take the case in which Java gives null|The type with ?, and a check|
NUL-04|CWE-908|rely|T|lateinit value is read on a way on which nobody has set it|Call it before the start, or after a restart of the screen|A value from the constructor, or ::name.isInitialized|detekt LateinitUsage
NUL-05|CWE-476|rely|T|Cast with as to a type without ? of a value that can be null or another type; it throws|Pass null and another type|as?, and handle null|detekt UnsafeCast, NullableToStringCall
NUL-06|CWE-754|rely|T|A missing value becomes 0, false or an empty text with ?: or orEmpty, and is then used as a measurement, setpoint or permission|Leave the value out and look at what is written|Stop, and say which value is missing|
NUL-07|CWE-754|rely|T|A command or a stored value is silently skipped with ?. when the object is missing; nobody learns that nothing was done|Take away the connection and send the command|Report it when the object is null|
NUL-08|CWE-697|rely|T|Text of a value that can be null is shown or stored with toString() or a template; it becomes the word null|Leave the value out|?: with a text that says "no value"|detekt NullableToStringCall
NUL-09|CWE-476|rely|T|Two reads of a changeable field: checked in the first, used in the second with !!; another thread sets it to null in between|Set it to null between the two reads|val local = field, then check and use local|detekt NullCheckOnMutableProperty
NUL-10|CWE-476|rely|T|Value from a function of the platform that gives null without a sender or a service, such as an extra of an Intent or a system service, is used with !!|Start it without the extra|Check, answer, and end the screen|
NUL-11|CWE-665|rely|T|Property of a class is used by init or by another property above the line where it gets its value; it is still null or 0|Create the object|Move it up, or use by lazy|detekt PropertyUsedBeforeDeclaration
NUL-12|CWE-665|rely|T|Constructor of an open class calls a function that a class below replaces; its properties are still null|Create an object of the class below|Call it after the creation, or make it final|
EXC-01|CWE-390|rely|T|Exception is caught and nothing is done|Let the call fail and look at what the program says|Handle it, or do not catch it|detekt EmptyCatchBlock, SwallowedException
EXC-02|CWE-390|rely|T|Exception is only written to the log, and the program goes on as if it had worked|Let the call fail and look at the next step|Return, retry, or tell the caller|
EXC-03|CWE-396|rely|T|Throwable or Error is caught, also lack of memory and defects of the program|Throw an OutOfMemoryError in the block|Catch what can be handled|detekt TooGenericExceptionCaught
EXC-04|CWE-755|rely|T|Exception, runCatching or catch takes the CancellationException of a coroutine; it goes on although it was told to stop|Cancel it in the middle and look whether it goes on|catch (e: CancellationException) { throw e } first, or catch a nearer type|detekt SuspendFunSwallowedCancellation
EXC-05|CWE-252|rely|T|Result of runCatching or of a function with Result is not looked at; the failure is gone|Let the call fail|onFailure, getOrElse or getOrThrow|detekt IgnoredReturnValue, compiler RETURN_VALUE_NOT_USED
EXC-06|CWE-390|rely|T|Failure becomes null, false or an empty list, and the caller cannot tell it from a true answer|Let the call fail and compare with an empty answer|Result, a sealed class, or let the exception pass|
EXC-07|CWE-755|rely|T|New exception without the first one as its cause|Let the call fail and read the report|Pass e as cause|detekt ThrowingExceptionsWithoutMessageOrCause
EXC-08|CWE-584|rely|T|return or throw in finally hides the exception and the result|Let the block fail|No return and no throw in finally|detekt ReturnFromFinally, ThrowingExceptionFromFinally
EXC-09|CWE-248|rely|T|Number or enum is made from outside text with toInt, toDouble, valueOf or enumValueOf without a way out; it throws|Pass abc, an empty text and a name that does not exist|toIntOrNull, entries.find, and an answer|
EXC-10|CWE-617|rely|T|assert checks something that must hold; it does nothing without -ea and on Android|Run it without -ea with a wrong value|require, check, or an answer|
EXC-11|CWE-248|rely|T|TODO(), error() or a not-null check in a way that can be reached in service; it ends the app|Take that way|Write the missing part, or answer safely|detekt NotImplementedDeclaration
EXC-12|CWE-705|rely|T|exitProcess, System.exit, killProcess or halt in a library, service or screen; nothing is put into a safe state|Run that path and look at files and outputs|Return an error, and end in main|detekt ExitOutsideMain
EXC-13|CWE-248|rely|T|Exception that Java code must catch is not announced: @Throws is missing on a function that Java calls|Call it from Java with catch|@Throws(IOException::class)|
EXC-14|CWE-460|rely|T|State is changed in steps, and an exception in the middle leaves it half done|Let the second step fail and look at the state|Prepare first, change at the end, or undo in catch|
EXC-15|CWE-754|rely|T|Result of a call that says whether it worked is not looked at: delete, mkdirs, commit, tryLock, offer, waitFor|Let it fail|Check it, and report|compiler RETURN_VALUE_NOT_USED, lint CheckResult
EXC-16|CWE-835|rely|T|Tries again at once and without end after an error; it loads the device and the network|Keep the other side away and count the tries|A limit, and a pause that grows|
EXC-17|CWE-460|rely|T|use, close or unlock is missing on the way of the exception|Let the call in between fail|use { }, withLock { } or finally|
EXC-18|CWE-755|rely|T|Handler for all exceptions keeps the process alive after a failure that nobody understands|Throw in a thread and look at what goes on|Report, safe state, and end|
NUM-01|CWE-190|rely|T|Calculation with a value from outside can overflow; Kotlin goes on with the wrong number|Pass values near the end of the range|Math.addExact and its family, or check the range first|
NUM-02|CWE-197|rely|T|Value from outside is cut off with toInt, toShort or toByte|Pass a value above the smaller range|Check the range first|
NUM-03|CWE-190|rely|T|Product is calculated as Int and only then becomes Long, such as days * 86400000|Use values above the smaller range|Make one side Long first|
NUM-04|CWE-369|rely|T|Division or remainder by a value that can be zero; whole numbers throw, decimal numbers become infinite|Pass zero|Check it first, and say what the result is then|
NUM-05|CWE-681|rely|T|Whole numbers are divided, and the result is then used as a decimal number|Divide 1 by 2|a.toDouble() / b|
NUM-06|CWE-1077|rely|T|Decimal numbers compared with == or !=|Compare 0.1 + 0.2 with 0.3|abs(a - b) < limit|
NUM-07|CWE-754|rely|T|Number from text or a device is not checked for NaN or infinity, and then used as a limit, setpoint or money|Pass NaN and Infinity|isFinite(), then the range|
NUM-08|CWE-682|rely|T|Comparison with NaN, which is always false or depends on the type|Run the line|isNaN()|
NUM-09|CWE-194|rely|T|Byte of a device used as a number without "and 0xFF" or toUByte; values above 127 become negative|Send 0x80 and 0xFF|toUByte().toInt(), or and 0xFF|
NUM-10|CWE-783|rely|T|shl, shr, and, or without brackets beside + or ==; Kotlin calculates + first and == last|Use 0x12 and 0x34|Brackets around each step|
NUM-11|CWE-681|rely|T|Decimal number becomes a whole number that cannot hold it; NaN becomes 0, large values become the largest number|Pass 1e20, -1 and NaN|Check the range first|
NUM-12|CWE-682|rely|T|toInt cuts off the digits after the point where rounding was meant|Convert 2.9|roundToInt()|
NUM-13|CWE-1339|rely|T|Money or a counted amount in Double or Float|Add 0.1 ten times|BigDecimal, or whole cents|
NUM-14|CWE-682|rely|T|BigDecimal made from a Double, compared with ==, or divided without a rule for rounding|Divide 1 by 3, and compare 1.0 with 1.00|From text, compareTo, and a RoundingMode|
NUM-15|CWE-1335|rely|T|Shift by as many bits as the type has, or more; the count starts again at 0|Run it|Correct the number, or use Long|
NUM-16|CWE-191|rely|T|Subtraction of UInt, ULong, UShort or UByte goes below zero and becomes very large|Pass a smaller first value|Compare first, or use a signed type|
NUM-17|CWE-570|rely|I|Comparison that is always true or always false for these types or values|Inspection. Read the line|Compare with what was meant|compiler SENSELESS_COMPARISON
NUM-18|CWE-190|rely|T|abs of the smallest number, or a negative remainder, is used as a position|Pass Int.MIN_VALUE|Math.floorMod, or mod()|
NUM-19|CWE-595|rely|T|Numbers compared with ===; it asks for the same object and fails above 127|Compare 1000 with 1000 as Int?|==|compiler DEPRECATED_IDENTITY_EQUALS
STR-01|CWE-129|rely|T|Text is cut or read at a position without checking its length; it throws|Pass a shorter text|getOrNull, take, drop, substringAfter, or check the length|
STR-02|CWE-129|rely|T|Part of split is read without checking how many there are; it throws|Pass a text without the separator|getOrNull, or check size|
STR-03|CWE-129|rely|T|Result of indexOf is used as a position without checking for -1|Pass a text without the mark|Check for -1, or substringBefore and substringAfter|
STR-04|CWE-474|rely|T|Text is changed or formatted with the language of the device: String.format, or lowercase of Java; numbers get a comma and an i changes|Set the device to Turkish and German|Locale.ROOT for machines, the language of the user for people|lint DefaultLocale, detekt ImplicitDefaultLocale
STR-05|CWE-625|expose|T|Check with a regular expression that does not cover the whole text: containsMatchIn or find|Pass good text with something added|matches, or matchEntire|
STR-06|CWE-1333|expose|T|Regular expression whose time explodes, on text from outside|Pass 30 and 60 letters that almost fit|A pattern without nested repeats, and a limit for the length|
STR-07|CWE-625|expose|T|Text from outside used as a regular expression|Pass ( and a slow pattern|Regex.escape, or a fixed list|
STR-08|CWE-1050|rely|T|Regular expression is made again in each round or call|Measure the time|One val outside|
STR-09|CWE-838|rely|T|Bytes become text, or text becomes bytes, with the character set of the machine or a wrong one|Use a name with ä and €, on Windows with Java 8 to 17|Charsets.UTF_8 on both sides|
STR-10|CWE-116|rely|T|Bytes of a key, hash or message are made into text without an encoding; bytes get lost|Compare bytes, text and bytes again|Base64 or toHexString|
STR-11|CWE-1046|rely|T|Text built with += in a loop; the time grows with the square of the length|Measure 10,000 and 20,000 rounds|buildString|
STR-12|CWE-685|rely|T|Format and values do not fit: too few values, or another kind|Run the line|One value of the right kind for each place, or a template|lint StringFormatInvalid
STR-13|CWE-134|rely|T|Text from outside used as the format of String.format or a logger|Pass %s%s%d|A fixed format, with the text as a value|
STR-14|CWE-682|rely|T|Letter becomes its code with toInt or .code where its value as a number was meant|Pass 7|digitToInt()|
STR-15|CWE-252|rely|T|Result of a function that gives a new text, list or date is thrown away; the old one does not change|Run it and look at the value|Store the result|detekt IgnoredReturnValue, compiler RETURN_VALUE_NOT_USED
STR-16|CWE-135|rely|T|Dollar sign in a text that Kotlin takes as the begin of a value, or that is missing: "$name.field" and "{name}"|Print the text|${name.field}|
STR-17|CWE-697|rely|T|Texts of people or devices are compared with ==, although large and small letters or spaces may differ|Pass Open, OPEN and "open "|equals(ignoreCase = true), trim|
TIM-01|CWE-682|rely|T|Duration or timeout calculated from the clock of the device; it jumps when the clock is set|Set the clock back during the run|SystemClock.elapsedRealtime, System.nanoTime or measureTime|
TIM-02|CWE-682|rely|T|Seconds and milliseconds mixed up in a delay, timeout or time stamp|Measure the wait|10.seconds, or a name with the unit|
TIM-03|CWE-682|rely|T|Date and time without a zone, or in the zone of the device, sent or stored for others|Set the device to another zone|Instant, or OffsetDateTime with a zone|
TIM-04|CWE-682|rely|T|Date pattern with YYYY, hh, mm or DD in the wrong place|Format December 31, 13:05|yyyy, HH, MM, dd|lint WeekBasedYear, SimpleDateFormat
TIM-05|CWE-362|rely|T|SimpleDateFormat, DecimalFormat or Calendar shared by several threads|Use it from four threads|DateTimeFormatter, or one for each call|
TIM-06|CWE-682|rely|T|A day counted as 24 hours; on two days of the year it is not|Use the night of the change to summer time|plusDays(1) with a zone|
TIM-07|CWE-474|rely|T|Date pattern or number format without a language; the text changes with the settings of the device|Set the device to Arabic|Locale.ROOT for machines|lint SimpleDateFormat
TIM-08|CWE-20|rely|T|Time stamp of a value from outside is taken over without asking whether it is old, missing or in the future|Send a time of last year and one of next year|Check the age, and mark the value|
TIM-09|CWE-754|rely|T|Date from outside is read without a way out for a wrong text; it throws|Pass 31.02. and an empty text|catch DateTimeParseException, and answer|
COL-01|CWE-129|rely|T|Entry of a list or array is read with a position from outside or without a check; it throws|Pass -1 and the size|getOrNull, and handle null|
COL-02|CWE-754|rely|T|first, last, single, max, min, reduce or average of a list that can be empty; it throws or gives NaN|Use an empty list|firstOrNull, maxOrNull, and handle null|
COL-03|CWE-193|rely|T|Loop goes one step too far: 0..size instead of indices, until size or ..<|Run it with one entry|indices, or 0..<size|
COL-04|CWE-835|rely|T|Range that counts down with ..; the loop never runs|Run it|downTo|detekt InvalidRange
COL-05|CWE-664|rely|T|List or map is changed while a loop goes over it; it throws ConcurrentModificationException|Remove an entry in the loop|removeAll, removeIf, or a copy|
COL-06|CWE-374|rely|T|Changeable list of the class is handed out as List; the caller sees changes, and can cast and change it|Change it from outside|toList()|detekt DoubleMutabilityForCollection
COL-07|CWE-252|rely|T|map, filter, sorted, plus or another function that gives a new list is called without using the result|Run it and look at the list|Store the result, or forEach|detekt IgnoredReturnValue, compiler RETURN_VALUE_NOT_USED
COL-08|CWE-1100|rely|T|Sequence without a last step such as toList or forEach; nothing runs|Run it and look for the effect|toList, forEach|
COL-09|CWE-754|rely|T|getValue, or [ ] with !!, for a key from outside that is not there|Ask for a key that does not exist|get and handle null|
COL-10|CWE-770|rely|T|List, map or cache that lives as long as the app only grows|Add for a while and measure the memory|A limit, or LruCache|
COL-11|CWE-697|rely|T|Two lists put together with zip; the longer one is cut without a word|Use lists of 3 and 4|require(a.size == b.size)|
COL-12|CWE-1023|rely|T|associateBy, toMap or associate with the same key twice; the first entry is gone without a word|Use two entries with the same key|groupBy, or check the size|
COL-13|CWE-697|rely|T|Arrays compared with ==, or used as a key or in a data class; it asks for the same object|Compare two arrays with the same content|contentEquals, or List|compiler ARRAY_EQUALITY_OPERATOR_CAN_BE_REPLACED_WITH_CONTENT_EQUALS
COL-14|CWE-561|rely|T|Asks a list for a value of another type; the answer is always no|Run it|The right type|
COL-15|CWE-789|rely|T|Size of an array, list or buffer comes from outside without an upper limit|Pass 2,000,000,000 and -1|Check the size against a limit first|
COL-16|CWE-1050|rely|T|remove, contains or add at the front of a large list inside of a loop; the time grows with the square|Measure 10,000 and 20,000 entries|A set, a map, or ArrayDeque|
CLS-01|CWE-581|rely|T|equals without hashCode, or the other way round|Put two equal objects into a set|Both, or a data class|detekt EqualsWithHashCodeExist
CLS-02|CWE-1025|rely|T|Data class with a property outside of its brackets; equals, hashCode, copy and toString ignore it|Compare two objects that differ only there|Put it into the brackets, or write equals|detekt DataClassContainsFunctions
CLS-03|CWE-374|rely|T|Data class with var or a changeable list; copy shares it, and a key in a map gets lost|Copy it, change one, and look at the other|val and List|detekt DataClassShouldBeImmutable
CLS-04|CWE-200|expose|T|Data class with a password, key or token; toString writes it into every log|Print the object|Own toString, or a class for secrets|
CLS-05|CWE-704|rely|T|Values of a data class are taken apart by their order, or two values of the same type stand side by side; they get mixed up|Swap two fields in the class|Named access, or a value class for each|
CLS-06|CWE-628|rely|T|Call with several values of the same type or true and false without names; two of them are swapped|Compare the names in the call with those of the function|Names in the call|
CLS-07|CWE-674|rely|T|Property that reads or sets itself in get or set; it calls itself without an end|Read it|field|
CLS-08|CWE-772|rely|I|object or companion object keeps a connection, a screen or changeable data for the whole life of the app|Inspection. Read who changes it and when it ends|A class with an owner|
CLS-09|CWE-1025|rely|T|Comparison of a value with itself, or both sides of an assignment are the same, such as name = name|Run it|this.name = name|
CLS-10|CWE-595|rely|T|Values compared with === where the content was meant|Compare two equal objects|==|detekt AvoidReferentialEquality
CLS-11|CWE-374|rely|T|Default value or constant that can be changed is shared by all: an array or MutableList in a companion|Change it in one place and look in the other|A function that makes a new one|
CLS-12|CWE-1023|rely|T|compareTo or a comparator that subtracts, forgets equality, or gives other answers than equals|Sort Int.MIN_VALUE and 1|compareBy, compareValues|
CTL-01|CWE-478|rely|T|when over a value from outside without else, or with an else that does nothing; an unknown state passes without a word|Pass an unknown value|else that reports it, or a sealed class|compiler NO_ELSE_IN_WHEN
CTL-02|CWE-478|rely|I|else in a when over a sealed class or an enum of the project; a new state is taken for an old one, and the compiler cannot warn|Inspection. Add a state and build|Every state by name|detekt ElseCaseInsteadOfExhaustiveWhen
CTL-03|CWE-561|rely|T|Lambda is written but never called: { ... } as a statement, or = { ... } where { ... } was meant|Run it and look for the effect|Without =, or call it with ()|compiler UNUSED_LAMBDA_EXPRESSION
CTL-04|CWE-670|rely|T|return inside of forEach, let or another { ... } leaves the whole function, or only one round, against the meaning|Run it with three entries|return@forEach, a for loop, or a label|detekt LabeledExpression
CTL-05|CWE-670|rely|T|x?.let { ... } ?: run { ... }: the second part also runs when the first one gives null|Let the first part give null|if and else|
CTL-06|CWE-570|rely|I|The same condition twice, or two branches that do the same|Run both cases|Correct the second one|compiler DUPLICATE_BRANCH_CONDITION_IN_WHEN
CTL-07|CWE-835|rely|T|Loop whose condition never changes inside|Run it with a time limit|A condition that ends it|
CTL-08|CWE-674|rely|T|Function that calls itself without an end, or as deep as outside data says|Pass data nested 100,000 times|A limit for the depth, or a loop|
CTL-09|CWE-664|rely|T|this, it or a name means another object than expected: apply inside of apply, or it inside of it|Run it and look which object changed|A name for each: also { user -> }|detekt NestedScopeFunctions
CTL-10|CWE-480|rely|T|and, or, xor instead of && and \\|\\|: both sides are always calculated|Pass null in the first part|&& and \\|\\||
CTL-11|CWE-484|rely|I|Code behind return, throw or a call that never comes back|Inspection. Read the lines|Move or remove it|detekt UnreachableCode, compiler UNREACHABLE_CODE
CTL-12|CWE-480|rely|T|Condition is the wrong way round or joined with the wrong operator, such as x != a \\|\\| x != b|Run each case|&& for "none of them"|
CTL-13|CWE-484|rely|T|takeIf, takeUnless or ifEmpty is used the wrong way round, or its null is not handled|Run both cases|if and else|
JSN-01|CWE-476|rely|T|Gson, Moshi without Kotlin support or another Java reader fills a class without its default values; a value without ? becomes null|Leave a field out, and read it|kotlinx.serialization, KotlinJsonAdapterFactory, jackson-module-kotlin, or fields with ?|
JSN-02|CWE-754|rely|T|Missing field gets 0, false or an empty text as default, and nobody can tell it from a sent value; a setpoint or permission becomes 0|Leave the field out|A field with ? and a check|
JSN-03|CWE-20|expose|T|ignoreUnknownKeys, isLenient or coerceInputValues hides wrong names and values in data that commands something|Send a wrong field name|Strict for commands|
JSN-04|CWE-20|rely|T|Values from JSON are used without checking their range or meaning|Send -1, 1e9 and an empty text|require in init, and an answer|
JSN-05|CWE-502|run|T|Java serialization, XMLDecoder, XStream, Kryo or SnakeYAML makes objects from outside data|Send an object of another class|JSON or protobuf, with fixed classes|
JSN-06|CWE-502|run|T|Class name in the data decides which object is made: default typing of Jackson, or a polymorphic reader that is open|Send another class name|Sealed classes, or a fixed list|
JSN-07|CWE-116|run|T|JSON, XML, YAML or CSV is put together from text|Pass a value with " and a line break|A writer such as Json.encodeToString|
JSN-08|CWE-611|run|T|XML is read with outside entities or DTD switched on|Send a file with an entity that names another file|disallow-doctype-decl, or a reader without DTD|
JSN-09|CWE-400|rely|T|Data from outside is read without a limit for its size or depth|Send 1 GB, and 100,000 brackets|A limit before reading|
JSN-10|CWE-665|rely|T|Name of a field depends on the name in the code; shrinking with R8 or a rename changes it|Build the release version and read it|@SerialName, @SerializedName, @Json|
JSN-11|CWE-681|rely|T|Large numbers, IDs or decimal numbers lose digits on the way through Double or Float|Send 9007199254740993 and 0.1|Long, BigDecimal or text|
JSN-12|CWE-915|expose|T|Outside data goes straight into a stored object, with fields that only the program may set|Send role, id or price too|An own class for the request|
JSN-13|CWE-1023|rely|T|Enum from JSON or stored as its number; a new or moved entry breaks reading or means another state|Send an unknown name, and swap two entries|Names, and an entry UNKNOWN that is reported|
COR-01|CWE-833|rely|T|runBlocking on the screen thread, in a request, or inside of a coroutine; it stops everything until the work ends|Let the partner be slow|suspend, or launch in a scope|
COR-02|CWE-772|rely|T|GlobalScope, or an own CoroutineScope that nobody cancels; the work goes on after the screen or service is gone|Close it and look whether the work goes on|viewModelScope, lifecycleScope, or cancel in close|detekt GlobalCoroutineUsage
COR-03|CWE-1088|rely|T|Call that blocks, such as a file, socket, database, sleep or lock, in a coroutine on Main or Default|Let it be slow, and use the screen|withContext(Dispatchers.IO)|detekt SleepInsteadOfDelay, InjectDispatcher
COR-04|CWE-390|rely|T|Exception of async is lost or arrives in another place, because nobody calls await|Let it fail|await, or launch with a handler|
COR-05|CWE-755|rely|T|try around launch or async; the exception does not come there|Let the inside fail|try inside of launch, or supervisorScope and a handler|
COR-06|CWE-705|rely|T|One failed child stops all others, because the scope has no SupervisorJob or supervisorScope|Let one of three fail|SupervisorJob, and a report for each|
COR-07|CWE-672|rely|T|Job() or SupervisorJob() passed to launch, async or withContext; cancel of the scope does not reach it any more|Cancel the scope and look whether it goes on|Without it, or supervisorScope|
COR-08|CWE-835|rely|T|Long loop in a coroutine without delay, yield, ensureActive or isActive; it cannot be stopped|Cancel it in the middle|ensureActive() in each round|
COR-09|CWE-459|rely|T|Clean-up in finally that waits (suspend) without NonCancellable; it is skipped when the coroutine was cancelled, and the output stays on|Cancel it and look whether the output goes off|withContext(NonCancellable)|
COR-10|CWE-362|rely|T|Shared value is read, changed and written by several coroutines, also on Dispatchers.Default|Run it from 100 coroutines and count|Mutex, atomic update, or one owner|
COR-11|CWE-672|rely|T|Steps that belong together, such as start and stop of an output, can be cut in two by a cancel or a timeout|Cancel it between the two steps|try and finally with NonCancellable|
COR-12|CWE-754|rely|T|withTimeout throws and nobody expects it, or its result null is taken for an answer|Let the time run out|catch TimeoutCancellationException, or handle null|
COR-13|CWE-770|rely|T|One coroutine for each message or entry from outside, without a limit|Send 100,000|Semaphore, limitedParallelism, or a channel with workers|
COR-14|CWE-362|rely|T|Screen is changed from a thread that is not the main thread|Run it and look for CalledFromWrongThreadException|withContext(Dispatchers.Main), or runOnUiThread|lint WrongThread
COR-15|CWE-755|rely|T|suspendCoroutine around a callback: no way to cancel, a way on which nobody resumes, or resume twice|Let the partner stay silent, and let it answer twice|suspendCancellableCoroutine with invokeOnCancellation|
COR-16|CWE-833|rely|T|Waits for an answer of a device or server without a time limit|Leave the partner out|withTimeout, and a safe result|
COR-17|CWE-667|rely|T|Lock of Java or synchronized is held across a point that waits (suspend); another thread goes on without it|Run it on Dispatchers.Default|Mutex.withLock|compiler SUSPENSION_POINT_INSIDE_CRITICAL_SECTION
COR-18|CWE-833|rely|T|Mutex is locked again by a function called inside of withLock; it waits for itself|Call it with a time limit|One function that expects the lock, and one that takes it|
COR-19|CWE-705|rely|T|main or a script ends without waiting for its coroutines|Run it and look at what is missing|join, or coroutineScope|
COR-20|CWE-764|rely|T|Endless work is started again while the earlier one still runs; both ask, count or send|Call it twice, and count what arrives|Cancel the old job first, or leave when it is active|
FLW-01|CWE-1100|rely|T|Flow is built but never collected; nothing runs|Run it and look for the effect|collect or launchIn|
FLW-02|CWE-223|rely|T|Values are dropped without a word: conflate, collectLatest, DROP_OLDEST, or StateFlow for alarms or commands|Send 100 quickly and count them|Channel or buffer that keeps all, and a count of what is lost|
FLW-03|CWE-223|rely|T|SharedFlow without replay or a listener, or tryEmit whose answer is not read; the event is gone|Send it before anybody listens|Channel, replay, or check the answer|
FLW-04|CWE-772|rely|T|callbackFlow without awaitClose, or whose awaitClose does not remove the listener|Collect and stop 100 times, and count the listeners|awaitClose { remove }|
FLW-05|CWE-755|rely|T|Exception in a flow ends it, and nobody restarts or reports it; the values stop coming|Let one value fail|catch, retryWhen with a limit, and a mark for old values|
FLW-06|CWE-664|rely|T|MutableStateFlow or MutableLiveData is given out, so everybody can change the state|Change it from outside|asStateFlow(), or a type without Mutable|
FLW-07|CWE-697|rely|T|List or object inside of a StateFlow is changed in place; it is equal to the old one, and nobody is told|Add an entry and look at the screen|value = value + entry, or update { }|
FLW-08|CWE-362|rely|T|StateFlow is read, changed and written in steps by several coroutines|Run it from 100 coroutines|update { }|
FLW-09|CWE-772|rely|T|Flow is collected in a screen without repeatOnLifecycle; it goes on in the background|Send the app to the background and count|repeatOnLifecycle, or collectAsStateWithLifecycle|
FLW-10|CWE-664|rely|T|Code behind collect of a flow that never ends; it is never reached|Run it with a time limit|One launch for each collect|
FLW-11|CWE-770|rely|T|Channel with no upper limit for data from outside|Send faster than it reads|A size, and a rule for what is lost|
FLW-12|CWE-833|rely|T|Channel that nobody closes, or that is closed while others still send|End the sender and look at the reader|close in finally by the only sender|
THR-01|CWE-362|rely|T|Variable is used by several threads or requests, and at least one writes, without a lock|Run it from four threads|A lock, an atomic type, or one owner|
THR-02|CWE-362|rely|T|HashMap, ArrayList or another type that is not made for it is shared by threads|Write from four threads|ConcurrentHashMap, or a lock|
THR-03|CWE-667|rely|T|Lock is not given back on one way out|Take that way and lock again|withLock { }|
THR-04|CWE-833|rely|T|Lock is held while waiting for the network, a file, a device or a pause|Let the partner be slow|Copy what is needed, unlock, then wait|
THR-05|CWE-833|rely|T|Two locks are taken in one order here and in the other order there|Run both ways at the same time|One order everywhere|
THR-06|CWE-366|rely|T|++, += or "check, then set" on a @Volatile or atomic value; two threads both do it|Count from many threads|incrementAndGet, updateAndGet, compareAndSet|
THR-07|CWE-662|rely|T|synchronized on a text, a number, a value that changes, or this of another object|Change the value while another thread waits|private val lock = Any()|
THR-08|CWE-764|rely|T|wait, notify or await of a condition without a loop or a time limit|Wake it without the condition|while (!ready), with a limit|
THR-09|CWE-609|rely|T|Object is made on first use without protection; two threads both make it|Call it from many threads at once|by lazy, or @Volatile with synchronized|
THR-10|CWE-390|rely|T|InterruptedException is swallowed; the thread cannot be stopped|Interrupt it|Thread.currentThread().interrupt(), or pass it on|
THR-11|CWE-770|rely|T|One thread for each request or message, or a pool without a limit or an end|Send 10,000|A fixed pool, and shutdown|
THR-12|CWE-390|rely|T|Exception in a thread, a Future or a planned task is lost; scheduleAtFixedRate never runs again|Let one round fail|try inside, and a report|
THR-13|CWE-572|rely|T|run() instead of start(), stop, suspend or resume of a thread|Run it and look at the name of the thread|start(), and a flag to end|
THR-14|CWE-820|rely|T|LazyThreadSafetyMode.NONE or a value in ThreadLocal used by several threads or coroutines|Call it from many threads|The default mode, or asContextElement|
RES-01|CWE-772|rely|T|File, stream, socket or cursor is not closed on every way out|Take that way many times and count the open files|use { }|lint Recycle
RES-02|CWE-772|rely|T|Answer of OkHttp, Ktor or a client is not closed; connections run out|Call it many times and count the connections|use { }|
RES-03|CWE-772|rely|T|Statement, result or connection of a database is not closed|Call it many times|use { }|
RES-04|CWE-460|rely|T|Transaction stays open or half done when a step fails|Let the second step fail|transaction { }, withTransaction, or rollback|
RES-05|CWE-772|rely|T|HTTP client, thread pool or database is made for each call|Call it many times and count the connections|One for the program|
RES-06|CWE-459|rely|T|Temporary file is not removed|Run it, also with an error, and look at the folder|try and finally with delete|
RES-07|CWE-401|rely|T|Listener, receiver, callback or sensor is registered and never taken away|Open and close it 100 times and count|Remove it in the matching function|
RES-08|CWE-404|rely|T|Important work is left to finalize, a Cleaner or onDestroy, which may never run|End the process|Do it at once, or in onStop|
RES-09|CWE-672|rely|T|Something is used after its use block or after close, such as a lazy sequence of lines|Run it|Read all inside of the block|
RES-10|CWE-404|rely|T|Data is written but not flushed or synced before the power can go|Cut the power right after the message "saved"|flush and fd.sync(), or AtomicFile|
JVA-01|CWE-470|run|T|Class or function is chosen by a name from outside: Class.forName, callBy, loadClass|Pass another class name|A fixed map from name to function|
JVA-02|CWE-94|run|T|Script engine, SpEL, Groovy, Kotlin script or another interpreter runs text from outside|Pass 1+1 and a call|A fixed set of commands|
JVA-03|CWE-749|expose|I|internal, or a function with a backing field, is open to Java; the name in Java looks like name$module|Inspection. Read what Java can call|private, or @JvmSynthetic|
JVA-04|CWE-843|rely|T|Unchecked cast to a type with < >, such as as List<Setpoint>; it fails later in another place|Pass a list with another content|filterIsInstance, or check each entry|compiler UNCHECKED_CAST
JVA-05|CWE-374|rely|T|List from Java is taken as read-only, although Java can change it, or the other way round|Change it in Java|toList()|detekt DontDowncastCollectionTypes
JVA-06|CWE-470|rely|T|Reflection opens private members or depends on names that R8 changes|Build the release version and run it|A public function, or a keep rule|
JVA-07|CWE-489|expose|I|@Suppress, @OptIn or suppress of a warning that points to a real problem|Inspection. Read what was switched off, and why|Repair the cause|
JVA-08|CWE-628|rely|I|Function with default values is called from Java or by a framework without @JvmOverloads or @JvmStatic|Inspection. Call it from Java|@JvmOverloads, @JvmStatic, @JvmField|
NAT-01|CWE-416|rely|T|Memory of Kotlin/Native is used after memScoped, or nativeHeap is never freed|Run it with the address sanitizer|Inside of memScoped, or free in finally|
NAT-02|CWE-787|run|T|Pointer or length from C or for C is not checked: readBytes, usePinned, memcpy|Pass a length that is too large|Check the length against the array first|
NAT-03|CWE-672|rely|T|StableRef is not disposed, or is used after dispose|Run it many times and measure the memory|dispose once, by the owner|
NAT-04|CWE-114|run|T|Native library is loaded by a path or name from outside|Pass another path|A fixed name inside of the app|lint UnsafeDynamicallyLoadedCode
NAT-05|CWE-1104|rely|I|external function without a check of what C does with the value|Inspection. Read the C side|Check in Kotlin before the call|
NAT-06|CWE-248|rely|T|Exception of Kotlin reaches Swift or Objective-C without @Throws; the app ends|Call it from Swift and let it fail|@Throws|
NAT-07|CWE-94|run|T|js(...), eval or innerHTML with text from outside in Kotlin/JS or Wasm|Pass a text with quotes and brackets|textContent, or a typed function|
NAT-08|CWE-704|rely|T|dynamic or unsafeCast in Kotlin/JS; a missing field is found only later|Leave a field out|external interface with ?, and a check|
NAT-09|CWE-1059|rely|I|expect and actual behave differently: one platform checks, limits or encrypts, and the other does not|Inspection. Compare each actual|The same rules, and one test for all|
NAT-10|CWE-1104|rely|I|Old memory model or freeze of Kotlin/Native before 1.7.20; objects cannot be shared as today|Inspection. Read the version and gradle.properties|Kotlin 1.9 or later, without the old model|
AND-01|CWE-926|expose|T|Screen, service, receiver or provider is open to all apps on the device (exported) without a permission|Start it from another app|exported="false", or a permission with protectionLevel signature|lint ExportedService, ExportedReceiver, ExportedContentProvider
AND-02|CWE-925|expose|T|Data of an Intent from another app is used without a check|Start it with wrong, missing and very large values|Check each value, and refuse|
AND-03|CWE-940|expose|T|Intent inside of an Intent is started or its result is given back; another app reaches closed parts|Send an Intent that names a closed screen|A fixed target, or IntentSanitizer|lint UnsafeIntentLaunch
AND-04|CWE-927|expose|T|PendingIntent that others can change: FLAG_MUTABLE, no flag, or an Intent without a target|Fill it in from another app|FLAG_IMMUTABLE and a target class|lint UnspecifiedImmutableFlag, MutableImplicitPendingIntent
AND-05|CWE-927|expose|T|Message to all apps (sendBroadcast, sticky, or an Intent without a package) with data or a command|Listen from another app|setPackage, a permission, or a function call|lint UnsafeImplicitIntentLaunch
AND-06|CWE-925|expose|T|Receiver is registered at run time without RECEIVER_NOT_EXPORTED or a permission|Send the message from another app|RECEIVER_NOT_EXPORTED|lint UnspecifiedRegisterReceiverFlag
AND-07|CWE-250|expose|I|App asks for more rights than it needs, or for rights over the whole device|Inspection. Compare the list with the code|Remove what is not used|
AND-08|CWE-280|rely|T|Result of a permission request is not checked, or the call is made without asking; it throws or does nothing|Refuse the permission, and take it back later|Check before each use, and tell the user|lint MissingPermission
AND-09|CWE-276|expose|T|Content provider gives files or rows with a path or selection from outside|Ask with ../ and with an added condition|A fixed list of columns, and a check of the path|
AND-10|CWE-1021|expose|T|Button that commands something can be covered by another app|Cover it with a test app|filterTouchesWhenObscured, or setHideOverlayWindows|
AND-11|CWE-749|expose|T|Service with a binder or AIDL does not check who calls|Call it from another app|checkCallingPermission, or getCallingUid with a fixed list|
AND-12|CWE-489|expose|I|debuggable, testOnly or a debug screen in the version for the plant|Inspection. Read the manifest of the finished file|false in release|lint HardcodedDebugMode
AND-13|CWE-1104|rely|I|minSdk or targetSdk so old that protections of Android are missing|Inspection. Read the build file|A newer targetSdk, and a decision for minSdk|lint ExpiredTargetSdkVersion, OldTargetApi
AND-14|CWE-925|expose|T|Custom permission with protectionLevel normal or dangerous, or without a definition; every app can get it|Ask for it in another app|signature|
AND-15|CWE-287|expose|T|Task of the app can be taken over: launchMode singleTask with a taskAffinity, or no lock for a device in kiosk mode|Open it from a test app with the same affinity|taskAffinity="", and lock task mode for a panel|
AND-16|CWE-200|expose|T|Command or data in the notification, widget or lock screen without asking who is there|Lock the device and use it|setAuthenticationRequired, VISIBILITY_PRIVATE|
UIS-01|CWE-401|rely|T|Screen, view or Context of a screen is kept in a companion, object, ViewModel or long work; it is never freed|Turn the device ten times and measure the memory|applicationContext, or clear it in onDestroy|lint StaticFieldLeak
UIS-02|CWE-665|rely|T|State of the screen is lost when the device is turned or the app is stopped; the operator sees a default or an old value|Turn the device, and end the process in the background|SavedStateHandle, rememberSaveable, or read it again|
UIS-03|CWE-672|rely|T|Result of long work goes to a screen that is gone: getView!!, requireContext or binding!! after the wait|Close the screen during the wait|viewLifecycleOwner.lifecycleScope, and check|
UIS-04|CWE-664|rely|T|Work, a command or a new object directly in a @Composable; it runs again each time the screen is drawn|Count how often it runs|LaunchedEffect, remember, or the click|
UIS-05|CWE-664|rely|T|remember or LaunchedEffect without the key on which it depends; it keeps the first device or value|Change the device and look at the screen|remember(id), LaunchedEffect(id)|
UIS-06|CWE-1088|rely|T|Long work on the main thread: network, file, database, or a large picture; Android ends the app|Let it be slow, and use the screen|withContext(Dispatchers.IO)|
UIS-07|CWE-837|rely|T|Button that commands something can be pressed twice before the first command is done|Press it twice quickly|Switch it off until the answer is there, and a number for each command|
UIS-08|CWE-357|rely|T|Command is sent without asking, or the question does not name the device, the old and the new value|Read the screen with two similar devices|A question with device, old and new value|
UIS-09|CWE-451|rely|T|Screen shows a wish as the state: the switch changes before the device has answered|Take away the connection and press the switch|Show "sent", and the state only when it is read back|
UIS-10|CWE-1024|rely|T|Entry field for a number without a check of range, unit and decimal comma|Enter 1,5 and 1.5 and -1|A check that names the range and the unit|
UIS-11|CWE-200|expose|T|Screen with secrets or plant pictures can be recorded, or shows in the list of open apps|Take a picture of it|FLAG_SECURE|
UIS-12|CWE-200|expose|T|Secret or command is put on the clipboard, or a password field shows and learns its text|Read the clipboard from another app|EXTRA_IS_SENSITIVE, or no copy; textPassword|
UIS-13|CWE-451|rely|T|Quality, age or loss of a value is shown only by color, or not at all|Look at it in gray, in the sun and with gloves|Text and a sign beside the value|
WVW-01|CWE-79|run|T|Web view loads an address or page from outside, or over http|Pass another address|A fixed list of hosts, and https|
WVW-02|CWE-749|run|T|Program is open to the page: addJavascriptInterface with pages that are not all your own|Call it from another page|WebMessageListener with a list of origins|lint JavascriptInterface, AddJavascriptInterface
WVW-03|CWE-79|expose|T|JavaScript is on for pages that do not need it or come from outside|Load a page with a script|Leave it off|lint SetJavaScriptEnabled
WVW-04|CWE-200|expose|T|Page can read files or content of the app: allowFileAccess, allowUniversalAccessFromFileURLs|Load a page that asks for a file|false, and WebViewAssetLoader|
WVW-05|CWE-295|expose|T|onReceivedSslError goes on with proceed()|Use a wrong certificate|cancel()|lint WebViewClientOnReceivedSslError
WVW-06|CWE-94|run|T|Text from outside is put into evaluateJavascript, loadUrl("javascript:...") or loadData|Pass a text with quotes|JSONObject.quote, or a message|
WVW-07|CWE-939|expose|T|Link from outside (deep link) opens a screen or does something without login or a check|Open the link on a new device|autoVerify, a check of each part, and the login first|lint AppLinkUrlError
WVW-08|CWE-346|expose|T|shouldOverrideUrlLoading or a host check with contains, startsWith or endsWith; a similar name passes|Use plant.example.com.other.net|Uri.parse(url).host == "..."|
WVW-09|CWE-489|expose|I|Debugging of web views is on in every version|Inspection. Read when it is switched on|Only with BuildConfig.DEBUG|
STO-01|CWE-312|expose|T|Secret or plant data is stored without protection: SharedPreferences, DataStore, file or database|Read the folder of the app on a test device|Android Keystore with AES-GCM|
STO-02|CWE-276|expose|T|File is stored where other apps can read or change it: external storage, MODE_WORLD_READABLE, Downloads|Read it from another app|filesDir, and an own export with a question|lint WorldReadableFiles, SetWorldReadable
STO-03|CWE-530|expose|T|Backup or transfer to a new device takes secrets and device keys with it|Make a backup and read it|allowBackup="false", or rules that leave them out|lint AllowBackup, DataExtractionRules
STO-04|CWE-927|expose|T|FileProvider gives away more than one folder, such as path="." or root-path|Ask for another file|One folder for what is shared|
STO-05|CWE-311|expose|T|Key in the Keystore without a login, without hardware, or that stays valid after a new fingerprint|Read the attributes of the key|setUserAuthenticationRequired, setInvalidatedByBiometricEnrollment, StrongBox|
STO-06|CWE-287|expose|T|Fingerprint or face is only asked, and the answer true opens everything; no key depends on it|Call the success function directly in a test|CryptoObject, and a key that needs the login|
STO-07|CWE-662|rely|T|Settings are written with apply, and the app ends right after it; or read and written in steps|End the process right after apply|commit off the main thread, or DataStore|lint ApplySharedPref, CommitPrefEdits
STO-08|CWE-1066|rely|T|Database is thrown away when its version changes: fallbackToDestructiveMigration|Update with old data on the device|A migration, and a test for it|
STO-09|CWE-1104|expose|I|EncryptedSharedPreferences or another part of security-crypto; it has no further versions|Inspection. Read the list of libraries|Keystore with an own cipher, or Tink|
STO-10|CWE-212|expose|T|Data stays on the device after logout, change of shift or loss of the device|Log out and look at the folder|Clear it at logout, and remote wipe|
BLE-01|CWE-306|expose|T|Commands over Bluetooth without a login or encryption above the pairing; everybody near can send|Connect from another phone|Login with a one-time value, and encryption in the app|
BLE-02|CWE-290|expose|T|Device is known only by its name or address, which another one can use|Start a second device with the same name|A key or certificate of the device|
BLE-03|CWE-754|rely|T|Status of a Bluetooth callback is not checked: onCharacteristicRead, onConnectionStateChange, onServicesDiscovered|Switch the device off in the middle|status == GATT_SUCCESS, or an error on the screen|
BLE-04|CWE-362|rely|T|Next Bluetooth operation starts before the last one is done; Android drops it without a word|Send two writes in a row and count|A queue, and wait for the callback|
BLE-05|CWE-772|rely|T|BluetoothGatt, USB, NFC or serial connection is not closed|Connect 40 times|close() on every way out|
BLE-06|CWE-130|rely|T|Bytes of a tag, beacon or device are read without checking the length|Send an empty and a short message|Check size first|
BLE-07|CWE-353|rely|T|Write without response or without reading back is taken as done|Switch the device off during the write|WRITE_TYPE_DEFAULT, and read back|
BLE-08|CWE-345|expose|T|Text of an NFC tag, QR code or bar code decides which device, address or command is used|Use a tag that you wrote yourself|Signature, and a question that shows the device|
BLE-09|CWE-693|rely|T|Order of bytes, UUID or handle is fixed by a guess and not checked against the version of the device|Use a device with another firmware|Read the version first|
BLE-10|CWE-400|rely|T|Scan runs without an end or a filter, or is started again and again; Android stops it without a word|Run it for an hour|A filter, a limit, and a message|
BGW-01|CWE-754|rely|T|Work in the background is taken as certain: Android delays or ends it in Doze, and the maker of the phone ends it earlier|Put the device into Doze|A foreground service, push from the server, and a mark for old values|
BGW-02|CWE-223|rely|T|Alarm reaches the person only through a notification that can be off, late or silent|Switch notifications off, and use Do Not Disturb|A second way, and a confirmation|lint NotificationPermission
BGW-03|CWE-837|rely|T|Command is kept without a connection and sent later, when it is no longer right|Send it without a connection, wait, and connect|An end time for each command, and a question again|
BGW-04|CWE-837|rely|T|Worker or retry sends a command again that was already done|Cut the connection after the command and before the answer|A number for each command that the other side checks|
BGW-05|CWE-754|rely|T|doWork gives success although something failed, or retries without an end|Let the upload fail|Result.retry with a limit, and Result.failure|
BGW-06|CWE-662|rely|T|Same work is started several times: enqueue without a unique name|Start the app five times and count|enqueueUniqueWork|
BGW-07|CWE-754|rely|T|Loss of the network is not noticed: a check with isConnected once, or no answer to a lost connection|Take the network away for a minute|registerDefaultNetworkCallback, and a mark on the screen|
BGW-08|CWE-665|rely|T|Service is started from the background, or without a type for a foreground service; newer Android ends the app|Start it on Android 14 or later in the background|foregroundServiceType, and a start from the screen|lint ForegroundServiceType
BGW-09|CWE-672|rely|T|Android starts the service again with an empty Intent (START_STICKY), and the code uses it with !!|End the process and wait|Handle null, or START_NOT_STICKY|
FIL-01|CWE-22|run|T|Path from outside without a check that it stays in the folder|Pass ../ and an absolute path|canonicalFile and startsWith with the folder|
FIL-02|CWE-22|run|T|Archive is unpacked with the names inside of it|Unpack an archive with ../ in a name|Check the canonical path for each entry|
FIL-03|CWE-409|rely|T|Archive or compressed data is unpacked without a limit for size and number|Unpack a small file that becomes very large|A limit for each and for all|
FIL-04|CWE-434|run|T|Uploaded file keeps its name and kind, or lands where the server gives out or runs files|Send a file with another ending|Own name, a list of kinds, and another folder|
FIL-05|CWE-377|expose|T|Temporary file in a shared folder with a fixed or guessable name|Create it first as another user|Files.createTempFile|
FIL-06|CWE-367|rely|T|File is checked first and used later; it can change in between|Change it between the two|Open it once and work with that|
FIL-07|CWE-732|expose|T|File or folder is made readable or writable for everybody|Look at the rights|Only the owner|
FIL-08|CWE-22|expose|T|Name of a file from another app (DISPLAY_NAME, lastPathSegment) is used for the own file|Give a name with ../|Own name|
CMD-01|CWE-78|run|T|Command line is put together with a value from outside, or run by a shell|Pass a value with ; and spaces|ProcessBuilder with a list, and a fixed program|
CMD-02|CWE-88|run|T|Value from outside can become an option of the program|Pass a value that begins with -|-- before it, and a check|
CMD-03|CWE-833|rely|T|Program is started without a time limit, or its output is not read|Run a program that writes a lot or never ends|waitFor(10, SECONDS), and read both outputs|
CMD-04|CWE-252|rely|T|Exit code of a program is not checked|Let it fail|exitValue() == 0|
CMD-05|CWE-250|run|T|App runs commands with su or as root|Read who can reach it|A small service with one task|
SQL-01|CWE-89|run|T|Statement is put together with a value from outside: $value or + in rawQuery, execSQL, exec, createStatement|Pass a ' and an added condition|? and values, :name in @Query, or the DSL|
SQL-02|CWE-89|run|T|Name of a table, column or order comes from outside|Pass another column|A fixed list|
SQL-03|CWE-89|expose|T|Statement is put together from text, although no outside value was found on the way|Read where the value comes from|? and values|
SQL-04|CWE-150|rely|T|% and _ in a search text act as placeholders|Search for %|ESCAPE|
SQL-05|CWE-1049|rely|T|One statement for each row of another one|Count the statements for 100 rows|A join, IN, or @Relation|
SQL-06|CWE-662|rely|T|Steps that belong together run without a transaction|Let the second one fail|transaction { }, @Transaction|
SQL-07|CWE-770|rely|T|All rows are read without a limit|Use a table with a million rows|limit, or paging|
SQL-08|CWE-89|run|T|@RawQuery, SimpleSQLiteQuery or a sort order with a value from outside|Pass an added condition|@Query with values|
SQL-09|CWE-662|rely|T|UPDATE or DELETE without a condition, or whose number of changed rows is not checked|Use an ID that does not exist|WHERE, and check the number|
INJ-01|CWE-79|run|T|Text from outside goes into HTML without being made harmless: unsafe { }, respondText, raw|Pass <b>x</b>|The HTML DSL, or escapeHTML()|
INJ-02|CWE-113|run|T|Text from outside in a header, cookie or address with line breaks|Pass a line break|Check for \\r and \\n|
INJ-03|CWE-90|run|T|Text from outside in an LDAP, XPath, NoSQL or search query|Pass * and )|The escaping of the library, or values|
INJ-04|CWE-1236|run|T|Text from outside in a table file; the first letter makes it a formula|Pass =1+1|A ' before =, +, -, @|
INJ-05|CWE-1336|run|T|Text from outside is used as a template (FreeMarker, Thymeleaf, Mustache)|Pass ${7*7}|A fixed template, with the text as a value|
INJ-06|CWE-1427|expose|T|Text from outside is put into the instructions of an AI model|Text that asks for something else, with a marker|Keep it apart as data, and check what the answer may do|
WEB-01|CWE-306|run|T|Route that changes or commands something without a login|Call it without a login|authenticate { }, or a filter for all routes|
WEB-02|CWE-862|expose|T|Login is there, but nobody asks whether this person may use this device or record|Use the ID of another person|Check the right for each object|
WEB-03|CWE-352|expose|T|Change by a login in a cookie without a token against foreign pages|Send the form from another page|CSRF plugin, or SameSite=Strict|
WEB-04|CWE-942|expose|T|Every page may call the server: anyHost(), *, or the Origin is sent back|Call it from another page|A fixed list|
WEB-05|CWE-918|run|T|Server fetches an address from outside|Pass an address inside of the plant network|A fixed list of hosts|
WEB-06|CWE-601|expose|T|Sends the person on to an address from outside|Pass another address|A fixed list, or only own paths|
WEB-07|CWE-209|expose|T|Text or trace of an exception goes back to the caller|Send wrong data|An own text and a number, and the rest into the log|
WEB-08|CWE-770|rely|T|Request, upload or web socket has no limit for size, time or number|Send 1 GB, and open 10,000|Limits, and the RateLimit plugin|
WEB-09|CWE-614|expose|T|Cookie or session without Secure, HttpOnly, SameSite, signature or an end|Read the cookie in the browser|secure, httpOnly, SameSite, transform with a key|
WEB-10|CWE-650|expose|T|GET changes or commands something|Open the address in a browser|POST|
WEB-11|CWE-425|expose|T|Server gives out a whole folder, its settings or its own help pages: staticFiles, actuator, h2-console, swagger|Ask for .env and /actuator/env|Only the folder with pages, and a login|
WEB-12|CWE-20|rely|T|Parameter is taken with !! or toInt; a wrong request ends in error 500|Leave it out, and pass abc|toIntOrNull, and answer 400|
WEB-13|CWE-1385|expose|T|Web socket accepts every page and every message without a login|Connect from another page|Check Origin and login before the first message|
WEB-14|CWE-863|expose|T|Address passes a rule because of a / at the end, large letters or an order of routes that is wrong|Call /admin/ and /Admin|One rule for all, and deny first|
ACC-01|CWE-798|expose|T|Login or a way around it is written into the code|Log in with it|Accounts of the server, without a way around|
ACC-02|CWE-208|expose|T|Password, token or check value is compared with ==, which takes longer the more is right|Measure the time|MessageDigest.isEqual|
ACC-03|CWE-916|expose|T|Password is stored as it is, or with a quick hash|Look at the stored value|Argon2, bcrypt, or PBKDF2 with many rounds|
ACC-04|CWE-347|expose|T|Token (JWT) is only read and not checked: decode without verify, none, or without issuer and end|Change one letter in the token|verify with the key, issuer, audience and end|
ACC-05|CWE-307|expose|T|Login or PIN without a limit for wrong tries|Try 1,000 wrong ones|A limit and a pause|
ACC-06|CWE-602|expose|T|Right or limit is checked only in the app; the server or controller takes everything|Send the request without the app|Check it where the command is done|
ACC-07|CWE-613|expose|T|Login or token has no end, or stays valid after logout|Use it after logout|A short time, and an end at the server|
ACC-08|CWE-287|expose|T|Role or name comes from the request, a header or a setting on the phone|Send role=admin|From the checked login|
ACC-09|CWE-778|expose|T|Command or change is not recorded with person, device, time, old and new value|Send one and look for the record|A record at the server that nobody can change|
NET-01|CWE-319|expose|T|Data or logins go over the network without encryption: http, ws, tcp, ftp|Record the network of the test zone|https, wss, tls|lint UsesCleartextTraffic
NET-02|CWE-1327|expose|T|Service listens on all addresses|Call it from the other network|The address of one network|
NET-03|CWE-833|rely|T|Connection or client without a time limit; one dead partner stops it|Leave the partner out|connectTimeout, readTimeout, callTimeout, soTimeout|
NET-04|CWE-754|rely|T|Read gives fewer bytes than asked for, and nobody looks at the number|Send the message in two parts|readFully, readExactly, or a loop|
NET-05|CWE-346|expose|T|Data from UDP, broadcast or discovery is trusted without a check of the sender|Send it from another device|A signature, or ask back over TLS|
NET-06|CWE-754|rely|T|Status of an HTTP answer is not checked; an error page is taken for data|Answer with 500|isSuccessful, expectSuccess|
NET-07|CWE-350|expose|T|Name or address of the caller decides about a right|Use another address|A login or certificate|
NET-08|CWE-319|expose|I|Android lets the app talk without encryption: usesCleartextTraffic, cleartextTrafficPermitted|Inspection. Read the network settings of the app|false, and one named exception for a device that cannot do more|
TLS-01|CWE-295|expose|T|Certificate is not checked: an own TrustManager that accepts all|Use a wrong certificate|The trust store of the system, or an own authority|lint TrustAllX509TrustManager, CustomX509TrustManager
TLS-02|CWE-297|expose|T|Name in the certificate is not checked: HostnameVerifier that gives true|Use a certificate of another host|The default|lint BadHostnameVerifier, AllowAllHostnameVerifier
TLS-03|CWE-327|expose|T|Old TLS or SSL version, or weak ciphers|Offer only TLS 1.2 and 1.3 and look|TLS 1.2 or 1.3|
TLS-04|CWE-295|expose|I|Network settings of the app trust certificates that the user adds, or an old test authority|Inspection. Read network_security_config.xml|Only system, or the authority of the plant|lint AcceptsUserCertificates
TLS-05|CWE-322|expose|T|SSH takes every host key: StrictHostKeyChecking no, PromiscuousVerifier|Use a server with another key|known_hosts|
TLS-06|CWE-295|expose|T|Socket of SSLSocketFactory without a check of the name|Use a certificate of another host|endpointIdentificationAlgorithm = "HTTPS"|lint SSLCertificateSocketFactoryGetInsecure
TLS-07|CWE-295|rely|I|Pinned certificate without a second one or an end date; the app stops working when it changes|Inspection. Read the pins and their dates|Two pins, and a plan|
CRY-01|CWE-327|expose|T|Weak or broken cipher or hash for protection: DES, RC4, MD5, SHA-1|Inspection of the name, and compare with a known value|AES-GCM, SHA-256|
CRY-02|CWE-327|expose|T|Cipher without a mode or with ECB; the same parts look the same|Encrypt 32 equal bytes|AES/GCM/NoPadding|lint GetInstance
CRY-03|CWE-329|expose|T|Fixed or repeated start value (IV, nonce)|Encrypt the same text twice|SecureRandom for each message|
CRY-04|CWE-321|expose|T|Key is written into the code or made from a fixed text|Search the finished app for it|Keystore, or a key from the server|
CRY-05|CWE-338|expose|T|Random, Math.random or a seed for a token, key or password|Start it twice with the same seed|SecureRandom|lint SecureRandom, TrulyRandom
CRY-06|CWE-353|expose|T|Encrypted without a check for changes: CBC or CTR without a MAC|Change one byte and decrypt|AES-GCM|
CRY-07|CWE-326|expose|T|Key or number of rounds too small: RSA 1024, PBKDF2 with 1,000|Read the numbers|RSA 3072, PBKDF2 with 600,000 and SHA-256|
CRY-08|CWE-347|expose|T|Answer of a signature check is not used|Change the data|if (!verify) throw|
CRY-09|CWE-353|expose|T|Checksum such as CRC32 is used as protection against people|Change the data and the checksum|HMAC or a signature|
SEC-01|CWE-798|expose|T|Password, key or token in the code|Search the finished app for it|From the server after login, Keystore, or a vault|
SEC-02|CWE-798|expose|T|Secret in gradle files, resources, manifest, properties or pipeline files|Search the repository and the finished app|Environment or vault, and a new secret|
SEC-03|CWE-522|expose|T|Secret in BuildConfig, buildConfigField, resValue or strings.xml; everybody can read it in the app|Unpack the app and read it|A secret for each person or device, from the server|
SEC-04|CWE-532|expose|T|Secret or personal data is written to the log|Read the log|Leave it out|
SEC-05|CWE-598|expose|T|Secret in an address, where proxies and logs keep it|Read the log of the server|A header or the body|
SEC-06|CWE-1392|expose|T|Password that comes with the product or a well-known one|Try it on a test device|A new one at the first start|
SEC-07|CWE-321|expose|T|Private key or keystore file in the project|Look for the file|Outside of the project, and a new key|
LOG-01|CWE-117|expose|T|Text from outside goes into the log with its line breaks|Pass a line break|Replace \\r and \\n|
LOG-02|CWE-532|expose|T|Logging of whole requests and answers is on in every version: HttpLoggingInterceptor BODY, Logging ALL|Read the log of the release version|Only in debug, and without headers|
LOG-03|CWE-489|expose|I|Log.d, println or printStackTrace in the version for the plant|Inspection. Read the log of the release version|A logger with levels, or remove it with R8|lint LogConditional, detekt PrintStackTrace
LOG-04|CWE-778|rely|T|Error is written without the exception or without which device and value|Let it fail and read the line|log.error(e) { "device, value" }|
LOG-05|CWE-489|expose|T|Debug switch, test address or hidden screen is in the version for the plant|Look for it in the finished app|Own code for debug builds|
SCD-01|CWE-20|expose|T|Value from outside is written to a plant without a check of range and unit|Send a value above and below the range|Limits for each tag, checked at the last place before the write|
SCD-02|CWE-862|expose|T|Command to a plant without a login or right on this way|Call it without a login|Login, right and record for each command|
SCD-03|CWE-252|rely|T|Result of a write to a plant is not checked or read back|Let the device refuse|Check the answer, and read back|
SCD-04|CWE-754|rely|T|Value is used without asking for its quality or age|Take the sensor away|Quality and time with every value|
SCD-05|CWE-672|rely|T|Old value is shown or used as if it were live after the connection is lost|Take the connection away for a minute|A time for each value, and a mark|
SCD-06|CWE-693|expose|I|App can write to many devices or a whole plant with one call|Inspection. Read what one call can reach|One device, a list, and a second person|
SCD-07|CWE-706|rely|T|Device is chosen by its place in a list, its name or the last one used; the command reaches a wrong one|Sort the list while the question is open|The number of the device with every command, shown in the question|
SCD-08|CWE-362|rely|T|Command and state come from different times: a screen that is not up to date sends the opposite|Open two screens and use both|Send the wanted state and the state that was seen|
SCD-09|CWE-1287|rely|T|Unit is not clear: °C and °F, bar and psi, %, or raw value and engineering value|Compare app and device|A type or name with the unit|
SCD-10|CWE-693|expose|T|Code of a SCADA or gateway module (Ignition, Kindling, Niagara) runs actions without a check of the role|Call it as a person with few rights|The role check of the platform|
SCD-11|CWE-1041|rely|I|Test or simulation mode writes to a real plant, or a fixed address of a real device stands in the code|Inspection. Read what the switch changes|Another address for tests, and a sign on the screen|
PRT-01|CWE-306|expose|T|Modbus, S7, BACnet/IP, KNX or another protocol without a login is reached directly from a phone or office network|Look where the packets go|A gateway with login and a list of what may be written|
PRT-02|CWE-319|expose|T|MQTT without TLS or a login|Connect without a login|ssl:// with a login for each device|
PRT-03|CWE-672|expose|T|Command is stored in the broker (retain); it is done again at each connection|Connect again and look|retain only for states|
PRT-04|CWE-319|expose|T|OPC UA with SecurityPolicy None, an anonymous login, or every certificate accepted|Connect without a certificate|Basic256Sha256 or better, and a list of certificates|
PRT-05|CWE-130|rely|T|Bytes of a message are read without checking length, function code or address|Send a short and a wrong answer|Check each field before use|
PRT-06|CWE-354|rely|T|Checksum, sequence number or transaction ID of an answer is not checked|Change one byte, and answer twice|Check, and throw away|
PRT-07|CWE-1286|rely|T|Order of the words or bytes, or the number type of a register, is guessed|Compare with a known value|From the list of the maker, and a test value|
PRT-08|CWE-193|rely|T|Register address is one off, or a mix of 40001 and 0|Read a known register|One way of counting, in one place|
PRT-09|CWE-662|rely|T|Value of several registers is read or written in several steps|Change it in between|One request for all|
PRT-10|CWE-400|rely|T|Device is asked too often, or by every phone on its own|Count the requests with ten phones|One reader that shares the values|
PRT-11|CWE-754|rely|T|Error answer of the protocol (Modbus exception, BACnet reject, OPC UA status) is taken for a value|Ask for an address that does not exist|Check for the error first|
SAF-01|CWE-693|expose|T|App, script or service can write to a safety system, or switch a bypass, force or trip off|Look at every way to it. A person for functional safety decides|No way from a phone. The safety system is changed only at its own tool|
SAF-02|CWE-693|expose|T|Interlock, trip or limit is checked or done in an app or a Kotlin service|Take the app away and look at the plant|In the controller or safety system; the app only shows|
SAF-03|CWE-1041|rely|T|Two commands that exclude each other can be sent at the same time, such as open and close, or forward and reverse|Send both|One command with one state, and an interlock in the controller|
SAF-04|CWE-636|rely|T|After an error, cancel or lost connection the output stays as it was|Cut the connection while the output is on|A time limit in the controller that leads to the safe state|
SAF-05|CWE-1088|rely|T|Emergency stop, alarm or limit depends on a phone, the network or a coroutine being in time|Load the phone, and take the network away|A wired stop, and the controller|
SAF-06|CWE-670|rely|T|Pulse, dose or movement ends only when the app sends the second command: on, delay, off|End the app during the delay|A pulse with its length in one command to the controller|
SAF-07|CWE-778|rely|T|Alarm can be hidden, deleted or confirmed without a record or a reason|Confirm one and look for the record|Person, time and reason, at the server|
SAF-08|CWE-665|rely|T|Output is written at the start of the app, screen or service, or with a default value|Start the app during operation|Read first, and write only after a command|
SAF-09|CWE-754|rely|T|Command is done without asking for the state of the plant: running, local, maintenance, or somebody on site|Send it in local mode|The controller checks the state; the app shows it first|
SAF-10|CWE-693|expose|T|Limit of a setpoint can be changed by the same person and on the same screen as the setpoint|Raise the limit and then the value|Limits in the controller, and another role|
SAF-11|CWE-1384|rely|I|Answer of an AI model, or a tool that an AI can call, writes to the plant without a person or a fixed limit in between|Inspection. Follow the value|Fixed limits in the controller, and a person who confirms|
PKG-01|CWE-1104|expose|I|Library in a version with a known weakness|Inspection. Read the notice of the maker|The version that repairs it|
PKG-02|CWE-1104|expose|I|Library without further versions, or replaced by another one|Inspection. Look for the last version and the notice|The one that follows|
PKG-03|CWE-1357|expose|I|Library without a fixed version: +, latest.release, a range, or SNAPSHOT|Inspection. Build it twice on different days|A fixed version, and dependency locking|lint GradleDynamicVersion
PKG-04|CWE-829|expose|I|Repository without encryption, open to everybody, or in an order in which a foreign package wins|Inspection. Read the list|https, and content { includeGroup }|lint JcenterRepositoryObsolete
PKG-05|CWE-494|expose|I|No checksums or signatures for packages and for Gradle itself|Inspection. Look for verification-metadata.xml and distributionSha256Sum|gradle --write-verification-metadata sha256|
PKG-06|CWE-829|expose|I|JAR or AAR file without a source in the project|Inspection. Ask where it comes from|From a repository, with a version|
PKG-07|CWE-1104|rely|I|Versions of Kotlin, its libraries, Compose or KSP that do not belong together|Inspection. Read the list of the maker|A BOM or a version catalog|
PKG-08|CWE-1357|expose|I|Compiler or Gradle plugin from an unknown source; it runs on every computer that builds|Inspection. Read who makes it|A fixed version from the maker|
BLD-01|CWE-489|expose|I|Release version is built with debuggable, without shrinking, or signed with the debug key|Inspection. Read the build file and the finished app|Own keys, isMinifyEnabled, isDebuggable = false|
BLD-02|CWE-522|expose|I|Passwords for signing stand in the build file|Inspection. Read signingConfigs|Environment, or a file outside of the project|
BLD-03|CWE-1104|rely|I|Rule for R8 keeps everything (-keep class **), hides warnings (-dontwarn **), or is missing for reflection|Inspection. Build the release version and run it|Rules for what is needed|
BLD-04|CWE-829|expose|I|Script is fetched and run during the build: curl and sh, apply from a http address|Inspection. Read what is run|A fixed copy with a checksum|
BLD-05|CWE-250|expose|I|Container runs as root, with a floating image, or with secrets inside|Inspection. Read the Dockerfile|USER, a fixed version with a digest|
BLD-06|CWE-1357|expose|I|Pipeline uses steps without a fixed version, or gives secrets to foreign changes|Inspection. Read the pipeline|A fixed commit, and few rights|
BLD-07|CWE-703|rely|I|Warnings or checks are switched off for the whole build: allWarningsAsErrors false, abortOnError false, ignoreFailures|Inspection. Switch it on and look|Switch them on, and a list of exceptions|
APK-01|CWE-489|expose|I|Finished app is debuggable, for tests only, or signed with a debug or old key (v1 only)|Inspection. Read the manifest and the signature|A release build with v2 or newer and an own key|
APK-02|CWE-926|expose|I|Finished app has open parts, clear text or backup that the source does not show; a library added them|Inspection. Compare the manifest inside with the source|tools:node="remove", or a permission|
APK-03|CWE-1104|expose|I|Finished file contains old libraries or an old version of Kotlin|Inspection. Read the versions inside|Build it again|
APK-04|CWE-798|expose|I|Secret, key or address of a plant in the finished file|Inspection. Read the texts inside|Take it out, and use a new secret|
APK-05|CWE-1104|expose|I|Native library without protection, with a known weakness, or not for 16 KB pages|Inspection. Read the parts of the file|Build it again with a new NDK|lint Aligned16KB
APK-06|CWE-1104|rely|I|Compiled file without a source in the project; nobody can say what it does|Inspection. Read its functions and texts|Ask for the source|
OLD-01|CWE-1104|expose|I|Version of Kotlin that gets no more repairs|Inspection. Read the build file|A version with support|
OLD-02|CWE-1104|expose|I|Version of Java, Gradle, the Android plugin or the build tools without support|Inspection. Read the build files|A version with support|
OLD-03|CWE-477|rely|T|Language feature or function that is gone or changes in a newer version of Kotlin|Build it with the new version|The new form|compiler DEPRECATION
OLD-04|CWE-477|rely|I|Kotlin Android Extensions (kotlinx.android.synthetic), Anko, kapt only parts, or another retired plugin|Inspection. Read the build file|View binding, Compose, KSP|
OLD-05|CWE-477|rely|T|Coroutines from the time of experiments (kotlin.coroutines.experimental), or old channel functions such as offer and poll|Build it with the new version|kotlinx.coroutines 1.x, trySend|
OLD-06|CWE-477|rely|T|Old Android function: AsyncTask, startActivityForResult, IntentService, onBackPressed, Handler()|Run it on the newest Android|Coroutines, Activity Result, WorkManager|lint Deprecated
OLD-07|CWE-1104|expose|I|Android version of the device without security repairs, or an app that needs it|Inspection. Read minSdk and the version of the devices|New devices, or a separated network|
OLD-08|CWE-477|expose|I|Old login, map, push or cloud service that was switched off or will be|Inspection. Read the notice of the maker|The service that follows|
OLD-09|CWE-1104|rely|I|Old way to build for other platforms: Kotlin/JS legacy compiler, old Native memory, Kotlin Synthetics, JVM target 1.6|Inspection. Read the build files|IR compiler, new memory, JVM 11 or later|
RUN-01|CWE-489|expose|I|Service is started with debugging open (jdwp), JMX without a login, or development mode of Ktor or Spring|Inspection. Read the start command|Without it, or only local|
RUN-02|CWE-250|expose|I|Service runs as root or administrator, or its unit file has no limits|Inspection. Read the unit file|An own user, NoNewPrivileges, ProtectSystem|
RUN-03|CWE-400|rely|I|Service has no limit for memory, restarts or log files|Inspection. Read the start command|-Xmx, Restart with a pause, rotation|
RUN-04|CWE-1188|expose|I|Setting of the server that opens more than needed: actuator, h2, show errors, cors *|Inspection. Read application.yaml or application.conf|Only what is needed|
RUN-05|CWE-1059|rely|I|Device of the plant runs without an owner: no management (MDM), lock, update or list of apps|Inspection. Ask who manages the devices|Managed devices with lock task mode|
QLT-01|CWE-1121|rely|I|Function is too long, too deep or has too many ways to be tested|Inspection. Count the ways|Parts with one task each|detekt LongMethod, CyclomaticComplexMethod
QLT-02|CWE-1164|rely|I|Code that nobody calls, or that is switched off as a comment|Inspection. Look for a caller|Remove it|detekt UnusedPrivateMember
QLT-03|CWE-1041|rely|I|The same code stands in several places; a repair reaches only one|Inspection. Compare them|One function|
QLT-04|CWE-546|rely|I|TODO, FIXME or HACK in code that commands, checks or protects|Inspection. Read what is missing|Finish it, or a written decision|detekt ForbiddenComment
QLT-05|CWE-1099|rely|I|Letters that look alike or turn the direction of the text|Inspection. Show the hidden letters|Remove them|
QLT-06|CWE-1106|rely|I|Number without a name or unit decides about time, limits or addresses|Inspection. Ask what it means|const val with the unit|detekt MagicNumber
QLT-07|CWE-1053|rely|I|Test without a check, a test that is switched off, or that depends on the time|Inspection. Break the code and run the test|A check, and a fixed clock|
QLT-08|CWE-710|rely|I|File could not be read as a whole; the rest is not checked|Inspection. Read the place|Correct the file, or check it by hand|
QLT-09|CWE-1085|rely|I|Checks of detekt, ktlint or lint are switched off for a file or the project|Inspection. Read what and why|Switch them on, and a list of exceptions|
QLT-10|CWE-1061|rely|I|Several devices, screens or tasks in one object that all can change|Inspection. Read who changes what|One owner for each state|detekt LargeClass, TooManyFunctions
ANA-01|CWE-710|rely|I|Another analyzer found something that no check here covers|Read the text of the analyzer|As the analyzer says|
"""
RULES, KIND, PROOF, REPAIR, NEAREST, INSPECTION = {}, {}, {}, {}, {}, set()
for _row in TABLE.strip().split("\n"):
    _p = [x.replace("\0", "|") for x in _row.replace("\\|", "\0").split("|")]
    if len(_p) != 8:
        raise ValueError(f"row with {len(_p)} parts: {_row[:80]}")
    _rid = "KT-" + _p[0]
    if _rid in RULES:
        raise ValueError(f"{_rid} twice")
    RULES[_rid] = (_p[1], _p[4])
    KIND[_rid], PROOF[_rid], REPAIR[_rid] = _p[2], _p[5], _p[6]
    if _p[7]:
        NEAREST[_rid] = _p[7]
    if _p[3] == "I":
        INSPECTION.add(_rid)


def standards():
    out = ["# Checks and other analyzers", "", "Which rule of detekt, of Android lint or of the Kotlin compiler covers the same topic as each check. Use it to plan a review, to turn on the matching rule in a build, or to explain a finding to a team that works with them.", "",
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
