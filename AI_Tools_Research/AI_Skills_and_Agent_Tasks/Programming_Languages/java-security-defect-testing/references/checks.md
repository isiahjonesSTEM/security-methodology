# Checks

The 413 checks the tools make by themselves. For each one: what is wrong, what to observe in a test, and in which direction to repair it. "Inspection" means the line, the build or the setting settles the question and no test is needed.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.

## Null and Optional

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-NUL-01 | Value that is null on this path is used (CWE-476) | Take the path and catch the NullPointerException | Handle the missing value where it arises |
| JAVA-NUL-02 | Result that can be null is used without a check (CWE-690) | Make the call find nothing | Check it, or use a default |
| JAVA-NUL-03 | Checked for null, and also used without a check on the same path (CWE-476) | Pass null | One check before the first use |
| JAVA-NUL-04 | Used first, and only then checked for null (CWE-476) | Pass null | Move the check up, or remove it when null cannot happen |
| JAVA-NUL-05 | Check for null joined with the wrong operator, so the second half runs with null (CWE-476) | Pass null | && for "not null and", \|\| for "null or" |
| JAVA-NUL-06 | Optional.get() without checking that something is there (CWE-754) | Make the source empty | orElse, orElseThrow or ifPresent |
| JAVA-NUL-07 | Method that promises an Optional returns null (CWE-476) | Take that path and call a method of the result | Optional.empty() |
| JAVA-NUL-08 | Wrapper type that can be null is turned into a plain number (CWE-476) | Pass or look up a missing value | Check first, or getOrDefault |
| JAVA-NUL-09 | Method that returns an array or collection returns null instead of an empty one (CWE-476) | Take that path and loop over the result | Return an empty one |
| JAVA-NUL-10 | equals() or compareTo() called on a value that can be missing, with a constant on the other side (CWE-476) | Pass null | Constant first, or Objects.equals |

## Numbers and sizes

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-NUM-01 | Calculation with a value from outside can overflow (CWE-190) | Pass values near the end of the range | Math.addExact and its family, or check the range first |
| JAVA-NUM-02 | Subtraction with a value from outside can underflow (CWE-191) | Pass the lowest value | Math.subtractExact, or check the range first |
| JAVA-NUM-03 | int calculation stored as long; it overflows before it is stored (CWE-190) | Use values above 2 billion | Make one operand long |
| JAVA-NUM-04 | Value cut off by a cast to a smaller type (CWE-197) | Pass a value above the smaller range | Math.toIntExact, or check the range first |
| JAVA-NUM-05 | Division or remainder by a value that can be zero (CWE-369) | Pass zero | Check it first, and say what the result is then |
| JAVA-NUM-06 | Whole numbers divided, and the result kept as a decimal number (CWE-681) | Divide 1 by 2 | Make one operand double |
| JAVA-NUM-07 | Decimal numbers compared with == or != (CWE-1077) | Compare 0.1 + 0.2 with 0.3 | Compare with a tolerance, or use BigDecimal |
| JAVA-NUM-08 | Comparison with NaN, which is always false (CWE-682) | Inspection. Read the line | Double.isNaN |
| JAVA-NUM-09 | Decimal number from outside used without excluding NaN and infinity (CWE-20) | Pass "NaN" and "Infinity" | Double.isFinite, then the range |
| JAVA-NUM-10 | BigDecimal made from a double (CWE-682) | Inspection. new BigDecimal(0.1) is not 0.1 | BigDecimal.valueOf, or a string |
| JAVA-NUM-11 | Math.abs of a hash or random number; the lowest value stays negative (CWE-682) | Pass Integer.MIN_VALUE | Math.floorMod, or a mask |
| JAVA-NUM-12 | Shift by more bits than the type has, or by a negative number (CWE-1335) | Inspection. Read the types | Use long, or the right count |
| JAVA-NUM-13 | Number that starts with 0 is read as octal (CWE-704) | Inspection. Read the number | Remove the zero |
| JAVA-NUM-14 | Signed byte used as a number, index or length without & 0xFF (CWE-196) | Pass a byte above 127 | value & 0xFF, or Byte.toUnsignedInt |
| JAVA-NUM-15 | Loop counter is a decimal number (CWE-834) | Inspection. Read the loop | Count with an int |
| JAVA-NUM-16 | Large whole number stored as float or double loses its last digits (CWE-681) | Store 16777217 in a float | long, or BigDecimal |
| JAVA-NUM-17 | Compound assignment such as += hides a cast that cuts the value off (CWE-190) | Add until it passes the range | Write the calculation out, with the wider type |
| JAVA-NUM-18 | Average or middle calculated as (a + b) / 2 can overflow (CWE-190) | Use two values near the maximum | a + (b - a) / 2, or >>> 1 |
| JAVA-NUM-19 | Text from outside turned into a number, and nobody catches a wrong one (CWE-248) | Pass letters | Catch NumberFormatException where the value can still be refused |
| JAVA-NUM-20 | BigDecimal divided without a rounding rule (CWE-682) | Divide 1 by 3 | Give scale and RoundingMode |
| JAVA-NUM-21 | Result of a BigDecimal or BigInteger method is thrown away; the object does not change (CWE-682) | Inspection. Read the call | Store the result |
| JAVA-NUM-22 | Shift or bit operation mixed with + or == without brackets runs in another order than it reads (CWE-783) | Inspection. Read the line | Add brackets |

## Time and dates

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-TIM-01 | SimpleDateFormat, Calendar or NumberFormat shared between threads (CWE-362) | Use it from several threads at once | DateTimeFormatter, or one object for each use |
| JAVA-TIM-02 | Wall clock used to measure a time span or a timeout; it can jump (CWE-367) | Set the clock back during the wait on a test machine | System.nanoTime |
| JAVA-TIM-03 | nanoTime values compared with &lt; or >, which fails when the counter wraps (CWE-682) | Compare values on both sides of the wrap | Compare the difference with 0 |
| JAVA-TIM-04 | Date pattern with YYYY, DD or hh where yyyy, dd or HH is meant (CWE-682) | Format December 31 and 13:00 | yyyy, dd and HH |
| JAVA-TIM-05 | Time without a zone used for something that crosses zones or the change to summer time (CWE-682) | Run it with two default zones | Instant or ZonedDateTime |
| JAVA-TIM-06 | Month given as 1 to 12 where the class counts from 0 (CWE-682) | Inspection. Read the call | Calendar.JANUARY and its family, or LocalDate |
| JAVA-TIM-07 | Time span calculated in int milliseconds overflows after 24 days (CWE-190) | Use 30 days | long, or Duration |

## Text

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-TXT-01 | Bytes turned into text or back without naming the character set (CWE-176) | Run with another default character set | StandardCharsets.UTF_8 |
| JAVA-TXT-02 | toLowerCase or toUpperCase without a Locale before a comparison (CWE-178) | Run it with a Turkish locale | Locale.ROOT, or equalsIgnoreCase |
| JAVA-TXT-03 | Text checked first and changed after that, such as normalized or decoded (CWE-180) | Pass a form that only becomes dangerous after the change | Change first, then check |
| JAVA-TXT-04 | Format text comes from outside (CWE-134) | Pass %s%s%s%n | Fixed format text, data as arguments |
| JAVA-TXT-05 | Format text and arguments do not match (CWE-685) | Run the line | Make number and type match |
| JAVA-TXT-06 | Regular expression with nested repetition, used on text from outside (CWE-1333) | Pass 30 repeated characters and one wrong one | Rewrite it without nested repetition, and limit the length |
| JAVA-TXT-07 | Regular expression built from outside text (CWE-625) | Pass .* and an expensive pattern | Pattern.quote, or a fixed list |
| JAVA-TXT-08 | Pattern checked with find(), so that extra text around it passes (CWE-625) | Put wrong text before and after a good value | matches(), or anchors |
| JAVA-TXT-09 | replaceAll or split with a special character such as . or \| or $ meant as plain text (CWE-628) | Run it on a value with that character | replace, or Pattern.quote |
| JAVA-TXT-10 | Text built with + inside a loop (CWE-1046) | Inspection. Read the loop | StringBuilder |
| JAVA-TXT-11 | indexOf() > 0 misses a match at the very start (CWE-253) | Put the match first | indexOf() >= 0, or contains |
| JAVA-TXT-12 | Result of a String method is thrown away; text never changes in place (CWE-253) | Inspection. Read the call | Store the result |
| JAVA-TXT-13 | Length or cut by char splits characters outside the basic plane (CWE-135) | Pass an emoji at the cut | codePointCount and offsetByCodePoints |

## Equality, hashing and order

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-EQL-01 | Text compared with == or != (CWE-597) | Compare with new String("x") | equals |
| JAVA-EQL-02 | Wrapper numbers compared with == or !=; true only up to 127 (CWE-595) | Compare two values of 1000 | equals, or plain numbers |
| JAVA-EQL-03 | Class has equals() without hashCode(), or the other way around (CWE-581) | Put two equal objects in a HashSet | Write both |
| JAVA-EQL-04 | equals() with another parameter type than Object does not replace the inherited one (CWE-697) | Compare through a variable of type Object | equals(Object), with @Override |
| JAVA-EQL-05 | equals() compares values of types that can never be equal (CWE-697) | Run it with equal contents | Compare the same type |
| JAVA-EQL-06 | Arrays compared with == or equals(), which compare the address (CWE-595) | Compare two arrays with the same content | Arrays.equals |
| JAVA-EQL-07 | compare or compareTo subtracts numbers and can overflow (CWE-190) | Compare a large positive with a large negative | Integer.compare |
| JAVA-EQL-08 | hashCode() or key uses a field that changes while the object is in a set or map (CWE-697) | Change it and look the object up | Use fields that never change |
| JAVA-EQL-09 | Class compared by its name (CWE-486) | Load a class with the same name from another loader | Compare the Class objects, or instanceof |
| JAVA-EQL-10 | Object compared with itself (CWE-697) | Inspection. Read the line | Compare with the other one |
| JAVA-EQL-11 | compareTo or a Comparator never returns 0 or not both signs (CWE-697) | Sort equal elements | Comparator.comparing |
| JAVA-EQL-12 | equals() fails with null or another class instead of returning false (CWE-581) | Call equals(null) | instanceof first |

## Collections and arrays

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-COL-01 | Index from outside used without checking both ends (CWE-129) | Pass -1 and the length | Check 0 &lt;= i && i &lt; length |
| JAVA-COL-02 | Loop runs to &lt;= length or size() (CWE-193) | Run the loop once | &lt; |
| JAVA-COL-03 | Collection changed while a loop goes over it (CWE-662) | Remove the second of three elements | removeIf, or Iterator.remove |
| JAVA-COL-04 | remove, contains or get asked for a type the collection cannot hold (CWE-628) | Look up a value that is there | Pass the right type |
| JAVA-COL-05 | HashMap, ArrayList or another plain collection shared between threads (CWE-362) | Write from several threads at once | ConcurrentHashMap and its family, or one lock |
| JAVA-COL-06 | containsKey, get and put as separate steps on a shared map (CWE-367) | Run it from two threads | computeIfAbsent or putIfAbsent |
| JAVA-COL-07 | Private array or collection given out or taken in without a copy (CWE-374) | Change it from outside | A copy, or List.copyOf |
| JAVA-COL-08 | Memory reserved in a size that comes from outside (CWE-789) | Pass a huge and a negative size | A limit first |
| JAVA-COL-09 | Public constant array, collection or date can be changed by everybody (CWE-582) | Inspection. Read the field | Private, and give out a copy or List.of |
| JAVA-COL-10 | List from Arrays.asList, List.of or toList changed later (CWE-628) | Run the change | new ArrayList around it |
| JAVA-COL-11 | toArray, asList or varargs used with an array of plain numbers, which becomes one element (CWE-628) | Print the size | Stream or a loop |
| JAVA-COL-12 | Cache or static collection only grows (CWE-401) | Add entries for a while and look at the memory | A limit, or weak keys |
| JAVA-COL-13 | next() called without hasNext(), or twice in one round (CWE-835) | Use an odd number of elements | One next() for each hasNext() |

## Streams and lambdas

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-STM-01 | Stream used a second time (CWE-573) | Run both uses | Make a new stream |
| JAVA-STM-02 | Lambda of a parallel stream changes something shared (CWE-362) | Run it with many elements and compare | collect or reduce |
| JAVA-STM-03 | Stream without a final step does nothing (CWE-561) | Inspection. Read the chain | Add forEach, collect or another final step |
| JAVA-STM-04 | Stream over files or a database is not closed (CWE-772) | Run it many times and count open files | try-with-resources |
| JAVA-STM-05 | Collectors.toMap without a rule for double keys (CWE-248) | Use two elements with the same key | Give a merge function |
| JAVA-STM-06 | Endless stream without a limit (CWE-835) | Run it with a time limit | limit or takeWhile |
| JAVA-STM-07 | Source changed inside its own stream or forEach (CWE-662) | Run it with several elements | Collect first, then change |
| JAVA-STM-08 | peek or map used for its side effect, which can be skipped (CWE-617) | Inspection. Read the chain | forEach |

## Classes, objects and casts

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-CLS-01 | Cast to a type that was not checked (CWE-843) | Pass an object of another type | instanceof first |
| JAVA-CLS-02 | Constructor calls a method that a subclass can replace; it runs before the subclass is ready (CWE-665) | Make a subclass that uses its own field there | final or private method |
| JAVA-CLS-03 | Object gives itself away in its constructor, such as to a thread or listener (CWE-362) | Use it from the other side at once | A factory method that registers it afterwards |
| JAVA-CLS-04 | clone() does not call super.clone() (CWE-580) | Inspection. Read the method | super.clone(), or a copy constructor |
| JAVA-CLS-05 | clone() copies references to arrays or collections, so both objects share them (CWE-374) | Change one and look at the other | Copy the parts that can change |
| JAVA-CLS-06 | finalize() does not call super.finalize(), or is called directly (CWE-568) | Inspection. Read the method | Cleaner or AutoCloseable |
| JAVA-CLS-07 | finalize() used to release something; nobody knows when it runs, and it is being removed (CWE-477) | Inspection. Read the method | AutoCloseable, or Cleaner as a safety net |
| JAVA-CLS-08 | Public static field that is not final (CWE-500) | Inspection. Read the field | Private, or final |
| JAVA-CLS-09 | Static fields that need each other are set in the wrong order (CWE-665) | Read the value after loading the class | Reorder, or set in one static block |
| JAVA-CLS-10 | Field or local variable hides one with the same name, or is set to itself (CWE-1108) | Inspection. Read the assignment | this.name, or another name |
| JAVA-CLS-11 | Case runs on into the next one (CWE-484) | Pass the first value | break, return or -> |
| JAVA-CLS-12 | switch without a default does nothing for an unknown value (CWE-478) | Pass a value that is not listed | default that refuses it |
| JAVA-CLS-13 | Instance method writes a static field (CWE-567) | Use two objects and compare | An instance field, or a static method with a lock |
| JAVA-CLS-14 | enum ordinal() stored or sent; it changes when the list changes (CWE-710) | Insert a value in front | A fixed code for each value |
| JAVA-CLS-15 | Singleton that can be made twice, by reading it back or by a copy (CWE-486) | Inspection. Read the class | enum with one value, or readResolve |
| JAVA-CLS-16 | Constructor that checks and throws can still leave a half-made object behind (CWE-460) | Subclass it with finalize() in a test | final class, or check before super() |

## Exceptions and errors

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-EXC-01 | Exception caught and nothing done (CWE-390) | Make it happen | Handle it, or let it go on |
| JAVA-EXC-02 | Catches Exception, RuntimeException or Throwable, also the ones nobody thought of (CWE-396) | Inspection. Read the block | Catch what can be handled |
| JAVA-EXC-03 | Method declares or throws Exception or Throwable (CWE-397) | Inspection. Read the method | The exact exceptions |
| JAVA-EXC-04 | NullPointerException caught instead of prevented (CWE-395) | Inspection. Read the block | Check for null |
| JAVA-EXC-05 | return, break or throw in finally swallows the exception (CWE-584) | Throw in the try block | Move it out of finally |
| JAVA-EXC-06 | Exception replaced by a new one without its cause (CWE-755) | Look at the stack trace | Pass the cause on |
| JAVA-EXC-07 | InterruptedException swallowed, so the thread cannot be stopped (CWE-391) | Interrupt it and wait for the end | Thread.currentThread().interrupt(), or pass it on |
| JAVA-EXC-08 | OutOfMemoryError, StackOverflowError or Error caught, and work goes on (CWE-755) | Make it happen in a test | Let the program end in its safe state |
| JAVA-EXC-09 | Result that says whether it worked is ignored (CWE-754) | Inspection. Read the call | Check it, or use the variant that throws |
| JAVA-EXC-10 | Result compared with the wrong failure value (CWE-253) | Make the call fail | The value the documentation names |
| JAVA-EXC-11 | assert used to check input or rights; it is switched off in normal use (CWE-617) | Run without -ea | if and throw |
| JAVA-EXC-12 | System.exit or halt in code that others call (CWE-705) | Call it from a test | Throw, and let the main program decide |
| JAVA-EXC-13 | Exception between two changes leaves the object half changed (CWE-460) | Throw in between and read both values | Work on a copy, then swap |
| JAVA-EXC-14 | Task given to a thread pool can fail without anybody noticing (CWE-248) | Throw inside the task | Look at the Future, or catch and report in the task |
| JAVA-EXC-15 | new Exception(...) made and not thrown (CWE-561) | Inspection. Read the line | Add throw |
| JAVA-EXC-16 | Failed check is caught, and the program goes on as if it had passed (CWE-705) | Make the check fail | Stop in the catch block |

## Threads and locks

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-CON-01 | run() called instead of start(), so nothing runs beside (CWE-572) | Print the thread name | start(), or an executor |
| JAVA-CON-02 | Checked, locked and checked again without volatile (CWE-609) | Review with a concurrency test | volatile, or a holder class |
| JAVA-CON-03 | Field shared between threads without lock, volatile or an atomic type (CWE-567) | Write in one thread, read in the other | volatile, atomic type or lock |
| JAVA-CON-04 | ++ or += on a shared field; a volatile field does not help (CWE-366) | Count from two threads | AtomicInteger, or a lock |
| JAVA-CON-05 | Two locks taken in different orders (CWE-833) | Hold both ends in two threads | One fixed order |
| JAVA-CON-06 | lock() without unlock() in finally (CWE-667) | Throw between them, then lock again | try and finally right after lock() |
| JAVA-CON-07 | wait() not in a loop that checks the condition (CWE-662) | Wake it without the condition | while around wait() |
| JAVA-CON-08 | notify() wakes only one, maybe the wrong one (CWE-662) | Let two threads wait for different things | notifyAll(), or Condition |
| JAVA-CON-09 | Lock on something others can lock too: text, a wrapper, a class of others, or a public object (CWE-667) | Hold it from outside | private final Object lock |
| JAVA-CON-10 | Lock on a field that gets a new object (CWE-667) | Change the field while a thread holds the lock | Make it final |
| JAVA-CON-11 | Lock kept while the thread sleeps, waits for the network or a file (CWE-764) | Let the slow part hang | Do the slow part outside |
| JAVA-CON-12 | Thread.stop, suspend, resume or destroy (CWE-477) | Inspection. Read the call | Interrupt, and a flag |
| JAVA-CON-13 | Threads or tasks without a limit, one for each request (CWE-400) | Send many requests | A pool with a limit and a bounded queue |
| JAVA-CON-14 | unlock() without holding the lock, notify() without it, or locked twice (CWE-832) | Run the path | Match each lock with one unlock |
| JAVA-CON-15 | Task waits for another task in the same pool (CWE-833) | Fill the pool | Another pool, or thenCompose |
| JAVA-CON-16 | ThreadLocal not cleared in a pool, so the next user sees the data of the last (CWE-488) | Run two users on one thread | remove() in finally |
| JAVA-CON-17 | Wait without a time limit: get(), join(), await(), take() or acquire() (CWE-833) | Never deliver the result | The variant with a time limit |
| JAVA-CON-18 | Thread.sleep used to wait for another thread (CWE-662) | Make the other one slower | CountDownLatch, or Future |
| JAVA-CON-19 | Empty synchronized block (CWE-585) | Inspection. Read the block | Put the shared work in, or remove it |
| JAVA-CON-20 | Singleton or shared object made without a lock (CWE-543) | Call it from many threads at once | Holder class, or enum |
| JAVA-CON-21 | Executor, timer or thread is never stopped (CWE-404) | End main() and see whether the program ends | shutdown(), or try-with-resources from Java 19 on |
| JAVA-CON-22 | Synchronized block with slow work on a virtual thread holds its carrier before Java 24 (CWE-667) | Start more tasks than processors | ReentrantLock, or Java 24 |
| JAVA-CON-23 | Getter and setter do not use the same lock (CWE-662) | Write and read from two threads | Both synchronized, or both volatile |
| JAVA-CON-24 | Exception ends a scheduled task for good, without a word (CWE-755) | Throw once and count the runs | try and catch around the whole task |
| JAVA-CON-25 | Framework thread rules broken: own threads or locks in a servlet or EJB (CWE-572) | Inspection. Read the class | ManagedExecutorService |

## Files, connections and memory

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-RES-01 | File, connection or stream is not closed on every path (CWE-772) | Throw in between and count open files | try-with-resources |
| JAVA-RES-02 | Temporary file stays behind (CWE-459) | Run it and look into the folder | Delete it in finally |
| JAVA-RES-03 | Temporary file in a folder everybody can write, with a name that can be guessed (CWE-379) | Create the file first in a test folder | Files.createTempFile |
| JAVA-RES-04 | File or folder created with rights for everybody (CWE-378) | Read the rights afterwards | Give the rights when it is created |
| JAVA-RES-05 | read() may give less than was asked; the result is ignored (CWE-252) | Give a stream that sends in small pieces | readNBytes, readFully, or a loop |
| JAVA-RES-06 | Result of read() cut to byte or char before it is compared with -1 (CWE-253) | Read the byte 0xFF | Keep it as int until after the check |
| JAVA-RES-07 | Reads everything from outside into memory without a limit (CWE-400) | Send much more than expected | A limit, or work in pieces |
| JAVA-RES-08 | File checked first and used after that; it can be swapped in between (CWE-367) | Swap it for a link in a test folder | Open once, and check what was opened |
| JAVA-RES-09 | Listener, inner class or callback keeps a large object alive (CWE-401) | Repeat it and look at the memory | Unregister, or a static class |
| JAVA-RES-10 | close() in finally can throw and hide the first exception, or skip the next close() (CWE-404) | Let the first close() fail | try-with-resources |
| JAVA-RES-11 | Two streams wrapped around one source, or System.in closed (CWE-775) | Read through both | One wrapper |
| JAVA-RES-12 | Output not flushed before the program ends or the file is renamed (CWE-404) | End right after writing and read the file | close() or flush(), and force() before a rename |

## Reflection, class loading and agents

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-RFL-01 | Class loaded or made from a name that comes from outside (CWE-470) | Pass the name of a harmless marker class | A fixed list of classes |
| JAVA-RFL-02 | Method or field picked by a name that comes from outside (CWE-470) | Pass another method of the class | A fixed list |
| JAVA-RFL-03 | Classes loaded from the network or a folder others can write (CWE-494) | Offer a marker class from a local server | Signed and checked, from a protected place |
| JAVA-RFL-04 | setAccessible opens private parts (CWE-749) | Inspection. Read what is opened | A public method, or MethodHandles with a lookup |
| JAVA-RFL-05 | Source text compiled or bytecode defined at run time from outside data (CWE-94) | Pass a marker class | Do not compile outside text |
| JAVA-RFL-06 | Agent or attach interface in a product; it can change every class (CWE-749) | Inspection. Read the manifest and options | Remove it from the product |
| JAVA-RFL-07 | Object filled from request fields by reflection, such as BeanUtils.populate (CWE-749) | Send a field that should not be set, or class.classLoader | Name the allowed fields |

## Native code

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-NAT-01 | Native method called with outside data that Java did not check (CWE-111) | Pass null, a negative length and a long text | Check in a Java wrapper, native method private |
| JAVA-NAT-02 | Native library loaded by a name or path from outside or from a searched folder (CWE-114) | Put a marker library in that folder | System.load with a full, protected path |
| JAVA-NAT-03 | Unsafe used to read or write memory; it is being removed (CWE-676) | Pass an address past the end in a test process | VarHandle, or the foreign memory functions |
| JAVA-NAT-04 | Foreign memory or JNA call with a size, signature or lifetime that does not fit (CWE-119) | Run it with the longest input under the address sanitizer | Take the signature from the header, and one arena for each lifetime |
| JAVA-NAT-05 | Native access allowed for every module (CWE-732) | Inspection. Read the options | Name the modules |

## Stored Java objects

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-SER-01 | Java object read back from data that comes from outside (CWE-502) | Send a harmless marker class that is on the class path | JSON with fixed classes, or an ObjectInputFilter that names the allowed classes |
| JAVA-SER-02 | XMLDecoder, XStream, Kryo, Hessian, SnakeYAML or another mapper that can make any class reads outside data (CWE-502) | Send a harmless marker class | Fixed classes only, and the safe setting of the library |
| JAVA-SER-03 | JSON mapper picks the class from the data (default typing, @JsonTypeInfo by class, autotype) (CWE-502) | Send the name of a marker class | Names with a fixed list |
| JAVA-SER-04 | Password or key in a class that can be stored; it is not transient (CWE-499) | Inspection. Read the field | transient, and do not store it |
| JAVA-SER-05 | readObject() takes fields over without checking or copying them (CWE-502) | Change a value in the stored bytes | Check, copy, then assign |
| JAVA-SER-06 | Class that can be stored has no serialVersionUID, so an update cannot read old data (CWE-1066) | Inspection. Read the class | Add it |
| JAVA-SER-07 | Field or session value that cannot be stored (CWE-594) | Store it | transient, or Serializable |
| JAVA-SER-08 | Filter for stored objects names what is forbidden, or lets everything pass (CWE-502) | Send a class that is not on the list | Allow by name, and end with !* |
| JAVA-SER-09 | Stored object has no check that it is unchanged (CWE-502) | Change one byte | Sign it, and check before reading |

## RMI, JMX and JNDI

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-RMI-01 | RMI registry or remote object open without login (CWE-306) | List and call it from a second local program | Login and TLS, or another interface |
| JAVA-RMI-02 | JMX open to the network without login or TLS; it can run any code (CWE-306) | Connect a local client without a password | Local only, or password file and TLS |
| JAVA-RMI-03 | JNDI name comes from outside (CWE-917) | Pass a name for a local marker server | A fixed name, java: only |
| JAVA-RMI-04 | Remote class loading allowed (codebase, trustURLCodebase) (CWE-502) | Offer a marker class from a local server | Remove the setting |
| JAVA-RMI-05 | Remote method takes Object or a class that can hold any object (CWE-502) | Send a marker class | Plain types, and a filter |

## Expressions, templates and scripts

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-EXP-01 | Outside text run as script (Nashorn, Groovy, BeanShell, JavaScript, Jython) (CWE-94) | Pass a harmless expression and look for its result | No scripts from outside, or a separate process with few rights |
| JAVA-EXP-02 | Outside text evaluated as expression (SpEL, OGNL, MVEL, EL, JEXL) (CWE-917) | Pass 7*7 and look for 49 | Fixed expression, data as variable; SimpleEvaluationContext |
| JAVA-EXP-03 | Outside text used as template (Velocity, FreeMarker, Thymeleaf, Pebble) (CWE-1336) | Pass a harmless expression and look for its result | Fixed template, data as variable |
| JAVA-EXP-04 | Script or template engine allowed to reach every Java class (CWE-95) | Inspection. Read the settings | A class filter that names what is allowed |

## XML

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-XML-01 | XML parser reads outside entities (CWE-611) | Point an entity at a marker file | disallow-doctype-decl, FEATURE_SECURE_PROCESSING and empty ACCESS_EXTERNAL settings |
| JAVA-XML-02 | XML parser expands entities without a limit (CWE-776) | Send nested entities of a harmless size and count | disallow-doctype-decl |
| JAVA-XML-03 | Stylesheet or schema from outside, or allowed to load others (CWE-611) | Point it at a marker file | Fixed file, ACCESS_EXTERNAL_STYLESHEET empty |
| JAVA-XML-04 | XML built from text with outside values (CWE-91) | Pass a value with a tag | XMLStreamWriter, or escape |
| JAVA-XML-05 | XPath built from outside text (CWE-643) | Pass ' or '1'='1 | XPathVariableResolver |
| JAVA-XML-06 | XML signature checked without secure validation, or the wrong element used afterwards (CWE-347) | Move the signed part and add another | Secure validation, and use only what the signature covers |

## JSON, YAML and other parsers

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-PAR-01 | Depth or size of JSON, YAML, CBOR or messages without a limit (CWE-400) | Send 100,000 opening brackets | Limits of the library, or size first |
| JAVA-PAR-02 | Values from a message used without checking range and presence (CWE-20) | Leave a field out, and send -1 and a huge number | Check each value where it enters |
| JAVA-PAR-03 | Request mapped onto a stored class with fields the user must not set (CWE-915) | Send the field for the role | A class of its own for requests |
| JAVA-PAR-04 | Outside text written to CSV or a spreadsheet can start a formula (CWE-1236) | Write =1+1 and open it | Put ' in front, or quote |

## File paths and archives

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-FIL-01 | Path built from outside text (CWE-22) | Pass ../marker | Resolve, normalize and check that it stays in the folder |
| JAVA-FIL-02 | Entry name from an archive used as path (CWE-22) | Make a ZIP with ../marker | Check that the resolved path starts with the target |
| JAVA-FIL-03 | Archive unpacked without limits on size and count (CWE-409) | Unpack a small file with a very large content | Count what comes out, and stop |
| JAVA-FIL-04 | Uploaded file kept with its own name or type (CWE-434) | Upload marker.jsp in a test server | A new name, an allowed list, and a folder outside the web root |
| JAVA-FIL-05 | Folder check done on text: startsWith without a separator, contains("..") or before decoding (CWE-23) | Pass /data-other for /data | Path.startsWith after toRealPath |
| JAVA-FIL-06 | Link followed where a plain file is expected (CWE-59) | Put a link to a marker file there | NOFOLLOW_LINKS |

## Commands and programs

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-CMD-01 | Command built from outside text (CWE-78) | Pass ; touch marker | ProcessBuilder with a fixed program and separate arguments |
| JAVA-CMD-02 | Outside text becomes an argument that can start with - or / (CWE-88) | Pass --help | -- before it, and an allowed pattern |
| JAVA-CMD-03 | Program started by its name only, so the search path decides (CWE-426) | Put a marker program first in the path | Full path |
| JAVA-CMD-04 | Output or error text of a started program is not read; it stops when the pipe is full (CWE-833) | Let it write 100 KB | redirectErrorStream and read it all |
| JAVA-CMD-05 | Started program is not waited for with a time limit (CWE-400) | Start one that never ends | waitFor with a time, then destroyForcibly |
| JAVA-CMD-06 | Environment, system property or setting of the program changed with outside data (CWE-15) | Pass a name such as java.io.tmpdir | A fixed list of names |

## Databases and mappers

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-SQL-01 | SQL built from outside text (CWE-89) | Pass ' or '1'='1 on a copy of the database | PreparedStatement with ? |
| JAVA-SQL-02 | HQL, JPQL or a Criteria or native query built from outside text (CWE-564) | Pass a quote and a condition | setParameter |
| JAVA-SQL-03 | MyBatis ${} or another mapper puts text into the statement (CWE-89) | Pass a quote | #{}, or a fixed list for names |
| JAVA-SQL-04 | PreparedStatement made from text that already has the value in it (CWE-89) | Pass a quote | ? for each value |
| JAVA-SQL-05 | Row read by a key from the request, and nobody checks whose row it is (CWE-566) | Ask for the row of another user | Add the user to the condition |
| JAVA-SQL-06 | Query for MongoDB, Cassandra, Elasticsearch or another store built from outside text (CWE-943) | Pass an operator such as $ne | The builder of the driver with values |
| JAVA-SQL-07 | Several changes that belong together without a transaction (CWE-662) | Fail between them and read both tables | setAutoCommit(false), commit, and rollback in catch |
| JAVA-SQL-08 | Connection, statement or result not returned on every path (CWE-772) | Run it more often than the pool is large | try-with-resources |
| JAVA-SQL-09 | Query without limit on rows or time (CWE-400) | Fill the table and ask for all | setMaxRows, setQueryTimeout, pages |

## Other places where text becomes an instruction

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-INJ-01 | LDAP filter or name built from outside text (CWE-90) | Pass *)(uid=* | filterArgs, or encode for LDAP |
| JAVA-INJ-02 | Outside text with line breaks goes into a mail header, FTP or other line protocol (CWE-93) | Pass a line break and a second header | Refuse line breaks |
| JAVA-INJ-03 | Outside text in the log can add fake lines (CWE-117) | Pass a line break and a fake entry | Replace line breaks, or a layout that encodes |
| JAVA-INJ-04 | Outside text goes into a configuration file, JDBC address or connection text (CWE-15) | Pass ;INIT= or a second option | Build it from checked parts |
| JAVA-INJ-05 | Outside text goes into a message, topic or prompt that something else carries out (CWE-77) | Pass a control character or a second instruction | A fixed list, and a separate place for data |

## Web requests and answers

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-WEB-01 | Outside text written to a page without encoding (CWE-79) | Pass &lt;b>marker&lt;/b> | Encode for the place it goes to |
| JAVA-WEB-02 | Outside text in a header or cookie (CWE-113) | Pass a line break and a header | Refuse line breaks |
| JAVA-WEB-03 | Redirect to an address from outside (CWE-601) | Pass https://example.test | A fixed list, or only own paths |
| JAVA-WEB-04 | Server opens an address from outside (CWE-918) | Pass the address of a local marker server | A fixed list of targets, checked after resolving |
| JAVA-WEB-05 | Protection against forged requests is switched off, or a GET changes something (CWE-352) | Send the request from another page | Tokens on, and POST for changes |
| JAVA-WEB-06 | Cookie without Secure, HttpOnly or SameSite (CWE-614) | Inspection. Read the settings | Set all three |
| JAVA-WEB-07 | Other origins allowed without a limit, together with login data (CWE-942) | Send an Origin header of your own | Name the origins |
| JAVA-WEB-08 | Protective headers switched off (CWE-444) | Inspection. Read the settings | Leave the defaults on |
| JAVA-WEB-09 | Outside text stored in the session as if it were checked (CWE-501) | Follow what reads it | Check first, or another name |
| JAVA-WEB-10 | Outside text in an error page (CWE-81) | Pass &lt;b>marker&lt;/b> and cause the error | Encode, and a fixed text |
| JAVA-WEB-11 | Forward or include to a path from outside (CWE-552) | Pass /WEB-INF/web.xml in a test server | A fixed list |
| JAVA-WEB-12 | Work goes on after a redirect or an error answer (CWE-698) | Look at what runs after it | return |
| JAVA-WEB-13 | Exception leaves the servlet and shows inner details (CWE-600) | Cause it and read the answer | Error page, and catch at the edge |
| JAVA-WEB-14 | Password or token in the address or in a GET (CWE-598) | Look at the log of the server | POST body or header |
| JAVA-WEB-15 | Rule in web.xml names some methods, and the others pass (CWE-650) | Send HEAD or an invented method | Leave http-method out, or deny-uncovered-http-methods |
| JAVA-WEB-16 | Request data kept in a field of a servlet, controller or other shared object (CWE-567) | Send two requests at once | A local variable |
| JAVA-WEB-17 | WebSocket accepts every origin or has no login (CWE-1385) | Connect from another page | Check the origin and the login in the handshake |

## Logins, sessions and rights

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-ACC-01 | Request or remote call that changes something has no check of rights (CWE-862) | Send it without the right | A check in every method that changes something |
| JAVA-ACC-02 | Fixed password, or a second way in, compared in the code (CWE-798) | Log in with it on a copy | Remove it |
| JAVA-ACC-03 | Session stays the same after login (CWE-384) | Compare the session number before and after | changeSessionId() |
| JAVA-ACC-04 | Session never ends (CWE-613) | Inspection. Read the time | 15 minutes or what the operation allows |
| JAVA-ACC-05 | Password, code or token compared with equals, which takes longer the more is right (CWE-208) | Measure many comparisons | MessageDigest.isEqual |
| JAVA-ACC-06 | Caller trusted because of its address, name or a header it sends itself (CWE-290) | Send the header yourself | A login or a certificate |
| JAVA-ACC-07 | Token read without checking its signature, algorithm, end or audience (CWE-287) | Send one with alg none and one that ended | A verifier with a fixed algorithm and all checks |
| JAVA-ACC-08 | Login without a limit on tries (CWE-307) | Try 50 times | A delay or lock after some tries, that cannot lock out operators |
| JAVA-ACC-09 | Rule order or pattern lets a protected path pass (CWE-863) | Ask for the path with a slash or other case | Most exact first, and deny at the end |
| JAVA-ACC-10 | Check of rights only in the screen or the client, not in the server (CWE-862) | Call the server directly | Check in the server, too |
| JAVA-ACC-11 | Code runs with more rights than it needs (doPrivileged, run-as, AllPermission) (CWE-269) | Inspection. Read what runs inside | The smallest block and right |

## Spring, Jakarta EE and other frameworks

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-FRM-01 | Spring Actuator, H2 console, Tomcat manager or another management page is open (CWE-489) | Open it without login on a test system | Switch it off, or login and own port |
| JAVA-FRM-02 | Spring binds request fields to an object without a list of allowed fields (CWE-915) | Send a field that should not be set | setAllowedFields, or a class for requests |
| JAVA-FRM-03 | Debug, development or detailed error setting in the product (CWE-489) | Inspection. Read the setting | A profile of its own for the product |
| JAVA-FRM-04 | permitAll or anonymous access for more than public pages (CWE-862) | Ask without login | Deny at the end |
| JAVA-FRM-05 | @Transactional, @PreAuthorize, @Async or @Cacheable on a private method or called within the class does nothing (CWE-1220) | Call it that way and look for the effect | Call through the bean |
| JAVA-FRM-06 | Constraints on a request class are never checked, because @Valid is missing (CWE-20) | Send a value that breaks one | @Valid at the parameter |
| JAVA-FRM-07 | Answer returns a stored class with fields nobody should see (CWE-200) | Read the answer | A class of its own for answers |
| JAVA-FRM-08 | Old Struts, JSF or servlet setting that is known to be unsafe (CWE-16) | Inspection. Read the setting | The setting in the note, or a supported version |
| JAVA-FRM-09 | Exception that is checked does not undo the transaction (CWE-662) | Throw it and read the table | rollbackFor |
| JAVA-FRM-10 | Password encoder that does not protect, such as {noop} or NoOpPasswordEncoder (CWE-522) | Inspection. Read the setting | BCrypt, Argon2 or PBKDF2 |

## Network and serial input

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-NET-01 | Server socket open on every network interface (CWE-1327) | List the open ports | Bind to the one address that is needed |
| JAVA-NET-02 | Connection or read without a time limit (CWE-400) | Connect to a local server that never answers | setSoTimeout and connect with a time |
| JAVA-NET-03 | Line or message from the network without a limit on its length (CWE-400) | Send without an end | Stop at a limit |
| JAVA-NET-04 | Length field from a message used without a check (CWE-130) | Send a length larger than the message | Compare with what arrived and with a limit |
| JAVA-NET-05 | Data or login sent without encryption (CWE-319) | Read it with a local listener | TLS |
| JAVA-NET-06 | Name from a reverse lookup used to decide (CWE-350) | Change the name in a test hosts file | Check a certificate |
| JAVA-NET-07 | Same port opened twice (CWE-605) | Start it twice | One server socket |
| JAVA-NET-08 | Answer taken without comparing sender, number or function with the question (CWE-346) | Send an answer with another number | Compare all of them |
| JAVA-NET-09 | Serial or bus message used without checking its checksum (CWE-353) | Change one byte | Check before use |

## TLS and certificates

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-TLS-01 | Certificates are not checked: trust manager that accepts everything (CWE-295) | Connect to a local server with its own certificate | The default trust manager, or a key store with the right CA |
| JAVA-TLS-02 | Name in the certificate is not checked (CWE-297) | Connect to a local server with a certificate for another name | The default verifier, or setEndpointIdentificationAlgorithm("HTTPS") |
| JAVA-TLS-03 | Old TLS or SSL version, or a weak cipher (CWE-326) | Inspection. Read the setting | TLS 1.2 and 1.3 |
| JAVA-TLS-04 | Revoked certificates are accepted (CWE-299) | Connect with a revoked one | Revocation checking, and a plan for when the list cannot be reached |
| JAVA-TLS-05 | Address with http, ftp, ldap, ws, mqtt or smtp without encryption (CWE-319) | Read it with a local listener | The protected variant |
| JAVA-TLS-06 | Failed certificate check caught, and the connection used anyway (CWE-295) | Use a wrong certificate | Stop |

## Cryptography

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-CRY-01 | Broken or weak cipher: DES, 3DES, RC4, RC2, Blowfish (CWE-327) | Inspection. Read the name | AES/GCM/NoPadding |
| JAVA-CRY-02 | MD5, SHA-1 or another weak hash used for protection (CWE-328) | Inspection. Read what it protects | SHA-256, and for passwords a slow function |
| JAVA-CRY-03 | Random, Math.random or another predictable generator used for something secret (CWE-338) | Make two with the same seed and compare | SecureRandom |
| JAVA-CRY-04 | Key in the code (CWE-321) | Inspection. Read the line | A key store or a hardware module, and a new key |
| JAVA-CRY-05 | ECB mode, or only the name AES, which means ECB (CWE-327) | Encrypt two equal blocks and compare | AES/GCM/NoPadding |
| JAVA-CRY-06 | Fixed or repeated start value (IV or nonce) (CWE-329) | Encrypt the same twice and compare | A new one from SecureRandom each time |
| JAVA-CRY-07 | Encryption without protection against changes, such as CBC without a MAC (CWE-353) | Change one byte and decrypt | GCM, or MAC over the encrypted data |
| JAVA-CRY-08 | Key too short (CWE-326) | Inspection. Read the size | RSA 3072, EC 256, AES 128 or more |
| JAVA-CRY-09 | Password stored with a fast hash, no salt or few rounds (CWE-916) | Measure how many a second | PBKDF2 with 600,000 rounds, bcrypt, scrypt or Argon2 |
| JAVA-CRY-10 | Salt is fixed or can be guessed (CWE-760) | Inspection. Read where it comes from | 16 random bytes for each password |
| JAVA-CRY-11 | SecureRandom given a fixed seed or a time as seed (CWE-337) | Make two and compare | No seed |
| JAVA-CRY-12 | Signature or MAC computed and the result not used (CWE-347) | Change one byte | Stop when verify() is false |
| JAVA-CRY-13 | RSA without OAEP (CWE-780) | Inspection. Read the name | RSA/ECB/OAEPWithSHA-256AndMGF1Padding |
| JAVA-CRY-14 | Password kept as String, or not cleared after use (CWE-226) | Look for it in a memory image of a test process | char[] or byte[], cleared in finally |
| JAVA-CRY-15 | Step missing: init, update or doFinal, or the hash of nothing (CWE-325) | Compare with a known result | All steps, and a known test value |
| JAVA-CRY-16 | Own cipher, such as XOR with a fixed value, or Base64 taken for encryption (CWE-1240) | Inspection. Read the function | A standard one from the library |
| JAVA-CRY-17 | Provider fixed by name, or an old one put first (CWE-1204) | Inspection. Read the call | Let Java choose, and update the provider |

## Secrets

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-SEC-01 | Password, token or key in the source or a settings file (CWE-259) | Inspection. Read the line | A secret store, and replace it |
| JAVA-SEC-02 | Password stored so that everybody who reads the file has it (CWE-256) | Read the file as another user | A slow hash, or a secret store |
| JAVA-SEC-03 | Password or other secret in a cookie, preference or browser store (CWE-315) | Read it from the client | Keep it on the server |
| JAVA-SEC-04 | Password, token or key written to a log (CWE-532) | Read the log | Leave it out |
| JAVA-SEC-05 | Password given as command line argument or system property, where other users can see it (CWE-214) | List the processes | A file with rights, or standard input |

## Logging, disclosure and debug code

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-LOG-01 | Error text or stack trace goes to the user or caller (CWE-209) | Cause the error and read the answer | A number for the user, details in the log |
| JAVA-LOG-02 | Environment, properties or versions given to outsiders (CWE-497) | Read the answer | Leave them out |
| JAVA-LOG-03 | Debug code: main method for tests, printStackTrace, debug flag (CWE-489) | Inspection. Read the code | Remove it, or a logger |
| JAVA-LOG-04 | Log4j that evaluates text in messages (CWE-917) | Log a harmless lookup and read the result | A supported Log4j version |
| JAVA-LOG-05 | Password, address or inner detail in a comment that goes to the browser (CWE-615) | Inspection. Read the page | Remove it |
| JAVA-LOG-06 | Change, failed login or refused command leaves no record (CWE-778) | Do it and look for the record | Log who, what, when and the result |
| JAVA-LOG-07 | Comment says that a security or safety step is missing (CWE-546) | Inspection. Read the comment | Do it, or put it on the list |
| JAVA-LOG-08 | Hidden behavior: action on a date, own network listener, or text that is decoded and run (CWE-506) | Inspection. Read what it does | Ask the author, and remove it |

## SCADA, HMI and building automation in Java

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-SCD-01 | Gateway script function, RPC or servlet of a SCADA module without a check of the user (CWE-862) | Call it without login on a test gateway | Check the user and role in the gateway |
| JAVA-SCD-02 | SCADA, HMI or building automation web route or servlet open to everybody (CWE-306) | Ask for it without login | An access rule for each route |
| JAVA-SCD-03 | Module or component asks for every permission, or is not signed (CWE-732) | Inspection. Read the module and the permission file | Name what it needs, and sign it |
| JAVA-SCD-04 | Tag, point or slot written with a value from outside without limits (CWE-20) | Write below, above and NaN on a test tag | Limits, quality and rights before the write |
| JAVA-SCD-05 | Result or quality of a tag read or write is ignored (CWE-754) | Make the device answer with an error | Check quality and the result code |
| JAVA-SCD-06 | Slow work in a tag change, screen or gateway event script blocks the others (CWE-833) | Let it take 10 seconds | Do it in a task of its own |
| JAVA-SCD-07 | Expression, binding or script for a SCADA system put together from outside text (CWE-94) | Pass a harmless expression | Fixed expression, value as parameter |
| JAVA-SCD-08 | Test gateway settings: trial, auto login, default user, demo station (CWE-489) | Inspection. Read the settings | Remove them |
| JAVA-SCD-09 | Component is not stopped or unsubscribed when the module or station stops (CWE-662) | Start and stop it ten times and count | Undo everything in the stop method |
| JAVA-SCD-10 | Stored project, station or module data read as Java objects from outside (CWE-502) | Load a file with a marker class | Check the signature, and a filter |

## Industrial and IoT protocols

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-PRT-01 | OPC UA without security: policy None, anonymous user or every certificate trusted (CWE-306) | Connect without login to a local server | SignAndEncrypt, users, and certificates approved by a person |
| JAVA-PRT-02 | MQTT, AMQP, Kafka or another broker without login or TLS (CWE-306) | Connect without login to a local broker | Login, TLS and rights by topic |
| JAVA-PRT-03 | Write to a device over Modbus, BACnet, S7 or EtherNet/IP without a list of allowed points (CWE-862) | Write another point on a simulator | A fixed list with limits |
| JAVA-PRT-04 | Exception answer or error code of the device is not looked at (CWE-754) | Let a simulator answer with an error | Handle each answer |
| JAVA-PRT-05 | Quantity, count or address from a request used without the limits of the protocol (CWE-1284) | Ask for 0, 126 and 65535 registers | The limits of the standard |
| JAVA-PRT-06 | Two registers put together in the wrong order or as the wrong type (CWE-682) | Compare with a known value | One helper, tested with values of the device |
| JAVA-PRT-07 | Command from a message or topic goes to the device without a check (CWE-20) | Publish a value outside the range | Check who sent it, and the range |
| JAVA-PRT-08 | Old command can be sent again and works (CWE-294) | Send the same message twice | Time and number in the signed part |
| JAVA-PRT-09 | Malformed message ends the reader thread (CWE-248) | Send half a message | Catch for each message, log it, and go on |

## Functional safety and control behavior

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-SAF-01 | Output stays on when an exception leaves the control code (CWE-703) | Throw in the middle and read the output | Set the safe state in finally |
| JAVA-SAF-02 | Setpoint or command to equipment without limits (CWE-20) | Send below and above the range | Limits right before the output |
| JAVA-SAF-03 | Sensor value used without checking NaN, range, quality or age (CWE-754) | Pass NaN, a stuck value and an old one | Check all four, then the safe state |
| JAVA-SAF-04 | Old value goes on being used when communication fails (CWE-672) | Cut the connection in a test | Age limit, then the safe state |
| JAVA-SAF-05 | Watchdog fed in its own task or timer, so a stuck control loop is not noticed (CWE-1322) | Block the loop | Feed it at the end of a complete loop |
| JAVA-SAF-06 | Bypass, override or test mode of a protection in the code (CWE-1164) | Switch it on in a test | Only with a person, a time limit and a record |
| JAVA-SAF-07 | Control cycle depends on sleep, garbage collection or a blocking call (CWE-400) | Measure the longest cycle under load | Fixed-rate schedule with a check of the delay, and control in a real controller |
| JAVA-SAF-08 | Units mixed: one name says bar, seconds or degrees, the other psi, milliseconds or fahrenheit (CWE-682) | Compare with a known value | One unit inside, converted at the edge |
| JAVA-SAF-09 | Program end or stop does not bring outputs to the safe state (CWE-703) | Stop it with SIGTERM in a test | A shutdown hook, and a safe state in the device itself |
| JAVA-SAF-10 | Two commands that must never be on together can both be set (CWE-662) | Set both | One place that decides, and an interlock in the device |
| JAVA-SAF-11 | Output can switch many times a second (CWE-799) | Give an input that flickers | Minimum on and off times |
| JAVA-SAF-12 | Missing or wrong setting falls back to a dangerous value (CWE-1188) | Remove the setting | Refuse to start, or the safe value |
| JAVA-SAF-13 | Command that moves equipment has no check of who sends it (CWE-862) | Send it without the right | Check user, role and place |
| JAVA-SAF-14 | Command or bypass leaves no record of who and why (CWE-223) | Do it and look for the record | Record both |

## Gateways, OSGi, Java ME, Java Card and real-time Java

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-EMB-01 | OSGi bundle or component can import, start or change everything (CWE-732) | Inspection. Read the manifest | Name the packages, and check signatures |
| JAVA-EMB-02 | OSGi console, HTTP service or device management open without login (CWE-306) | Connect to it on a test gateway | Switch it off, or login |
| JAVA-EMB-03 | Service, listener or thread stays when the bundle stops (CWE-404) | Start and stop it ten times and count | Undo everything in stop() or @Deactivate |
| JAVA-EMB-04 | Update or bundle installed from an address without checking its signature (CWE-494) | Offer a marker bundle from a local server | Signature, version and way back |
| JAVA-EMB-05 | OSGi service used after it is gone (CWE-672) | Stop the other bundle | @Reference with a dynamic policy, and a check |
| JAVA-EMB-06 | Java ME record store, push or serial port holds or takes data without protection (CWE-522) | Read it with another program | Encrypt, and check the sender |
| JAVA-EMB-07 | Java Card: PIN or key compared, stored or reset the wrong way (CWE-404) | Try the PIN with the card taken out in between | OwnerPIN, and check before the count |
| JAVA-EMB-08 | Java Card or small device makes objects in every call and runs out of memory (CWE-400) | Call it 10,000 times | Make them once at installation |
| JAVA-EMB-09 | Real-time Java thread uses the heap, or waits for a thread that does (CWE-667) | Force a collection during the cycle | Scoped or immortal memory |
| JAVA-EMB-10 | Pin, serial port or bus of the gateway written from a web or message handler without a check (CWE-284) | Send it without the right | A list, limits and rights |

## Android apps

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-AND-01 | Activity, service, receiver or provider open to every app (CWE-926) | Start it from a second test app | exported=false, or a signature permission |
| JAVA-AND-02 | Intent or broadcast without a named receiver carries data (CWE-927) | Receive it with a second test app | Name the receiver, or a permission |
| JAVA-AND-03 | WebView with JavaScript, file access or a Java interface shows outside pages (CWE-749) | Load a local marker page | Own pages only, and no interface |
| JAVA-AND-04 | File, preference or provider readable or writable for all apps (CWE-276) | Inspection. Read the mode | MODE_PRIVATE |
| JAVA-AND-05 | Clear text traffic allowed (CWE-319) | Inspection. Read the manifest and the network settings | Off, with exceptions by name |
| JAVA-AND-06 | debuggable or allowBackup is on (CWE-489) | Inspection. Read the manifest | Off |
| JAVA-AND-07 | Command to equipment taken from an intent, link or broadcast without a check (CWE-925) | Send it from a second test app | Check the sender, and ask the person |
| JAVA-AND-08 | Secret in shared preferences, on the SD card or in a log (CWE-312) | Read it on a test phone | Android Keystore |
| JAVA-AND-09 | PendingIntent that others can change (CWE-285) | Change it from a second test app | FLAG_IMMUTABLE |
| JAVA-AND-10 | Deep link leads to an action without asking (CWE-939) | Open the link | Show what will happen, and ask |
| JAVA-AND-11 | Old minSdk or targetSdk switches protections off (CWE-1104) | Inspection. Read the build | A current target |

## Desktop and operator screens

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-GUI-01 | Screen changed from another thread than the one for the screen (CWE-662) | Do it many times under load | SwingUtilities.invokeLater or Platform.runLater |
| JAVA-GUI-02 | Slow work on the thread for the screen; the operator sees a frozen picture (CWE-833) | Let it take 10 seconds | SwingWorker or Task |
| JAVA-GUI-03 | Password typed into a field that shows it (CWE-549) | Inspection. Read the class | JPasswordField or PasswordField |
| JAVA-GUI-04 | Outside text shown as HTML in a label, tooltip or browser part (CWE-79) | Pass &lt;html>&lt;b>marker | html.disable, or plain text |
| JAVA-GUI-05 | Operator is not told that values are old or that a command failed (CWE-357) | Cut the connection and look at the screen | Show age and quality, and each refused command |

## Builds and packages

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-BLD-01 | Repository or download over http (CWE-319) | Inspection. Read the build file | https |
| JAVA-BLD-02 | File or tool downloaded without a checksum (CWE-494) | Inspection. Read the build file | A checksum or signature |
| JAVA-BLD-03 | Version not fixed: LATEST, RELEASE, + or a range (CWE-1357) | Inspection. Read the build file | A fixed version, and a lock file |
| JAVA-BLD-04 | SNAPSHOT or test library in the product (CWE-489) | Inspection. Read the build file | A release, and the test scope |
| JAVA-BLD-05 | Several repositories, and nobody says which package comes from which; an outsider can publish the same name (CWE-427) | Inspection. Read the build file | Name the groups for each repository |
| JAVA-BLD-06 | Checks switched off in the build: tests, dependency check, verification or lint (CWE-693) | Inspection. Read the build file | Switch them on |
| JAVA-BLD-07 | Java version of the build is no longer supported, or not stated (CWE-1104) | Inspection. Read the build file | A supported long-term version |
| JAVA-BLD-08 | Build runs code from outside: a script from an address, or a plugin without a version (CWE-829) | Inspection. Read the build file | A fixed copy |
| JAVA-BLD-09 | Library taken from a folder of the machine (system scope, flatDir, lib folder) without a version (CWE-426) | Inspection. Read the build file | A repository, with version and checksum |
| JAVA-BLD-10 | Compiled with debug information or without -Xlint in the product build (CWE-489) | Inspection. Read the build file | Separate settings for the product |
| JAVA-BLD-11 | Container runs Java as root, or on an old image (CWE-250) | Inspection. Read the Dockerfile | USER, and a supported image |

## Compiled Java

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-JAR-01 | JAR has a library inside with known vulnerabilities, or an old one repackaged (CWE-1104) | Inspection. Read what is inside | A supported version |
| JAVA-JAR-02 | JAR is not signed, or the signature is broken or weak (CWE-347) | Inspection. jarsigner -verify | Sign it, and check before loading |
| JAVA-JAR-03 | Compiled class calls something dangerous, and there is no source to read (CWE-676) | Inspection. Read the calls in the note | Ask the maker, or test it |
| JAVA-JAR-04 | Compiled for a Java version that is no longer supported (CWE-1104) | Inspection. Read the class file version | Build it again |
| JAVA-JAR-05 | Same class in two JARs; the order on the class path decides (CWE-1078) | Inspection. Read the list | Keep one |
| JAVA-JAR-06 | JAR has something that does not belong there: a program, script, agent or class that was changed (CWE-506) | Inspection. Read the list | Ask where it comes from |
| JAVA-JAR-07 | Password or key in a compiled class or a file in the JAR (CWE-798) | Inspection. Read the place in the note | Replace it, then take it out |

## How the program is started

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-JVM-01 | Debugger port open in the start command (jdwp) (CWE-489) | Inspection. Read the options | Remove it |
| JAVA-JVM-02 | Remote management switched on without login or TLS in the start command (CWE-306) | Inspection. Read the options | Login and TLS, or local only |
| JAVA-JVM-03 | Protection switched off in the start command: verification, certificates, module borders or disabled algorithms (CWE-693) | Inspection. Read the options | Remove the option |
| JAVA-JVM-04 | Password in the start command (CWE-214) | Inspection. Read the options | A file with rights |
| JAVA-JVM-05 | No memory limit, or the program does not end when memory runs out (CWE-400) | Inspection. Read the options | -Xmx, -XX:+ExitOnOutOfMemoryError and a restart that is safe |
| JAVA-JVM-06 | Weak setting in java.security or a policy file (CWE-693) | Inspection. Read the file | The default of a current Java |
| JAVA-JVM-07 | Protection relies on the Security Manager, which does nothing from Java 24 on (CWE-693) | Inspection. Read which Java runs it | A separate process, container or user |

## Legacy backlog: old versions, functions and libraries

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-OLD-01 | Function that is deprecated and will be removed, or is already gone (CWE-477) | Inspection. Read the call | The replacement in the note |
| JAVA-OLD-02 | Applet, Java Web Start or browser plug-in (CWE-477) | Inspection. Read the class | A program with its own Java, or a web page |
| JAVA-OLD-03 | Class that is replaced for good: Vector, Hashtable, StringTokenizer, Date functions (CWE-477) | Inspection. Read the call | The replacement in the note |
| JAVA-OLD-04 | Package that Java no longer brings along (javax.xml.bind, corba, sun.misc and others) (CWE-477) | Inspection. Read the import | The library or package in the note |
| JAVA-OLD-05 | Java version without security fixes (CWE-1104) | Inspection. Read where it is named | A supported long-term version |
| JAVA-OLD-06 | Library with known vulnerabilities (CWE-1395) | Inspection. Read the list in the note | The version that has the fix |
| JAVA-OLD-07 | Library that nobody maintains any more (CWE-1104) | Inspection. Read the note | The successor in the note |
| JAVA-OLD-08 | Application server or framework without security fixes (CWE-1104) | Inspection. Read the note | A supported version |
| JAVA-OLD-09 | Raw types, checks switched off or language features from before Java 5 (CWE-477) | Inspection. Read the line | Type arguments |
| JAVA-OLD-10 | Old Java EE part: entity beans, JAX-RPC, RMI over IIOP, HTTP invoker (CWE-477) | Inspection. Read the class | The replacement in the note |

## Quality and maintainability

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-QLT-01 | Method too complex to test completely (CWE-1121) | Inspection. Count the branches | Split it |
| JAVA-QLT-02 | File, class or method very long (CWE-1080) | Inspection. Count the lines | Split it |
| JAVA-QLT-03 | Code that never runs, or a private method nobody calls (CWE-561) | Inspection. Read the callers | Remove it |
| JAVA-QLT-04 | Value stored and never used (CWE-563) | Inspection. Read the variable | Use it, or remove it |
| JAVA-QLT-05 | Condition is always false or always true (CWE-570) | Inspection. Read the condition | Correct it, or remove it |
| JAVA-QLT-06 | = where == is meant, or the other way around (CWE-481) | Run it with both values | ==, or a statement of its own |
| JAVA-QLT-07 | Indented line does not belong to the if, for or while above it; or a stray semicolon (CWE-483) | Run it with the condition false | Braces |
| JAVA-QLT-08 | Loop that never ends (CWE-835) | Run it with a time limit | A way out |
| JAVA-QLT-09 | Method calls itself without an end, or as deep as the input says (CWE-674) | Pass a very deep input | A limit, or a loop |
| JAVA-QLT-10 | Two branches or conditions are the same (CWE-1164) | Inspection. Compare them | Correct the second one |
| JAVA-QLT-11 | & or \| where && or \|\| is meant, or a sign that does nothing (CWE-480) | Inspection. Read the line | The short form |
| JAVA-QLT-12 | Empty block or stray statement (CWE-1071) | Inspection. Read the line | Fill it, or remove it |
| JAVA-QLT-13 | Warnings switched off for everything (CWE-1127) | Inspection. Read the annotation | Only the one that is meant, with a reason |
| JAVA-QLT-14 | Number of rounds of a loop comes from outside without a limit (CWE-606) | Pass a huge number | A limit |
| JAVA-QLT-15 | Time to wait comes from outside without a limit (CWE-400) | Pass a very long time | A limit |

## Reported by a compiler or analyzer

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| JAVA-ANA-01 | Reported by the compiler or an analyzer (CWE-710) | Read the note, then test the line | What the note says |
