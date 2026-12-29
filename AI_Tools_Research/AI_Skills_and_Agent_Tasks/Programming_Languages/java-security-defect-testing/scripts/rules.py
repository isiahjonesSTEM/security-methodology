#!/usr/bin/env python3
"""Every check in one table: weakness, how to prove it, how to repair it, and how serious it is by nature.

  python3 rules.py            list the checks
  python3 rules.py --write    rebuild references/checks.md and references/coding-standards.md from this table

kind: run      outside input here can take over the program, or do something it must not do
      expose   a security control or data is weak
      rely     reliability, logic or portability
proof: T = needs a test (prove.py), I = settled by reading the line, the build or the setting
The last column names the nearest rules of the SEI CERT Oracle Coding Standard for Java, where there is one.
"""
import os
import re
import sys

GROUPS = {"NUL": "Null and Optional", "NUM": "Numbers and sizes", "TIM": "Time and dates", "TXT": "Text", "EQL": "Equality, hashing and order", "COL": "Collections and arrays", "STM": "Streams and lambdas", "CLS": "Classes, objects and casts", "EXC": "Exceptions and errors",
          "CON": "Threads and locks", "RES": "Files, connections and memory", "RFL": "Reflection, class loading and agents", "NAT": "Native code", "SER": "Stored Java objects", "RMI": "RMI, JMX and JNDI", "EXP": "Expressions, templates and scripts", "XML": "XML", "PAR": "JSON, YAML and other parsers",
          "FIL": "File paths and archives", "CMD": "Commands and programs", "SQL": "Databases and mappers", "INJ": "Other places where text becomes an instruction", "WEB": "Web requests and answers", "ACC": "Logins, sessions and rights", "FRM": "Spring, Jakarta EE and other frameworks", "NET": "Network and serial input",
          "TLS": "TLS and certificates", "CRY": "Cryptography", "SEC": "Secrets", "LOG": "Logging, disclosure and debug code", "SCD": "SCADA, HMI and building automation in Java", "PRT": "Industrial and IoT protocols", "SAF": "Functional safety and control behavior", "EMB": "Gateways, OSGi, Java ME, Java Card and real-time Java",
          "AND": "Android apps", "GUI": "Desktop and operator screens", "BLD": "Builds and packages", "JAR": "Compiled Java", "JVM": "How the program is started", "OLD": "Legacy backlog: old versions, functions and libraries", "QLT": "Quality and maintainability", "ANA": "Reported by a compiler or analyzer"}
TABLE = """
NUL-01|CWE-476|rely|T|Value that is null on this path is used|Take the path and catch the NullPointerException|Handle the missing value where it arises|EXP01-J
NUL-02|CWE-690|rely|T|Result that can be null is used without a check|Make the call find nothing|Check it, or use a default|EXP01-J
NUL-03|CWE-476|rely|T|Checked for null, and also used without a check on the same path|Pass null|One check before the first use|EXP01-J
NUL-04|CWE-476|rely|T|Used first, and only then checked for null|Pass null|Move the check up, or remove it when null cannot happen|EXP01-J
NUL-05|CWE-476|rely|T|Check for null joined with the wrong operator, so the second half runs with null|Pass null|&& for "not null and", \\|\\| for "null or"|EXP01-J
NUL-06|CWE-754|rely|T|Optional.get() without checking that something is there|Make the source empty|orElse, orElseThrow or ifPresent|
NUL-07|CWE-476|rely|T|Method that promises an Optional returns null|Take that path and call a method of the result|Optional.empty()|
NUL-08|CWE-476|rely|T|Wrapper type that can be null is turned into a plain number|Pass or look up a missing value|Check first, or getOrDefault|EXP01-J
NUL-09|CWE-476|rely|T|Method that returns an array or collection returns null instead of an empty one|Take that path and loop over the result|Return an empty one|MET55-J
NUL-10|CWE-476|rely|T|equals() or compareTo() called on a value that can be missing, with a constant on the other side|Pass null|Constant first, or Objects.equals|EXP01-J
NUM-01|CWE-190|rely|T|Calculation with a value from outside can overflow|Pass values near the end of the range|Math.addExact and its family, or check the range first|NUM00-J
NUM-02|CWE-191|rely|T|Subtraction with a value from outside can underflow|Pass the lowest value|Math.subtractExact, or check the range first|NUM00-J
NUM-03|CWE-190|rely|T|int calculation stored as long; it overflows before it is stored|Use values above 2 billion|Make one operand long|NUM00-J
NUM-04|CWE-197|rely|T|Value cut off by a cast to a smaller type|Pass a value above the smaller range|Math.toIntExact, or check the range first|NUM12-J
NUM-05|CWE-369|rely|T|Division or remainder by a value that can be zero|Pass zero|Check it first, and say what the result is then|NUM02-J
NUM-06|CWE-681|rely|T|Whole numbers divided, and the result kept as a decimal number|Divide 1 by 2|Make one operand double|NUM50-J
NUM-07|CWE-1077|rely|T|Decimal numbers compared with == or !=|Compare 0.1 + 0.2 with 0.3|Compare with a tolerance, or use BigDecimal|NUM53-J
NUM-08|CWE-682|rely|I|Comparison with NaN, which is always false|Inspection. Read the line|Double.isNaN|NUM07-J
NUM-09|CWE-20|rely|T|Decimal number from outside used without excluding NaN and infinity|Pass "NaN" and "Infinity"|Double.isFinite, then the range|NUM08-J
NUM-10|CWE-682|rely|I|BigDecimal made from a double|Inspection. new BigDecimal(0.1) is not 0.1|BigDecimal.valueOf, or a string|NUM10-J
NUM-11|CWE-682|rely|T|Math.abs of a hash or random number; the lowest value stays negative|Pass Integer.MIN_VALUE|Math.floorMod, or a mask|NUM00-J
NUM-12|CWE-1335|rely|I|Shift by more bits than the type has, or by a negative number|Inspection. Read the types|Use long, or the right count|NUM14-J
NUM-13|CWE-704|rely|I|Number that starts with 0 is read as octal|Inspection. Read the number|Remove the zero|DCL50-J
NUM-14|CWE-196|rely|T|Signed byte used as a number, index or length without & 0xFF|Pass a byte above 127|value & 0xFF, or Byte.toUnsignedInt|NUM52-J
NUM-15|CWE-834|rely|I|Loop counter is a decimal number|Inspection. Read the loop|Count with an int|NUM09-J
NUM-16|CWE-681|rely|T|Large whole number stored as float or double loses its last digits|Store 16777217 in a float|long, or BigDecimal|NUM13-J
NUM-17|CWE-190|rely|T|Compound assignment such as += hides a cast that cuts the value off|Add until it passes the range|Write the calculation out, with the wider type|EXP54-J
NUM-18|CWE-190|rely|T|Average or middle calculated as (a + b) / 2 can overflow|Use two values near the maximum|a + (b - a) / 2, or >>> 1|NUM00-J
NUM-19|CWE-248|rely|T|Text from outside turned into a number, and nobody catches a wrong one|Pass letters|Catch NumberFormatException where the value can still be refused|ERR08-J
NUM-20|CWE-682|rely|T|BigDecimal divided without a rounding rule|Divide 1 by 3|Give scale and RoundingMode|
NUM-21|CWE-682|rely|I|Result of a BigDecimal or BigInteger method is thrown away; the object does not change|Inspection. Read the call|Store the result|EXP00-J
NUM-22|CWE-783|rely|I|Shift or bit operation mixed with + or == without brackets runs in another order than it reads|Inspection. Read the line|Add brackets|EXP53-J
TIM-01|CWE-362|rely|T|SimpleDateFormat, Calendar or NumberFormat shared between threads|Use it from several threads at once|DateTimeFormatter, or one object for each use|
TIM-02|CWE-367|rely|T|Wall clock used to measure a time span or a timeout; it can jump|Set the clock back during the wait on a test machine|System.nanoTime|
TIM-03|CWE-682|rely|T|nanoTime values compared with < or >, which fails when the counter wraps|Compare values on both sides of the wrap|Compare the difference with 0|
TIM-04|CWE-682|rely|T|Date pattern with YYYY, DD or hh where yyyy, dd or HH is meant|Format December 31 and 13:00|yyyy, dd and HH|
TIM-05|CWE-682|rely|T|Time without a zone used for something that crosses zones or the change to summer time|Run it with two default zones|Instant or ZonedDateTime|
TIM-06|CWE-682|rely|I|Month given as 1 to 12 where the class counts from 0|Inspection. Read the call|Calendar.JANUARY and its family, or LocalDate|
TIM-07|CWE-190|rely|T|Time span calculated in int milliseconds overflows after 24 days|Use 30 days|long, or Duration|NUM00-J
TXT-01|CWE-176|rely|T|Bytes turned into text or back without naming the character set|Run with another default character set|StandardCharsets.UTF_8|STR04-J
TXT-02|CWE-178|expose|T|toLowerCase or toUpperCase without a Locale before a comparison|Run it with a Turkish locale|Locale.ROOT, or equalsIgnoreCase|STR02-J
TXT-03|CWE-180|expose|T|Text checked first and changed after that, such as normalized or decoded|Pass a form that only becomes dangerous after the change|Change first, then check|IDS01-J
TXT-04|CWE-134|expose|T|Format text comes from outside|Pass %s%s%s%n|Fixed format text, data as arguments|IDS06-J
TXT-05|CWE-685|rely|T|Format text and arguments do not match|Run the line|Make number and type match|
TXT-06|CWE-1333|expose|T|Regular expression with nested repetition, used on text from outside|Pass 30 repeated characters and one wrong one|Rewrite it without nested repetition, and limit the length|IDS08-J
TXT-07|CWE-625|expose|T|Regular expression built from outside text|Pass .* and an expensive pattern|Pattern.quote, or a fixed list|IDS08-J
TXT-08|CWE-625|expose|T|Pattern checked with find(), so that extra text around it passes|Put wrong text before and after a good value|matches(), or anchors|
TXT-09|CWE-628|rely|T|replaceAll or split with a special character such as . or \\| or $ meant as plain text|Run it on a value with that character|replace, or Pattern.quote|
TXT-10|CWE-1046|rely|I|Text built with + inside a loop|Inspection. Read the loop|StringBuilder|
TXT-11|CWE-253|rely|T|indexOf() > 0 misses a match at the very start|Put the match first|indexOf() >= 0, or contains|
TXT-12|CWE-253|rely|I|Result of a String method is thrown away; text never changes in place|Inspection. Read the call|Store the result|EXP00-J
TXT-13|CWE-135|rely|T|Length or cut by char splits characters outside the basic plane|Pass an emoji at the cut|codePointCount and offsetByCodePoints|STR01-J
EQL-01|CWE-597|rely|T|Text compared with == or !=|Compare with new String("x")|equals|EXP50-J
EQL-02|CWE-595|rely|T|Wrapper numbers compared with == or !=; true only up to 127|Compare two values of 1000|equals, or plain numbers|EXP03-J
EQL-03|CWE-581|rely|T|Class has equals() without hashCode(), or the other way around|Put two equal objects in a HashSet|Write both|MET09-J
EQL-04|CWE-697|rely|T|equals() with another parameter type than Object does not replace the inherited one|Compare through a variable of type Object|equals(Object), with @Override|MET08-J
EQL-05|CWE-697|rely|T|equals() compares values of types that can never be equal|Run it with equal contents|Compare the same type|
EQL-06|CWE-595|rely|T|Arrays compared with == or equals(), which compare the address|Compare two arrays with the same content|Arrays.equals|EXP02-J
EQL-07|CWE-190|rely|T|compare or compareTo subtracts numbers and can overflow|Compare a large positive with a large negative|Integer.compare|MET10-J
EQL-08|CWE-697|rely|T|hashCode() or key uses a field that changes while the object is in a set or map|Change it and look the object up|Use fields that never change|
EQL-09|CWE-486|expose|T|Class compared by its name|Load a class with the same name from another loader|Compare the Class objects, or instanceof|OBJ09-J
EQL-10|CWE-697|rely|I|Object compared with itself|Inspection. Read the line|Compare with the other one|
EQL-11|CWE-697|rely|T|compareTo or a Comparator never returns 0 or not both signs|Sort equal elements|Comparator.comparing|MET10-J
EQL-12|CWE-581|rely|T|equals() fails with null or another class instead of returning false|Call equals(null)|instanceof first|MET08-J
COL-01|CWE-129|rely|T|Index from outside used without checking both ends|Pass -1 and the length|Check 0 <= i && i < length|
COL-02|CWE-193|rely|T|Loop runs to <= length or size()|Run the loop once|<|
COL-03|CWE-662|rely|T|Collection changed while a loop goes over it|Remove the second of three elements|removeIf, or Iterator.remove|MSC06-J
COL-04|CWE-628|rely|T|remove, contains or get asked for a type the collection cannot hold|Look up a value that is there|Pass the right type|EXP04-J
COL-05|CWE-362|rely|T|HashMap, ArrayList or another plain collection shared between threads|Write from several threads at once|ConcurrentHashMap and its family, or one lock|LCK04-J
COL-06|CWE-367|rely|T|containsKey, get and put as separate steps on a shared map|Run it from two threads|computeIfAbsent or putIfAbsent|VNA03-J
COL-07|CWE-374|expose|T|Private array or collection given out or taken in without a copy|Change it from outside|A copy, or List.copyOf|OBJ05-J, OBJ06-J
COL-08|CWE-789|expose|T|Memory reserved in a size that comes from outside|Pass a huge and a negative size|A limit first|MSC05-J
COL-09|CWE-582|expose|I|Public constant array, collection or date can be changed by everybody|Inspection. Read the field|Private, and give out a copy or List.of|OBJ10-J
COL-10|CWE-628|rely|T|List from Arrays.asList, List.of or toList changed later|Run the change|new ArrayList around it|
COL-11|CWE-628|rely|T|toArray, asList or varargs used with an array of plain numbers, which becomes one element|Print the size|Stream or a loop|
COL-12|CWE-401|rely|T|Cache or static collection only grows|Add entries for a while and look at the memory|A limit, or weak keys|MSC04-J
COL-13|CWE-835|rely|T|next() called without hasNext(), or twice in one round|Use an odd number of elements|One next() for each hasNext()|
STM-01|CWE-573|rely|T|Stream used a second time|Run both uses|Make a new stream|
STM-02|CWE-362|rely|T|Lambda of a parallel stream changes something shared|Run it with many elements and compare|collect or reduce|
STM-03|CWE-561|rely|I|Stream without a final step does nothing|Inspection. Read the chain|Add forEach, collect or another final step|
STM-04|CWE-772|rely|T|Stream over files or a database is not closed|Run it many times and count open files|try-with-resources|FIO04-J
STM-05|CWE-248|rely|T|Collectors.toMap without a rule for double keys|Use two elements with the same key|Give a merge function|
STM-06|CWE-835|rely|T|Endless stream without a limit|Run it with a time limit|limit or takeWhile|
STM-07|CWE-662|rely|T|Source changed inside its own stream or forEach|Run it with several elements|Collect first, then change|MSC06-J
STM-08|CWE-617|rely|I|peek or map used for its side effect, which can be skipped|Inspection. Read the chain|forEach|
CLS-01|CWE-843|rely|T|Cast to a type that was not checked|Pass an object of another type|instanceof first|
CLS-02|CWE-665|rely|T|Constructor calls a method that a subclass can replace; it runs before the subclass is ready|Make a subclass that uses its own field there|final or private method|MET05-J
CLS-03|CWE-362|expose|T|Object gives itself away in its constructor, such as to a thread or listener|Use it from the other side at once|A factory method that registers it afterwards|TSM01-J
CLS-04|CWE-580|rely|I|clone() does not call super.clone()|Inspection. Read the method|super.clone(), or a copy constructor|MET53-J
CLS-05|CWE-374|rely|T|clone() copies references to arrays or collections, so both objects share them|Change one and look at the other|Copy the parts that can change|OBJ04-J
CLS-06|CWE-568|rely|I|finalize() does not call super.finalize(), or is called directly|Inspection. Read the method|Cleaner or AutoCloseable|MET12-J
CLS-07|CWE-477|rely|I|finalize() used to release something; nobody knows when it runs, and it is being removed|Inspection. Read the method|AutoCloseable, or Cleaner as a safety net|MET12-J
CLS-08|CWE-500|expose|I|Public static field that is not final|Inspection. Read the field|Private, or final|OBJ10-J
CLS-09|CWE-665|rely|T|Static fields that need each other are set in the wrong order|Read the value after loading the class|Reorder, or set in one static block|DCL00-J
CLS-10|CWE-1108|rely|I|Field or local variable hides one with the same name, or is set to itself|Inspection. Read the assignment|this.name, or another name|DCL51-J
CLS-11|CWE-484|rely|T|Case runs on into the next one|Pass the first value|break, return or ->|MSC52-J
CLS-12|CWE-478|rely|T|switch without a default does nothing for an unknown value|Pass a value that is not listed|default that refuses it|
CLS-13|CWE-567|rely|T|Instance method writes a static field|Use two objects and compare|An instance field, or a static method with a lock|
CLS-14|CWE-710|rely|T|enum ordinal() stored or sent; it changes when the list changes|Insert a value in front|A fixed code for each value|DCL56-J
CLS-15|CWE-486|expose|I|Singleton that can be made twice, by reading it back or by a copy|Inspection. Read the class|enum with one value, or readResolve|MSC07-J
CLS-16|CWE-460|expose|T|Constructor that checks and throws can still leave a half-made object behind|Subclass it with finalize() in a test|final class, or check before super()|OBJ11-J
EXC-01|CWE-390|rely|T|Exception caught and nothing done|Make it happen|Handle it, or let it go on|ERR00-J
EXC-02|CWE-396|rely|I|Catches Exception, RuntimeException or Throwable, also the ones nobody thought of|Inspection. Read the block|Catch what can be handled|ERR08-J
EXC-03|CWE-397|rely|I|Method declares or throws Exception or Throwable|Inspection. Read the method|The exact exceptions|ERR07-J
EXC-04|CWE-395|rely|I|NullPointerException caught instead of prevented|Inspection. Read the block|Check for null|ERR08-J
EXC-05|CWE-584|rely|T|return, break or throw in finally swallows the exception|Throw in the try block|Move it out of finally|ERR04-J
EXC-06|CWE-755|rely|T|Exception replaced by a new one without its cause|Look at the stack trace|Pass the cause on|
EXC-07|CWE-391|rely|T|InterruptedException swallowed, so the thread cannot be stopped|Interrupt it and wait for the end|Thread.currentThread().interrupt(), or pass it on|THI05-J
EXC-08|CWE-755|rely|T|OutOfMemoryError, StackOverflowError or Error caught, and work goes on|Make it happen in a test|Let the program end in its safe state|ERR08-J
EXC-09|CWE-754|rely|I|Result that says whether it worked is ignored|Inspection. Read the call|Check it, or use the variant that throws|EXP00-J
EXC-10|CWE-253|rely|T|Result compared with the wrong failure value|Make the call fail|The value the documentation names|EXP00-J
EXC-11|CWE-617|expose|T|assert used to check input or rights; it is switched off in normal use|Run without -ea|if and throw|MET01-J
EXC-12|CWE-705|rely|T|System.exit or halt in code that others call|Call it from a test|Throw, and let the main program decide|ERR09-J
EXC-13|CWE-460|rely|T|Exception between two changes leaves the object half changed|Throw in between and read both values|Work on a copy, then swap|ERR03-J
EXC-14|CWE-248|rely|T|Task given to a thread pool can fail without anybody noticing|Throw inside the task|Look at the Future, or catch and report in the task|TPS03-J
EXC-15|CWE-561|rely|I|new Exception(...) made and not thrown|Inspection. Read the line|Add throw|
EXC-16|CWE-705|expose|T|Failed check is caught, and the program goes on as if it had passed|Make the check fail|Stop in the catch block|ERR00-J
CON-01|CWE-572|rely|T|run() called instead of start(), so nothing runs beside|Print the thread name|start(), or an executor|THI00-J
CON-02|CWE-609|rely|T|Checked, locked and checked again without volatile|Review with a concurrency test|volatile, or a holder class|LCK10-J
CON-03|CWE-567|rely|T|Field shared between threads without lock, volatile or an atomic type|Write in one thread, read in the other|volatile, atomic type or lock|VNA00-J
CON-04|CWE-366|rely|T|++ or += on a shared field; a volatile field does not help|Count from two threads|AtomicInteger, or a lock|VNA02-J
CON-05|CWE-833|rely|T|Two locks taken in different orders|Hold both ends in two threads|One fixed order|LCK07-J
CON-06|CWE-667|rely|T|lock() without unlock() in finally|Throw between them, then lock again|try and finally right after lock()|LCK08-J
CON-07|CWE-662|rely|T|wait() not in a loop that checks the condition|Wake it without the condition|while around wait()|THI03-J
CON-08|CWE-662|rely|T|notify() wakes only one, maybe the wrong one|Let two threads wait for different things|notifyAll(), or Condition|THI02-J
CON-09|CWE-667|rely|T|Lock on something others can lock too: text, a wrapper, a class of others, or a public object|Hold it from outside|private final Object lock|LCK00-J, LCK01-J
CON-10|CWE-667|rely|T|Lock on a field that gets a new object|Change the field while a thread holds the lock|Make it final|LCK00-J
CON-11|CWE-764|rely|T|Lock kept while the thread sleeps, waits for the network or a file|Let the slow part hang|Do the slow part outside|LCK09-J
CON-12|CWE-477|rely|I|Thread.stop, suspend, resume or destroy|Inspection. Read the call|Interrupt, and a flag|THI05-J
CON-13|CWE-400|expose|T|Threads or tasks without a limit, one for each request|Send many requests|A pool with a limit and a bounded queue|TPS00-J, TPS01-J
CON-14|CWE-832|rely|T|unlock() without holding the lock, notify() without it, or locked twice|Run the path|Match each lock with one unlock|LCK08-J
CON-15|CWE-833|rely|T|Task waits for another task in the same pool|Fill the pool|Another pool, or thenCompose|TPS01-J
CON-16|CWE-488|expose|T|ThreadLocal not cleared in a pool, so the next user sees the data of the last|Run two users on one thread|remove() in finally|TPS04-J
CON-17|CWE-833|rely|T|Wait without a time limit: get(), join(), await(), take() or acquire()|Never deliver the result|The variant with a time limit|
CON-18|CWE-662|rely|T|Thread.sleep used to wait for another thread|Make the other one slower|CountDownLatch, or Future|
CON-19|CWE-585|rely|I|Empty synchronized block|Inspection. Read the block|Put the shared work in, or remove it|
CON-20|CWE-543|rely|T|Singleton or shared object made without a lock|Call it from many threads at once|Holder class, or enum|MSC07-J
CON-21|CWE-404|rely|T|Executor, timer or thread is never stopped|End main() and see whether the program ends|shutdown(), or try-with-resources from Java 19 on|TPS02-J
CON-22|CWE-667|rely|T|Synchronized block with slow work on a virtual thread holds its carrier before Java 24|Start more tasks than processors|ReentrantLock, or Java 24|
CON-23|CWE-662|rely|T|Getter and setter do not use the same lock|Write and read from two threads|Both synchronized, or both volatile|VNA00-J
CON-24|CWE-755|rely|T|Exception ends a scheduled task for good, without a word|Throw once and count the runs|try and catch around the whole task|TPS03-J
CON-25|CWE-572|rely|I|Framework thread rules broken: own threads or locks in a servlet or EJB|Inspection. Read the class|ManagedExecutorService|
RES-01|CWE-772|rely|T|File, connection or stream is not closed on every path|Throw in between and count open files|try-with-resources|FIO04-J
RES-02|CWE-459|rely|T|Temporary file stays behind|Run it and look into the folder|Delete it in finally|FIO03-J
RES-03|CWE-379|expose|T|Temporary file in a folder everybody can write, with a name that can be guessed|Create the file first in a test folder|Files.createTempFile|FIO00-J, FIO03-J
RES-04|CWE-378|expose|T|File or folder created with rights for everybody|Read the rights afterwards|Give the rights when it is created|FIO01-J
RES-05|CWE-252|rely|T|read() may give less than was asked; the result is ignored|Give a stream that sends in small pieces|readNBytes, readFully, or a loop|FIO10-J
RES-06|CWE-253|rely|T|Result of read() cut to byte or char before it is compared with -1|Read the byte 0xFF|Keep it as int until after the check|FIO08-J
RES-07|CWE-400|expose|T|Reads everything from outside into memory without a limit|Send much more than expected|A limit, or work in pieces|MSC05-J
RES-08|CWE-367|expose|T|File checked first and used after that; it can be swapped in between|Swap it for a link in a test folder|Open once, and check what was opened|FIO00-J
RES-09|CWE-401|rely|T|Listener, inner class or callback keeps a large object alive|Repeat it and look at the memory|Unregister, or a static class|MSC04-J
RES-10|CWE-404|rely|T|close() in finally can throw and hide the first exception, or skip the next close()|Let the first close() fail|try-with-resources|FIO04-J, ERR05-J
RES-11|CWE-775|rely|T|Two streams wrapped around one source, or System.in closed|Read through both|One wrapper|FIO06-J
RES-12|CWE-404|rely|T|Output not flushed before the program ends or the file is renamed|End right after writing and read the file|close() or flush(), and force() before a rename|
RFL-01|CWE-470|run|T|Class loaded or made from a name that comes from outside|Pass the name of a harmless marker class|A fixed list of classes|SEC05-J
RFL-02|CWE-470|run|T|Method or field picked by a name that comes from outside|Pass another method of the class|A fixed list|SEC05-J
RFL-03|CWE-494|run|T|Classes loaded from the network or a folder others can write|Offer a marker class from a local server|Signed and checked, from a protected place|SEC06-J
RFL-04|CWE-749|expose|I|setAccessible opens private parts|Inspection. Read what is opened|A public method, or MethodHandles with a lookup|SEC05-J
RFL-05|CWE-94|run|T|Source text compiled or bytecode defined at run time from outside data|Pass a marker class|Do not compile outside text|
RFL-06|CWE-749|expose|I|Agent or attach interface in a product; it can change every class|Inspection. Read the manifest and options|Remove it from the product|ENV05-J
RFL-07|CWE-749|run|T|Object filled from request fields by reflection, such as BeanUtils.populate|Send a field that should not be set, or class.classLoader|Name the allowed fields|
NAT-01|CWE-111|expose|T|Native method called with outside data that Java did not check|Pass null, a negative length and a long text|Check in a Java wrapper, native method private|SEC08-J, JNI00-J
NAT-02|CWE-114|run|T|Native library loaded by a name or path from outside or from a searched folder|Put a marker library in that folder|System.load with a full, protected path|JNI00-J
NAT-03|CWE-676|run|T|Unsafe used to read or write memory; it is being removed|Pass an address past the end in a test process|VarHandle, or the foreign memory functions|
NAT-04|CWE-119|run|T|Foreign memory or JNA call with a size, signature or lifetime that does not fit|Run it with the longest input under the address sanitizer|Take the signature from the header, and one arena for each lifetime|
NAT-05|CWE-732|expose|I|Native access allowed for every module|Inspection. Read the options|Name the modules|
SER-01|CWE-502|run|T|Java object read back from data that comes from outside|Send a harmless marker class that is on the class path|JSON with fixed classes, or an ObjectInputFilter that names the allowed classes|SER12-J
SER-02|CWE-502|run|T|XMLDecoder, XStream, Kryo, Hessian, SnakeYAML or another mapper that can make any class reads outside data|Send a harmless marker class|Fixed classes only, and the safe setting of the library|SER12-J
SER-03|CWE-502|run|T|JSON mapper picks the class from the data (default typing, @JsonTypeInfo by class, autotype)|Send the name of a marker class|Names with a fixed list|SER12-J
SER-04|CWE-499|expose|I|Password or key in a class that can be stored; it is not transient|Inspection. Read the field|transient, and do not store it|SER03-J
SER-05|CWE-502|expose|T|readObject() takes fields over without checking or copying them|Change a value in the stored bytes|Check, copy, then assign|SER06-J, SER07-J
SER-06|CWE-1066|rely|I|Class that can be stored has no serialVersionUID, so an update cannot read old data|Inspection. Read the class|Add it|SER00-J
SER-07|CWE-594|rely|T|Field or session value that cannot be stored|Store it|transient, or Serializable|
SER-08|CWE-502|expose|T|Filter for stored objects names what is forbidden, or lets everything pass|Send a class that is not on the list|Allow by name, and end with !*|SER12-J
SER-09|CWE-502|expose|T|Stored object has no check that it is unchanged|Change one byte|Sign it, and check before reading|SER02-J
RMI-01|CWE-306|run|T|RMI registry or remote object open without login|List and call it from a second local program|Login and TLS, or another interface|
RMI-02|CWE-306|run|T|JMX open to the network without login or TLS; it can run any code|Connect a local client without a password|Local only, or password file and TLS|ENV05-J
RMI-03|CWE-917|run|T|JNDI name comes from outside|Pass a name for a local marker server|A fixed name, java: only|
RMI-04|CWE-502|run|T|Remote class loading allowed (codebase, trustURLCodebase)|Offer a marker class from a local server|Remove the setting|
RMI-05|CWE-502|run|T|Remote method takes Object or a class that can hold any object|Send a marker class|Plain types, and a filter|SER12-J
EXP-01|CWE-94|run|T|Outside text run as script (Nashorn, Groovy, BeanShell, JavaScript, Jython)|Pass a harmless expression and look for its result|No scripts from outside, or a separate process with few rights|
EXP-02|CWE-917|run|T|Outside text evaluated as expression (SpEL, OGNL, MVEL, EL, JEXL)|Pass 7*7 and look for 49|Fixed expression, data as variable; SimpleEvaluationContext|
EXP-03|CWE-1336|run|T|Outside text used as template (Velocity, FreeMarker, Thymeleaf, Pebble)|Pass a harmless expression and look for its result|Fixed template, data as variable|
EXP-04|CWE-95|expose|I|Script or template engine allowed to reach every Java class|Inspection. Read the settings|A class filter that names what is allowed|
XML-01|CWE-611|run|T|XML parser reads outside entities|Point an entity at a marker file|disallow-doctype-decl, FEATURE_SECURE_PROCESSING and empty ACCESS_EXTERNAL settings|IDS17-J
XML-02|CWE-776|expose|T|XML parser expands entities without a limit|Send nested entities of a harmless size and count|disallow-doctype-decl|MSC05-J
XML-03|CWE-611|run|T|Stylesheet or schema from outside, or allowed to load others|Point it at a marker file|Fixed file, ACCESS_EXTERNAL_STYLESHEET empty|IDS17-J
XML-04|CWE-91|run|T|XML built from text with outside values|Pass a value with a tag|XMLStreamWriter, or escape|IDS16-J
XML-05|CWE-643|run|T|XPath built from outside text|Pass ' or '1'='1|XPathVariableResolver|IDS53-J
XML-06|CWE-347|expose|T|XML signature checked without secure validation, or the wrong element used afterwards|Move the signed part and add another|Secure validation, and use only what the signature covers|
PAR-01|CWE-400|expose|T|Depth or size of JSON, YAML, CBOR or messages without a limit|Send 100,000 opening brackets|Limits of the library, or size first|MSC05-J
PAR-02|CWE-20|expose|T|Values from a message used without checking range and presence|Leave a field out, and send -1 and a huge number|Check each value where it enters|
PAR-03|CWE-915|expose|T|Request mapped onto a stored class with fields the user must not set|Send the field for the role|A class of its own for requests|
PAR-04|CWE-1236|expose|T|Outside text written to CSV or a spreadsheet can start a formula|Write =1+1 and open it|Put ' in front, or quote|
FIL-01|CWE-22|run|T|Path built from outside text|Pass ../marker|Resolve, normalize and check that it stays in the folder|FIO16-J
FIL-02|CWE-22|run|T|Entry name from an archive used as path|Make a ZIP with ../marker|Check that the resolved path starts with the target|IDS04-J
FIL-03|CWE-409|expose|T|Archive unpacked without limits on size and count|Unpack a small file with a very large content|Count what comes out, and stop|IDS04-J
FIL-04|CWE-434|run|T|Uploaded file kept with its own name or type|Upload marker.jsp in a test server|A new name, an allowed list, and a folder outside the web root|FIO00-J
FIL-05|CWE-23|expose|T|Folder check done on text: startsWith without a separator, contains("..") or before decoding|Pass /data-other for /data|Path.startsWith after toRealPath|FIO16-J
FIL-06|CWE-59|expose|T|Link followed where a plain file is expected|Put a link to a marker file there|NOFOLLOW_LINKS|FIO00-J
CMD-01|CWE-78|run|T|Command built from outside text|Pass ; touch marker|ProcessBuilder with a fixed program and separate arguments|IDS07-J
CMD-02|CWE-88|run|T|Outside text becomes an argument that can start with - or /|Pass --help|-- before it, and an allowed pattern|IDS07-J
CMD-03|CWE-426|run|T|Program started by its name only, so the search path decides|Put a marker program first in the path|Full path|
CMD-04|CWE-833|rely|T|Output or error text of a started program is not read; it stops when the pipe is full|Let it write 100 KB|redirectErrorStream and read it all|FIO07-J
CMD-05|CWE-400|rely|T|Started program is not waited for with a time limit|Start one that never ends|waitFor with a time, then destroyForcibly|
CMD-06|CWE-15|run|T|Environment, system property or setting of the program changed with outside data|Pass a name such as java.io.tmpdir|A fixed list of names|ENV02-J
SQL-01|CWE-89|run|T|SQL built from outside text|Pass ' or '1'='1 on a copy of the database|PreparedStatement with ?|IDS00-J
SQL-02|CWE-564|run|T|HQL, JPQL or a Criteria or native query built from outside text|Pass a quote and a condition|setParameter|IDS00-J
SQL-03|CWE-89|run|T|MyBatis ${} or another mapper puts text into the statement|Pass a quote|#{}, or a fixed list for names|IDS00-J
SQL-04|CWE-89|run|T|PreparedStatement made from text that already has the value in it|Pass a quote|? for each value|IDS00-J
SQL-05|CWE-566|expose|T|Row read by a key from the request, and nobody checks whose row it is|Ask for the row of another user|Add the user to the condition|
SQL-06|CWE-943|run|T|Query for MongoDB, Cassandra, Elasticsearch or another store built from outside text|Pass an operator such as $ne|The builder of the driver with values|
SQL-07|CWE-662|rely|T|Several changes that belong together without a transaction|Fail between them and read both tables|setAutoCommit(false), commit, and rollback in catch|
SQL-08|CWE-772|rely|T|Connection, statement or result not returned on every path|Run it more often than the pool is large|try-with-resources|FIO04-J
SQL-09|CWE-400|expose|T|Query without limit on rows or time|Fill the table and ask for all|setMaxRows, setQueryTimeout, pages|
INJ-01|CWE-90|run|T|LDAP filter or name built from outside text|Pass *)(uid=*|filterArgs, or encode for LDAP|IDS54-J
INJ-02|CWE-93|run|T|Outside text with line breaks goes into a mail header, FTP or other line protocol|Pass a line break and a second header|Refuse line breaks|
INJ-03|CWE-117|expose|T|Outside text in the log can add fake lines|Pass a line break and a fake entry|Replace line breaks, or a layout that encodes|IDS03-J
INJ-04|CWE-15|run|T|Outside text goes into a configuration file, JDBC address or connection text|Pass ;INIT= or a second option|Build it from checked parts|
INJ-05|CWE-77|run|T|Outside text goes into a message, topic or prompt that something else carries out|Pass a control character or a second instruction|A fixed list, and a separate place for data|
WEB-01|CWE-79|run|T|Outside text written to a page without encoding|Pass <b>marker</b>|Encode for the place it goes to|IDS51-J
WEB-02|CWE-113|run|T|Outside text in a header or cookie|Pass a line break and a header|Refuse line breaks|IDS52-J
WEB-03|CWE-601|expose|T|Redirect to an address from outside|Pass https://example.test|A fixed list, or only own paths|
WEB-04|CWE-918|run|T|Server opens an address from outside|Pass the address of a local marker server|A fixed list of targets, checked after resolving|
WEB-05|CWE-352|expose|T|Protection against forged requests is switched off, or a GET changes something|Send the request from another page|Tokens on, and POST for changes|
WEB-06|CWE-614|expose|I|Cookie without Secure, HttpOnly or SameSite|Inspection. Read the settings|Set all three|
WEB-07|CWE-942|expose|T|Other origins allowed without a limit, together with login data|Send an Origin header of your own|Name the origins|
WEB-08|CWE-444|expose|I|Protective headers switched off|Inspection. Read the settings|Leave the defaults on|
WEB-09|CWE-501|expose|T|Outside text stored in the session as if it were checked|Follow what reads it|Check first, or another name|
WEB-10|CWE-81|run|T|Outside text in an error page|Pass <b>marker</b> and cause the error|Encode, and a fixed text|
WEB-11|CWE-552|expose|T|Forward or include to a path from outside|Pass /WEB-INF/web.xml in a test server|A fixed list|
WEB-12|CWE-698|expose|T|Work goes on after a redirect or an error answer|Look at what runs after it|return|
WEB-13|CWE-600|expose|T|Exception leaves the servlet and shows inner details|Cause it and read the answer|Error page, and catch at the edge|ERR01-J
WEB-14|CWE-598|expose|T|Password or token in the address or in a GET|Look at the log of the server|POST body or header|
WEB-15|CWE-650|expose|T|Rule in web.xml names some methods, and the others pass|Send HEAD or an invented method|Leave http-method out, or deny-uncovered-http-methods|
WEB-16|CWE-567|rely|T|Request data kept in a field of a servlet, controller or other shared object|Send two requests at once|A local variable|
WEB-17|CWE-1385|expose|T|WebSocket accepts every origin or has no login|Connect from another page|Check the origin and the login in the handshake|
ACC-01|CWE-862|run|T|Request or remote call that changes something has no check of rights|Send it without the right|A check in every method that changes something|
ACC-02|CWE-798|run|T|Fixed password, or a second way in, compared in the code|Log in with it on a copy|Remove it|MSC03-J
ACC-03|CWE-384|expose|T|Session stays the same after login|Compare the session number before and after|changeSessionId()|
ACC-04|CWE-613|expose|I|Session never ends|Inspection. Read the time|15 minutes or what the operation allows|
ACC-05|CWE-208|expose|T|Password, code or token compared with equals, which takes longer the more is right|Measure many comparisons|MessageDigest.isEqual|
ACC-06|CWE-290|expose|T|Caller trusted because of its address, name or a header it sends itself|Send the header yourself|A login or a certificate|
ACC-07|CWE-287|expose|T|Token read without checking its signature, algorithm, end or audience|Send one with alg none and one that ended|A verifier with a fixed algorithm and all checks|
ACC-08|CWE-307|expose|T|Login without a limit on tries|Try 50 times|A delay or lock after some tries, that cannot lock out operators|
ACC-09|CWE-863|expose|T|Rule order or pattern lets a protected path pass|Ask for the path with a slash or other case|Most exact first, and deny at the end|
ACC-10|CWE-862|run|T|Check of rights only in the screen or the client, not in the server|Call the server directly|Check in the server, too|
ACC-11|CWE-269|expose|I|Code runs with more rights than it needs (doPrivileged, run-as, AllPermission)|Inspection. Read what runs inside|The smallest block and right|SEC00-J, ENV03-J
FRM-01|CWE-489|run|T|Spring Actuator, H2 console, Tomcat manager or another management page is open|Open it without login on a test system|Switch it off, or login and own port|
FRM-02|CWE-915|expose|T|Spring binds request fields to an object without a list of allowed fields|Send a field that should not be set|setAllowedFields, or a class for requests|
FRM-03|CWE-489|expose|I|Debug, development or detailed error setting in the product|Inspection. Read the setting|A profile of its own for the product|ENV06-J
FRM-04|CWE-862|expose|T|permitAll or anonymous access for more than public pages|Ask without login|Deny at the end|
FRM-05|CWE-1220|expose|T|@Transactional, @PreAuthorize, @Async or @Cacheable on a private method or called within the class does nothing|Call it that way and look for the effect|Call through the bean|
FRM-06|CWE-20|expose|T|Constraints on a request class are never checked, because @Valid is missing|Send a value that breaks one|@Valid at the parameter|
FRM-07|CWE-200|expose|T|Answer returns a stored class with fields nobody should see|Read the answer|A class of its own for answers|
FRM-08|CWE-16|expose|I|Old Struts, JSF or servlet setting that is known to be unsafe|Inspection. Read the setting|The setting in the note, or a supported version|
FRM-09|CWE-662|rely|T|Exception that is checked does not undo the transaction|Throw it and read the table|rollbackFor|
FRM-10|CWE-522|expose|I|Password encoder that does not protect, such as {noop} or NoOpPasswordEncoder|Inspection. Read the setting|BCrypt, Argon2 or PBKDF2|MSC62-J
NET-01|CWE-1327|expose|T|Server socket open on every network interface|List the open ports|Bind to the one address that is needed|
NET-02|CWE-400|rely|T|Connection or read without a time limit|Connect to a local server that never answers|setSoTimeout and connect with a time|
NET-03|CWE-400|expose|T|Line or message from the network without a limit on its length|Send without an end|Stop at a limit|MSC05-J
NET-04|CWE-130|run|T|Length field from a message used without a check|Send a length larger than the message|Compare with what arrived and with a limit|
NET-05|CWE-319|expose|T|Data or login sent without encryption|Read it with a local listener|TLS|MSC00-J
NET-06|CWE-350|expose|T|Name from a reverse lookup used to decide|Change the name in a test hosts file|Check a certificate|
NET-07|CWE-605|rely|T|Same port opened twice|Start it twice|One server socket|
NET-08|CWE-346|expose|T|Answer taken without comparing sender, number or function with the question|Send an answer with another number|Compare all of them|
NET-09|CWE-353|expose|T|Serial or bus message used without checking its checksum|Change one byte|Check before use|
TLS-01|CWE-295|run|T|Certificates are not checked: trust manager that accepts everything|Connect to a local server with its own certificate|The default trust manager, or a key store with the right CA|MSC61-J
TLS-02|CWE-297|run|T|Name in the certificate is not checked|Connect to a local server with a certificate for another name|The default verifier, or setEndpointIdentificationAlgorithm("HTTPS")|
TLS-03|CWE-326|expose|I|Old TLS or SSL version, or a weak cipher|Inspection. Read the setting|TLS 1.2 and 1.3|
TLS-04|CWE-299|expose|T|Revoked certificates are accepted|Connect with a revoked one|Revocation checking, and a plan for when the list cannot be reached|
TLS-05|CWE-319|expose|T|Address with http, ftp, ldap, ws, mqtt or smtp without encryption|Read it with a local listener|The protected variant|MSC00-J
TLS-06|CWE-295|expose|T|Failed certificate check caught, and the connection used anyway|Use a wrong certificate|Stop|
CRY-01|CWE-327|expose|I|Broken or weak cipher: DES, 3DES, RC4, RC2, Blowfish|Inspection. Read the name|AES/GCM/NoPadding|MSC61-J
CRY-02|CWE-328|expose|I|MD5, SHA-1 or another weak hash used for protection|Inspection. Read what it protects|SHA-256, and for passwords a slow function|MSC61-J
CRY-03|CWE-338|run|T|Random, Math.random or another predictable generator used for something secret|Make two with the same seed and compare|SecureRandom|MSC02-J
CRY-04|CWE-321|run|I|Key in the code|Inspection. Read the line|A key store or a hardware module, and a new key|MSC03-J
CRY-05|CWE-327|expose|T|ECB mode, or only the name AES, which means ECB|Encrypt two equal blocks and compare|AES/GCM/NoPadding|MSC61-J
CRY-06|CWE-329|expose|T|Fixed or repeated start value (IV or nonce)|Encrypt the same twice and compare|A new one from SecureRandom each time|
CRY-07|CWE-353|expose|T|Encryption without protection against changes, such as CBC without a MAC|Change one byte and decrypt|GCM, or MAC over the encrypted data|
CRY-08|CWE-326|expose|I|Key too short|Inspection. Read the size|RSA 3072, EC 256, AES 128 or more|
CRY-09|CWE-916|expose|T|Password stored with a fast hash, no salt or few rounds|Measure how many a second|PBKDF2 with 600,000 rounds, bcrypt, scrypt or Argon2|MSC62-J
CRY-10|CWE-760|expose|I|Salt is fixed or can be guessed|Inspection. Read where it comes from|16 random bytes for each password|MSC62-J
CRY-11|CWE-337|run|T|SecureRandom given a fixed seed or a time as seed|Make two and compare|No seed|MSC63-J
CRY-12|CWE-347|expose|T|Signature or MAC computed and the result not used|Change one byte|Stop when verify() is false|
CRY-13|CWE-780|expose|I|RSA without OAEP|Inspection. Read the name|RSA/ECB/OAEPWithSHA-256AndMGF1Padding|
CRY-14|CWE-226|expose|T|Password kept as String, or not cleared after use|Look for it in a memory image of a test process|char[] or byte[], cleared in finally|MSC59-J
CRY-15|CWE-325|expose|T|Step missing: init, update or doFinal, or the hash of nothing|Compare with a known result|All steps, and a known test value|
CRY-16|CWE-1240|expose|I|Own cipher, such as XOR with a fixed value, or Base64 taken for encryption|Inspection. Read the function|A standard one from the library|
CRY-17|CWE-1204|expose|I|Provider fixed by name, or an old one put first|Inspection. Read the call|Let Java choose, and update the provider|
SEC-01|CWE-259|run|I|Password, token or key in the source or a settings file|Inspection. Read the line|A secret store, and replace it|MSC03-J
SEC-02|CWE-256|expose|T|Password stored so that everybody who reads the file has it|Read the file as another user|A slow hash, or a secret store|
SEC-03|CWE-315|expose|T|Password or other secret in a cookie, preference or browser store|Read it from the client|Keep it on the server|
SEC-04|CWE-532|expose|T|Password, token or key written to a log|Read the log|Leave it out|FIO13-J
SEC-05|CWE-214|expose|T|Password given as command line argument or system property, where other users can see it|List the processes|A file with rights, or standard input|
LOG-01|CWE-209|expose|T|Error text or stack trace goes to the user or caller|Cause the error and read the answer|A number for the user, details in the log|ERR01-J
LOG-02|CWE-497|expose|T|Environment, properties or versions given to outsiders|Read the answer|Leave them out|
LOG-03|CWE-489|expose|I|Debug code: main method for tests, printStackTrace, debug flag|Inspection. Read the code|Remove it, or a logger|ENV06-J, ERR00-J
LOG-04|CWE-917|run|T|Log4j that evaluates text in messages|Log a harmless lookup and read the result|A supported Log4j version|
LOG-05|CWE-615|expose|I|Password, address or inner detail in a comment that goes to the browser|Inspection. Read the page|Remove it|
LOG-06|CWE-778|expose|T|Change, failed login or refused command leaves no record|Do it and look for the record|Log who, what, when and the result|
LOG-07|CWE-546|expose|I|Comment says that a security or safety step is missing|Inspection. Read the comment|Do it, or put it on the list|
LOG-08|CWE-506|run|I|Hidden behavior: action on a date, own network listener, or text that is decoded and run|Inspection. Read what it does|Ask the author, and remove it|
SCD-01|CWE-862|run|T|Gateway script function, RPC or servlet of a SCADA module without a check of the user|Call it without login on a test gateway|Check the user and role in the gateway|
SCD-02|CWE-306|run|T|SCADA, HMI or building automation web route or servlet open to everybody|Ask for it without login|An access rule for each route|
SCD-03|CWE-732|expose|I|Module or component asks for every permission, or is not signed|Inspection. Read the module and the permission file|Name what it needs, and sign it|
SCD-04|CWE-20|run|T|Tag, point or slot written with a value from outside without limits|Write below, above and NaN on a test tag|Limits, quality and rights before the write|
SCD-05|CWE-754|rely|T|Result or quality of a tag read or write is ignored|Make the device answer with an error|Check quality and the result code|
SCD-06|CWE-833|rely|T|Slow work in a tag change, screen or gateway event script blocks the others|Let it take 10 seconds|Do it in a task of its own|
SCD-07|CWE-94|run|T|Expression, binding or script for a SCADA system put together from outside text|Pass a harmless expression|Fixed expression, value as parameter|
SCD-08|CWE-489|expose|I|Test gateway settings: trial, auto login, default user, demo station|Inspection. Read the settings|Remove them|
SCD-09|CWE-662|rely|T|Component is not stopped or unsubscribed when the module or station stops|Start and stop it ten times and count|Undo everything in the stop method|
SCD-10|CWE-502|run|T|Stored project, station or module data read as Java objects from outside|Load a file with a marker class|Check the signature, and a filter|SER12-J
PRT-01|CWE-306|run|T|OPC UA without security: policy None, anonymous user or every certificate trusted|Connect without login to a local server|SignAndEncrypt, users, and certificates approved by a person|
PRT-02|CWE-306|run|T|MQTT, AMQP, Kafka or another broker without login or TLS|Connect without login to a local broker|Login, TLS and rights by topic|
PRT-03|CWE-862|run|T|Write to a device over Modbus, BACnet, S7 or EtherNet/IP without a list of allowed points|Write another point on a simulator|A fixed list with limits|
PRT-04|CWE-754|rely|T|Exception answer or error code of the device is not looked at|Let a simulator answer with an error|Handle each answer|
PRT-05|CWE-1284|run|T|Quantity, count or address from a request used without the limits of the protocol|Ask for 0, 126 and 65535 registers|The limits of the standard|
PRT-06|CWE-682|rely|T|Two registers put together in the wrong order or as the wrong type|Compare with a known value|One helper, tested with values of the device|
PRT-07|CWE-20|run|T|Command from a message or topic goes to the device without a check|Publish a value outside the range|Check who sent it, and the range|
PRT-08|CWE-294|expose|T|Old command can be sent again and works|Send the same message twice|Time and number in the signed part|
PRT-09|CWE-248|rely|T|Malformed message ends the reader thread|Send half a message|Catch for each message, log it, and go on|
SAF-01|CWE-703|rely|T|Output stays on when an exception leaves the control code|Throw in the middle and read the output|Set the safe state in finally|
SAF-02|CWE-20|run|T|Setpoint or command to equipment without limits|Send below and above the range|Limits right before the output|
SAF-03|CWE-754|rely|T|Sensor value used without checking NaN, range, quality or age|Pass NaN, a stuck value and an old one|Check all four, then the safe state|
SAF-04|CWE-672|rely|T|Old value goes on being used when communication fails|Cut the connection in a test|Age limit, then the safe state|
SAF-05|CWE-1322|rely|T|Watchdog fed in its own task or timer, so a stuck control loop is not noticed|Block the loop|Feed it at the end of a complete loop|
SAF-06|CWE-1164|run|T|Bypass, override or test mode of a protection in the code|Switch it on in a test|Only with a person, a time limit and a record|
SAF-07|CWE-400|rely|T|Control cycle depends on sleep, garbage collection or a blocking call|Measure the longest cycle under load|Fixed-rate schedule with a check of the delay, and control in a real controller|
SAF-08|CWE-682|rely|T|Units mixed: one name says bar, seconds or degrees, the other psi, milliseconds or fahrenheit|Compare with a known value|One unit inside, converted at the edge|
SAF-09|CWE-703|rely|T|Program end or stop does not bring outputs to the safe state|Stop it with SIGTERM in a test|A shutdown hook, and a safe state in the device itself|
SAF-10|CWE-662|rely|T|Two commands that must never be on together can both be set|Set both|One place that decides, and an interlock in the device|
SAF-11|CWE-799|rely|T|Output can switch many times a second|Give an input that flickers|Minimum on and off times|
SAF-12|CWE-1188|expose|T|Missing or wrong setting falls back to a dangerous value|Remove the setting|Refuse to start, or the safe value|
SAF-13|CWE-862|run|T|Command that moves equipment has no check of who sends it|Send it without the right|Check user, role and place|
SAF-14|CWE-223|expose|T|Command or bypass leaves no record of who and why|Do it and look for the record|Record both|
EMB-01|CWE-732|expose|I|OSGi bundle or component can import, start or change everything|Inspection. Read the manifest|Name the packages, and check signatures|
EMB-02|CWE-306|run|T|OSGi console, HTTP service or device management open without login|Connect to it on a test gateway|Switch it off, or login|
EMB-03|CWE-404|rely|T|Service, listener or thread stays when the bundle stops|Start and stop it ten times and count|Undo everything in stop() or @Deactivate|
EMB-04|CWE-494|run|T|Update or bundle installed from an address without checking its signature|Offer a marker bundle from a local server|Signature, version and way back|
EMB-05|CWE-672|rely|T|OSGi service used after it is gone|Stop the other bundle|@Reference with a dynamic policy, and a check|
EMB-06|CWE-522|expose|T|Java ME record store, push or serial port holds or takes data without protection|Read it with another program|Encrypt, and check the sender|
EMB-07|CWE-404|expose|T|Java Card: PIN or key compared, stored or reset the wrong way|Try the PIN with the card taken out in between|OwnerPIN, and check before the count|
EMB-08|CWE-400|rely|T|Java Card or small device makes objects in every call and runs out of memory|Call it 10,000 times|Make them once at installation|
EMB-09|CWE-667|rely|T|Real-time Java thread uses the heap, or waits for a thread that does|Force a collection during the cycle|Scoped or immortal memory|
EMB-10|CWE-284|expose|T|Pin, serial port or bus of the gateway written from a web or message handler without a check|Send it without the right|A list, limits and rights|
AND-01|CWE-926|run|T|Activity, service, receiver or provider open to every app|Start it from a second test app|exported=false, or a signature permission|DRD09
AND-02|CWE-927|expose|T|Intent or broadcast without a named receiver carries data|Receive it with a second test app|Name the receiver, or a permission|DRD03-J
AND-03|CWE-749|run|T|WebView with JavaScript, file access or a Java interface shows outside pages|Load a local marker page|Own pages only, and no interface|DRD02-J, DRD13
AND-04|CWE-276|expose|I|File, preference or provider readable or writable for all apps|Inspection. Read the mode|MODE_PRIVATE|DRD11
AND-05|CWE-319|expose|I|Clear text traffic allowed|Inspection. Read the manifest and the network settings|Off, with exceptions by name|
AND-06|CWE-489|expose|I|debuggable or allowBackup is on|Inspection. Read the manifest|Off|DRD10
AND-07|CWE-925|run|T|Command to equipment taken from an intent, link or broadcast without a check|Send it from a second test app|Check the sender, and ask the person|
AND-08|CWE-312|expose|T|Secret in shared preferences, on the SD card or in a log|Read it on a test phone|Android Keystore|DRD00, DRD04-J
AND-09|CWE-285|expose|T|PendingIntent that others can change|Change it from a second test app|FLAG_IMMUTABLE|DRD21-J
AND-10|CWE-939|run|T|Deep link leads to an action without asking|Open the link|Show what will happen, and ask|
AND-11|CWE-1104|expose|I|Old minSdk or targetSdk switches protections off|Inspection. Read the build|A current target|
GUI-01|CWE-662|rely|T|Screen changed from another thread than the one for the screen|Do it many times under load|SwingUtilities.invokeLater or Platform.runLater|
GUI-02|CWE-833|rely|T|Slow work on the thread for the screen; the operator sees a frozen picture|Let it take 10 seconds|SwingWorker or Task|
GUI-03|CWE-549|expose|I|Password typed into a field that shows it|Inspection. Read the class|JPasswordField or PasswordField|
GUI-04|CWE-79|run|T|Outside text shown as HTML in a label, tooltip or browser part|Pass <html><b>marker|html.disable, or plain text|
GUI-05|CWE-357|rely|T|Operator is not told that values are old or that a command failed|Cut the connection and look at the screen|Show age and quality, and each refused command|
BLD-01|CWE-319|expose|I|Repository or download over http|Inspection. Read the build file|https|
BLD-02|CWE-494|expose|I|File or tool downloaded without a checksum|Inspection. Read the build file|A checksum or signature|
BLD-03|CWE-1357|expose|I|Version not fixed: LATEST, RELEASE, + or a range|Inspection. Read the build file|A fixed version, and a lock file|
BLD-04|CWE-489|expose|I|SNAPSHOT or test library in the product|Inspection. Read the build file|A release, and the test scope|
BLD-05|CWE-427|expose|I|Several repositories, and nobody says which package comes from which; an outsider can publish the same name|Inspection. Read the build file|Name the groups for each repository|
BLD-06|CWE-693|expose|I|Checks switched off in the build: tests, dependency check, verification or lint|Inspection. Read the build file|Switch them on|
BLD-07|CWE-1104|expose|I|Java version of the build is no longer supported, or not stated|Inspection. Read the build file|A supported long-term version|
BLD-08|CWE-829|expose|I|Build runs code from outside: a script from an address, or a plugin without a version|Inspection. Read the build file|A fixed copy|
BLD-09|CWE-426|expose|I|Library taken from a folder of the machine (system scope, flatDir, lib folder) without a version|Inspection. Read the build file|A repository, with version and checksum|
BLD-10|CWE-489|expose|I|Compiled with debug information or without -Xlint in the product build|Inspection. Read the build file|Separate settings for the product|
BLD-11|CWE-250|expose|I|Container runs Java as root, or on an old image|Inspection. Read the Dockerfile|USER, and a supported image|
JAR-01|CWE-1104|expose|I|JAR has a library inside with known vulnerabilities, or an old one repackaged|Inspection. Read what is inside|A supported version|
JAR-02|CWE-347|expose|I|JAR is not signed, or the signature is broken or weak|Inspection. jarsigner -verify|Sign it, and check before loading|ENV01-J
JAR-03|CWE-676|expose|I|Compiled class calls something dangerous, and there is no source to read|Inspection. Read the calls in the note|Ask the maker, or test it|
JAR-04|CWE-1104|rely|I|Compiled for a Java version that is no longer supported|Inspection. Read the class file version|Build it again|
JAR-05|CWE-1078|rely|I|Same class in two JARs; the order on the class path decides|Inspection. Read the list|Keep one|
JAR-06|CWE-506|run|I|JAR has something that does not belong there: a program, script, agent or class that was changed|Inspection. Read the list|Ask where it comes from|
JAR-07|CWE-798|run|I|Password or key in a compiled class or a file in the JAR|Inspection. Read the place in the note|Replace it, then take it out|MSC03-J
JVM-01|CWE-489|run|I|Debugger port open in the start command (jdwp)|Inspection. Read the options|Remove it|ENV05-J
JVM-02|CWE-306|run|I|Remote management switched on without login or TLS in the start command|Inspection. Read the options|Login and TLS, or local only|ENV05-J
JVM-03|CWE-693|expose|I|Protection switched off in the start command: verification, certificates, module borders or disabled algorithms|Inspection. Read the options|Remove the option|ENV04-J
JVM-04|CWE-214|expose|I|Password in the start command|Inspection. Read the options|A file with rights|
JVM-05|CWE-400|rely|I|No memory limit, or the program does not end when memory runs out|Inspection. Read the options|-Xmx, -XX:+ExitOnOutOfMemoryError and a restart that is safe|
JVM-06|CWE-693|expose|I|Weak setting in java.security or a policy file|Inspection. Read the file|The default of a current Java|ENV03-J
JVM-07|CWE-693|expose|I|Protection relies on the Security Manager, which does nothing from Java 24 on|Inspection. Read which Java runs it|A separate process, container or user|
OLD-01|CWE-477|rely|I|Function that is deprecated and will be removed, or is already gone|Inspection. Read the call|The replacement in the note|MET02-J
OLD-02|CWE-477|expose|I|Applet, Java Web Start or browser plug-in|Inspection. Read the class|A program with its own Java, or a web page|
OLD-03|CWE-477|rely|I|Class that is replaced for good: Vector, Hashtable, StringTokenizer, Date functions|Inspection. Read the call|The replacement in the note|
OLD-04|CWE-477|rely|I|Package that Java no longer brings along (javax.xml.bind, corba, sun.misc and others)|Inspection. Read the import|The library or package in the note|
OLD-05|CWE-1104|expose|I|Java version without security fixes|Inspection. Read where it is named|A supported long-term version|
OLD-06|CWE-1395|expose|I|Library with known vulnerabilities|Inspection. Read the list in the note|The version that has the fix|
OLD-07|CWE-1104|expose|I|Library that nobody maintains any more|Inspection. Read the note|The successor in the note|
OLD-08|CWE-1104|expose|I|Application server or framework without security fixes|Inspection. Read the note|A supported version|
OLD-09|CWE-477|rely|I|Raw types, checks switched off or language features from before Java 5|Inspection. Read the line|Type arguments|OBJ03-J
OLD-10|CWE-477|expose|I|Old Java EE part: entity beans, JAX-RPC, RMI over IIOP, HTTP invoker|Inspection. Read the class|The replacement in the note|
QLT-01|CWE-1121|rely|I|Method too complex to test completely|Inspection. Count the branches|Split it|
QLT-02|CWE-1080|rely|I|File, class or method very long|Inspection. Count the lines|Split it|
QLT-03|CWE-561|rely|I|Code that never runs, or a private method nobody calls|Inspection. Read the callers|Remove it|MSC56-J
QLT-04|CWE-563|rely|I|Value stored and never used|Inspection. Read the variable|Use it, or remove it|MSC56-J
QLT-05|CWE-570|rely|I|Condition is always false or always true|Inspection. Read the condition|Correct it, or remove it|
QLT-06|CWE-481|rely|T|= where == is meant, or the other way around|Run it with both values|==, or a statement of its own|EXP51-J
QLT-07|CWE-483|rely|T|Indented line does not belong to the if, for or while above it; or a stray semicolon|Run it with the condition false|Braces|EXP52-J
QLT-08|CWE-835|rely|T|Loop that never ends|Run it with a time limit|A way out|
QLT-09|CWE-674|rely|T|Method calls itself without an end, or as deep as the input says|Pass a very deep input|A limit, or a loop|
QLT-10|CWE-1164|rely|I|Two branches or conditions are the same|Inspection. Compare them|Correct the second one|
QLT-11|CWE-480|rely|I|& or \\| where && or \\|\\| is meant, or a sign that does nothing|Inspection. Read the line|The short form|
QLT-12|CWE-1071|rely|I|Empty block or stray statement|Inspection. Read the line|Fill it, or remove it|
QLT-13|CWE-1127|rely|I|Warnings switched off for everything|Inspection. Read the annotation|Only the one that is meant, with a reason|
QLT-14|CWE-606|rely|T|Number of rounds of a loop comes from outside without a limit|Pass a huge number|A limit|
QLT-15|CWE-400|expose|T|Time to wait comes from outside without a limit|Pass a very long time|A limit|
ANA-01|CWE-710|rely|T|Reported by the compiler or an analyzer|Read the note, then test the line|What the note says|
"""
RULES, PROOF, REPAIR, KIND, NEAREST, INSPECTION = {}, {}, {}, {}, {}, set()
for row in TABLE.strip().split("\n"):
    rid, cwe, kind, how, title, proof, repair, cert = [x.replace("\\|", "|").strip() for x in re.split(r"(?<!\\)\|", row.replace("\\\\|", "\\|"))]
    rid = "JAVA-" + rid
    RULES[rid] = (cwe, title)
    KIND[rid], PROOF[rid], REPAIR[rid] = kind, proof, repair
    if cert:
        NEAREST[rid] = cert
    if how == "I":
        INSPECTION.add(rid)


def standards():
    out = ["# Checks and the CERT Java standard", "", "Which rule of the SEI CERT Oracle Coding Standard for Java covers the same topic as each check. Use it to plan a review or to explain a finding to a team that works with it.", "",
           "It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule. Rules that begin with `DRD` are from the Android part.", "",
           "| Check | Defect | SEI CERT |", "|---|---|---|"]
    out += [f"| {k} | {RULES[k][1].replace('|', '&#124;')} | {v} |" for k, v in NEAREST.items()]
    rest = [r for r in RULES if r not in NEAREST]
    out += ["", f"{len(NEAREST)} of {len(RULES)} checks have a close match. The others are about frameworks, plants, protocols, builds, start options or age, where this standard says little or nothing: {', '.join(rest)}.", "",
            "This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`."]
    return "\n".join(out) + "\n"


def page():
    esc = lambda x: x.replace("|", "\\|").replace("<", "&lt;")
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
