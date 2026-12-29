# Checks and the CERT Java standard

Which rule of the SEI CERT Oracle Coding Standard for Java covers the same topic as each check. Use it to plan a review or to explain a finding to a team that works with it.

It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule. Rules that begin with `DRD` are from the Android part.

| Check | Defect | SEI CERT |
|---|---|---|
| JAVA-NUL-01 | Value that is null on this path is used | EXP01-J |
| JAVA-NUL-02 | Result that can be null is used without a check | EXP01-J |
| JAVA-NUL-03 | Checked for null, and also used without a check on the same path | EXP01-J |
| JAVA-NUL-04 | Used first, and only then checked for null | EXP01-J |
| JAVA-NUL-05 | Check for null joined with the wrong operator, so the second half runs with null | EXP01-J |
| JAVA-NUL-08 | Wrapper type that can be null is turned into a plain number | EXP01-J |
| JAVA-NUL-09 | Method that returns an array or collection returns null instead of an empty one | MET55-J |
| JAVA-NUL-10 | equals() or compareTo() called on a value that can be missing, with a constant on the other side | EXP01-J |
| JAVA-NUM-01 | Calculation with a value from outside can overflow | NUM00-J |
| JAVA-NUM-02 | Subtraction with a value from outside can underflow | NUM00-J |
| JAVA-NUM-03 | int calculation stored as long; it overflows before it is stored | NUM00-J |
| JAVA-NUM-04 | Value cut off by a cast to a smaller type | NUM12-J |
| JAVA-NUM-05 | Division or remainder by a value that can be zero | NUM02-J |
| JAVA-NUM-06 | Whole numbers divided, and the result kept as a decimal number | NUM50-J |
| JAVA-NUM-07 | Decimal numbers compared with == or != | NUM53-J |
| JAVA-NUM-08 | Comparison with NaN, which is always false | NUM07-J |
| JAVA-NUM-09 | Decimal number from outside used without excluding NaN and infinity | NUM08-J |
| JAVA-NUM-10 | BigDecimal made from a double | NUM10-J |
| JAVA-NUM-11 | Math.abs of a hash or random number; the lowest value stays negative | NUM00-J |
| JAVA-NUM-12 | Shift by more bits than the type has, or by a negative number | NUM14-J |
| JAVA-NUM-13 | Number that starts with 0 is read as octal | DCL50-J |
| JAVA-NUM-14 | Signed byte used as a number, index or length without & 0xFF | NUM52-J |
| JAVA-NUM-15 | Loop counter is a decimal number | NUM09-J |
| JAVA-NUM-16 | Large whole number stored as float or double loses its last digits | NUM13-J |
| JAVA-NUM-17 | Compound assignment such as += hides a cast that cuts the value off | EXP54-J |
| JAVA-NUM-18 | Average or middle calculated as (a + b) / 2 can overflow | NUM00-J |
| JAVA-NUM-19 | Text from outside turned into a number, and nobody catches a wrong one | ERR08-J |
| JAVA-NUM-21 | Result of a BigDecimal or BigInteger method is thrown away; the object does not change | EXP00-J |
| JAVA-NUM-22 | Shift or bit operation mixed with + or == without brackets runs in another order than it reads | EXP53-J |
| JAVA-TIM-07 | Time span calculated in int milliseconds overflows after 24 days | NUM00-J |
| JAVA-TXT-01 | Bytes turned into text or back without naming the character set | STR04-J |
| JAVA-TXT-02 | toLowerCase or toUpperCase without a Locale before a comparison | STR02-J |
| JAVA-TXT-03 | Text checked first and changed after that, such as normalized or decoded | IDS01-J |
| JAVA-TXT-04 | Format text comes from outside | IDS06-J |
| JAVA-TXT-06 | Regular expression with nested repetition, used on text from outside | IDS08-J |
| JAVA-TXT-07 | Regular expression built from outside text | IDS08-J |
| JAVA-TXT-12 | Result of a String method is thrown away; text never changes in place | EXP00-J |
| JAVA-TXT-13 | Length or cut by char splits characters outside the basic plane | STR01-J |
| JAVA-EQL-01 | Text compared with == or != | EXP50-J |
| JAVA-EQL-02 | Wrapper numbers compared with == or !=; true only up to 127 | EXP03-J |
| JAVA-EQL-03 | Class has equals() without hashCode(), or the other way around | MET09-J |
| JAVA-EQL-04 | equals() with another parameter type than Object does not replace the inherited one | MET08-J |
| JAVA-EQL-06 | Arrays compared with == or equals(), which compare the address | EXP02-J |
| JAVA-EQL-07 | compare or compareTo subtracts numbers and can overflow | MET10-J |
| JAVA-EQL-09 | Class compared by its name | OBJ09-J |
| JAVA-EQL-11 | compareTo or a Comparator never returns 0 or not both signs | MET10-J |
| JAVA-EQL-12 | equals() fails with null or another class instead of returning false | MET08-J |
| JAVA-COL-03 | Collection changed while a loop goes over it | MSC06-J |
| JAVA-COL-04 | remove, contains or get asked for a type the collection cannot hold | EXP04-J |
| JAVA-COL-05 | HashMap, ArrayList or another plain collection shared between threads | LCK04-J |
| JAVA-COL-06 | containsKey, get and put as separate steps on a shared map | VNA03-J |
| JAVA-COL-07 | Private array or collection given out or taken in without a copy | OBJ05-J, OBJ06-J |
| JAVA-COL-08 | Memory reserved in a size that comes from outside | MSC05-J |
| JAVA-COL-09 | Public constant array, collection or date can be changed by everybody | OBJ10-J |
| JAVA-COL-12 | Cache or static collection only grows | MSC04-J |
| JAVA-STM-04 | Stream over files or a database is not closed | FIO04-J |
| JAVA-STM-07 | Source changed inside its own stream or forEach | MSC06-J |
| JAVA-CLS-02 | Constructor calls a method that a subclass can replace; it runs before the subclass is ready | MET05-J |
| JAVA-CLS-03 | Object gives itself away in its constructor, such as to a thread or listener | TSM01-J |
| JAVA-CLS-04 | clone() does not call super.clone() | MET53-J |
| JAVA-CLS-05 | clone() copies references to arrays or collections, so both objects share them | OBJ04-J |
| JAVA-CLS-06 | finalize() does not call super.finalize(), or is called directly | MET12-J |
| JAVA-CLS-07 | finalize() used to release something; nobody knows when it runs, and it is being removed | MET12-J |
| JAVA-CLS-08 | Public static field that is not final | OBJ10-J |
| JAVA-CLS-09 | Static fields that need each other are set in the wrong order | DCL00-J |
| JAVA-CLS-10 | Field or local variable hides one with the same name, or is set to itself | DCL51-J |
| JAVA-CLS-11 | Case runs on into the next one | MSC52-J |
| JAVA-CLS-14 | enum ordinal() stored or sent; it changes when the list changes | DCL56-J |
| JAVA-CLS-15 | Singleton that can be made twice, by reading it back or by a copy | MSC07-J |
| JAVA-CLS-16 | Constructor that checks and throws can still leave a half-made object behind | OBJ11-J |
| JAVA-EXC-01 | Exception caught and nothing done | ERR00-J |
| JAVA-EXC-02 | Catches Exception, RuntimeException or Throwable, also the ones nobody thought of | ERR08-J |
| JAVA-EXC-03 | Method declares or throws Exception or Throwable | ERR07-J |
| JAVA-EXC-04 | NullPointerException caught instead of prevented | ERR08-J |
| JAVA-EXC-05 | return, break or throw in finally swallows the exception | ERR04-J |
| JAVA-EXC-07 | InterruptedException swallowed, so the thread cannot be stopped | THI05-J |
| JAVA-EXC-08 | OutOfMemoryError, StackOverflowError or Error caught, and work goes on | ERR08-J |
| JAVA-EXC-09 | Result that says whether it worked is ignored | EXP00-J |
| JAVA-EXC-10 | Result compared with the wrong failure value | EXP00-J |
| JAVA-EXC-11 | assert used to check input or rights; it is switched off in normal use | MET01-J |
| JAVA-EXC-12 | System.exit or halt in code that others call | ERR09-J |
| JAVA-EXC-13 | Exception between two changes leaves the object half changed | ERR03-J |
| JAVA-EXC-14 | Task given to a thread pool can fail without anybody noticing | TPS03-J |
| JAVA-EXC-16 | Failed check is caught, and the program goes on as if it had passed | ERR00-J |
| JAVA-CON-01 | run() called instead of start(), so nothing runs beside | THI00-J |
| JAVA-CON-02 | Checked, locked and checked again without volatile | LCK10-J |
| JAVA-CON-03 | Field shared between threads without lock, volatile or an atomic type | VNA00-J |
| JAVA-CON-04 | ++ or += on a shared field; a volatile field does not help | VNA02-J |
| JAVA-CON-05 | Two locks taken in different orders | LCK07-J |
| JAVA-CON-06 | lock() without unlock() in finally | LCK08-J |
| JAVA-CON-07 | wait() not in a loop that checks the condition | THI03-J |
| JAVA-CON-08 | notify() wakes only one, maybe the wrong one | THI02-J |
| JAVA-CON-09 | Lock on something others can lock too: text, a wrapper, a class of others, or a public object | LCK00-J, LCK01-J |
| JAVA-CON-10 | Lock on a field that gets a new object | LCK00-J |
| JAVA-CON-11 | Lock kept while the thread sleeps, waits for the network or a file | LCK09-J |
| JAVA-CON-12 | Thread.stop, suspend, resume or destroy | THI05-J |
| JAVA-CON-13 | Threads or tasks without a limit, one for each request | TPS00-J, TPS01-J |
| JAVA-CON-14 | unlock() without holding the lock, notify() without it, or locked twice | LCK08-J |
| JAVA-CON-15 | Task waits for another task in the same pool | TPS01-J |
| JAVA-CON-16 | ThreadLocal not cleared in a pool, so the next user sees the data of the last | TPS04-J |
| JAVA-CON-20 | Singleton or shared object made without a lock | MSC07-J |
| JAVA-CON-21 | Executor, timer or thread is never stopped | TPS02-J |
| JAVA-CON-23 | Getter and setter do not use the same lock | VNA00-J |
| JAVA-CON-24 | Exception ends a scheduled task for good, without a word | TPS03-J |
| JAVA-RES-01 | File, connection or stream is not closed on every path | FIO04-J |
| JAVA-RES-02 | Temporary file stays behind | FIO03-J |
| JAVA-RES-03 | Temporary file in a folder everybody can write, with a name that can be guessed | FIO00-J, FIO03-J |
| JAVA-RES-04 | File or folder created with rights for everybody | FIO01-J |
| JAVA-RES-05 | read() may give less than was asked; the result is ignored | FIO10-J |
| JAVA-RES-06 | Result of read() cut to byte or char before it is compared with -1 | FIO08-J |
| JAVA-RES-07 | Reads everything from outside into memory without a limit | MSC05-J |
| JAVA-RES-08 | File checked first and used after that; it can be swapped in between | FIO00-J |
| JAVA-RES-09 | Listener, inner class or callback keeps a large object alive | MSC04-J |
| JAVA-RES-10 | close() in finally can throw and hide the first exception, or skip the next close() | FIO04-J, ERR05-J |
| JAVA-RES-11 | Two streams wrapped around one source, or System.in closed | FIO06-J |
| JAVA-RFL-01 | Class loaded or made from a name that comes from outside | SEC05-J |
| JAVA-RFL-02 | Method or field picked by a name that comes from outside | SEC05-J |
| JAVA-RFL-03 | Classes loaded from the network or a folder others can write | SEC06-J |
| JAVA-RFL-04 | setAccessible opens private parts | SEC05-J |
| JAVA-RFL-06 | Agent or attach interface in a product; it can change every class | ENV05-J |
| JAVA-NAT-01 | Native method called with outside data that Java did not check | SEC08-J, JNI00-J |
| JAVA-NAT-02 | Native library loaded by a name or path from outside or from a searched folder | JNI00-J |
| JAVA-SER-01 | Java object read back from data that comes from outside | SER12-J |
| JAVA-SER-02 | XMLDecoder, XStream, Kryo, Hessian, SnakeYAML or another mapper that can make any class reads outside data | SER12-J |
| JAVA-SER-03 | JSON mapper picks the class from the data (default typing, @JsonTypeInfo by class, autotype) | SER12-J |
| JAVA-SER-04 | Password or key in a class that can be stored; it is not transient | SER03-J |
| JAVA-SER-05 | readObject() takes fields over without checking or copying them | SER06-J, SER07-J |
| JAVA-SER-06 | Class that can be stored has no serialVersionUID, so an update cannot read old data | SER00-J |
| JAVA-SER-08 | Filter for stored objects names what is forbidden, or lets everything pass | SER12-J |
| JAVA-SER-09 | Stored object has no check that it is unchanged | SER02-J |
| JAVA-RMI-02 | JMX open to the network without login or TLS; it can run any code | ENV05-J |
| JAVA-RMI-05 | Remote method takes Object or a class that can hold any object | SER12-J |
| JAVA-XML-01 | XML parser reads outside entities | IDS17-J |
| JAVA-XML-02 | XML parser expands entities without a limit | MSC05-J |
| JAVA-XML-03 | Stylesheet or schema from outside, or allowed to load others | IDS17-J |
| JAVA-XML-04 | XML built from text with outside values | IDS16-J |
| JAVA-XML-05 | XPath built from outside text | IDS53-J |
| JAVA-PAR-01 | Depth or size of JSON, YAML, CBOR or messages without a limit | MSC05-J |
| JAVA-FIL-01 | Path built from outside text | FIO16-J |
| JAVA-FIL-02 | Entry name from an archive used as path | IDS04-J |
| JAVA-FIL-03 | Archive unpacked without limits on size and count | IDS04-J |
| JAVA-FIL-04 | Uploaded file kept with its own name or type | FIO00-J |
| JAVA-FIL-05 | Folder check done on text: startsWith without a separator, contains("..") or before decoding | FIO16-J |
| JAVA-FIL-06 | Link followed where a plain file is expected | FIO00-J |
| JAVA-CMD-01 | Command built from outside text | IDS07-J |
| JAVA-CMD-02 | Outside text becomes an argument that can start with - or / | IDS07-J |
| JAVA-CMD-04 | Output or error text of a started program is not read; it stops when the pipe is full | FIO07-J |
| JAVA-CMD-06 | Environment, system property or setting of the program changed with outside data | ENV02-J |
| JAVA-SQL-01 | SQL built from outside text | IDS00-J |
| JAVA-SQL-02 | HQL, JPQL or a Criteria or native query built from outside text | IDS00-J |
| JAVA-SQL-03 | MyBatis ${} or another mapper puts text into the statement | IDS00-J |
| JAVA-SQL-04 | PreparedStatement made from text that already has the value in it | IDS00-J |
| JAVA-SQL-08 | Connection, statement or result not returned on every path | FIO04-J |
| JAVA-INJ-01 | LDAP filter or name built from outside text | IDS54-J |
| JAVA-INJ-03 | Outside text in the log can add fake lines | IDS03-J |
| JAVA-WEB-01 | Outside text written to a page without encoding | IDS51-J |
| JAVA-WEB-02 | Outside text in a header or cookie | IDS52-J |
| JAVA-WEB-13 | Exception leaves the servlet and shows inner details | ERR01-J |
| JAVA-ACC-02 | Fixed password, or a second way in, compared in the code | MSC03-J |
| JAVA-ACC-11 | Code runs with more rights than it needs (doPrivileged, run-as, AllPermission) | SEC00-J, ENV03-J |
| JAVA-FRM-03 | Debug, development or detailed error setting in the product | ENV06-J |
| JAVA-FRM-10 | Password encoder that does not protect, such as {noop} or NoOpPasswordEncoder | MSC62-J |
| JAVA-NET-03 | Line or message from the network without a limit on its length | MSC05-J |
| JAVA-NET-05 | Data or login sent without encryption | MSC00-J |
| JAVA-TLS-01 | Certificates are not checked: trust manager that accepts everything | MSC61-J |
| JAVA-TLS-05 | Address with http, ftp, ldap, ws, mqtt or smtp without encryption | MSC00-J |
| JAVA-CRY-01 | Broken or weak cipher: DES, 3DES, RC4, RC2, Blowfish | MSC61-J |
| JAVA-CRY-02 | MD5, SHA-1 or another weak hash used for protection | MSC61-J |
| JAVA-CRY-03 | Random, Math.random or another predictable generator used for something secret | MSC02-J |
| JAVA-CRY-04 | Key in the code | MSC03-J |
| JAVA-CRY-05 | ECB mode, or only the name AES, which means ECB | MSC61-J |
| JAVA-CRY-09 | Password stored with a fast hash, no salt or few rounds | MSC62-J |
| JAVA-CRY-10 | Salt is fixed or can be guessed | MSC62-J |
| JAVA-CRY-11 | SecureRandom given a fixed seed or a time as seed | MSC63-J |
| JAVA-CRY-14 | Password kept as String, or not cleared after use | MSC59-J |
| JAVA-SEC-01 | Password, token or key in the source or a settings file | MSC03-J |
| JAVA-SEC-04 | Password, token or key written to a log | FIO13-J |
| JAVA-LOG-01 | Error text or stack trace goes to the user or caller | ERR01-J |
| JAVA-LOG-03 | Debug code: main method for tests, printStackTrace, debug flag | ENV06-J, ERR00-J |
| JAVA-SCD-10 | Stored project, station or module data read as Java objects from outside | SER12-J |
| JAVA-AND-01 | Activity, service, receiver or provider open to every app | DRD09 |
| JAVA-AND-02 | Intent or broadcast without a named receiver carries data | DRD03-J |
| JAVA-AND-03 | WebView with JavaScript, file access or a Java interface shows outside pages | DRD02-J, DRD13 |
| JAVA-AND-04 | File, preference or provider readable or writable for all apps | DRD11 |
| JAVA-AND-06 | debuggable or allowBackup is on | DRD10 |
| JAVA-AND-08 | Secret in shared preferences, on the SD card or in a log | DRD00, DRD04-J |
| JAVA-AND-09 | PendingIntent that others can change | DRD21-J |
| JAVA-JAR-02 | JAR is not signed, or the signature is broken or weak | ENV01-J |
| JAVA-JAR-07 | Password or key in a compiled class or a file in the JAR | MSC03-J |
| JAVA-JVM-01 | Debugger port open in the start command (jdwp) | ENV05-J |
| JAVA-JVM-02 | Remote management switched on without login or TLS in the start command | ENV05-J |
| JAVA-JVM-03 | Protection switched off in the start command: verification, certificates, module borders or disabled algorithms | ENV04-J |
| JAVA-JVM-06 | Weak setting in java.security or a policy file | ENV03-J |
| JAVA-OLD-01 | Function that is deprecated and will be removed, or is already gone | MET02-J |
| JAVA-OLD-09 | Raw types, checks switched off or language features from before Java 5 | OBJ03-J |
| JAVA-QLT-03 | Code that never runs, or a private method nobody calls | MSC56-J |
| JAVA-QLT-04 | Value stored and never used | MSC56-J |
| JAVA-QLT-06 | = where == is meant, or the other way around | EXP51-J |
| JAVA-QLT-07 | Indented line does not belong to the if, for or while above it; or a stray semicolon | EXP52-J |

199 of 413 checks have a close match. The others are about frameworks, plants, protocols, builds, start options or age, where this standard says little or nothing: JAVA-NUL-06, JAVA-NUL-07, JAVA-NUM-20, JAVA-TIM-01, JAVA-TIM-02, JAVA-TIM-03, JAVA-TIM-04, JAVA-TIM-05, JAVA-TIM-06, JAVA-TXT-05, JAVA-TXT-08, JAVA-TXT-09, JAVA-TXT-10, JAVA-TXT-11, JAVA-EQL-05, JAVA-EQL-08, JAVA-EQL-10, JAVA-COL-01, JAVA-COL-02, JAVA-COL-10, JAVA-COL-11, JAVA-COL-13, JAVA-STM-01, JAVA-STM-02, JAVA-STM-03, JAVA-STM-05, JAVA-STM-06, JAVA-STM-08, JAVA-CLS-01, JAVA-CLS-12, JAVA-CLS-13, JAVA-EXC-06, JAVA-EXC-15, JAVA-CON-17, JAVA-CON-18, JAVA-CON-19, JAVA-CON-22, JAVA-CON-25, JAVA-RES-12, JAVA-RFL-05, JAVA-RFL-07, JAVA-NAT-03, JAVA-NAT-04, JAVA-NAT-05, JAVA-SER-07, JAVA-RMI-01, JAVA-RMI-03, JAVA-RMI-04, JAVA-EXP-01, JAVA-EXP-02, JAVA-EXP-03, JAVA-EXP-04, JAVA-XML-06, JAVA-PAR-02, JAVA-PAR-03, JAVA-PAR-04, JAVA-CMD-03, JAVA-CMD-05, JAVA-SQL-05, JAVA-SQL-06, JAVA-SQL-07, JAVA-SQL-09, JAVA-INJ-02, JAVA-INJ-04, JAVA-INJ-05, JAVA-WEB-03, JAVA-WEB-04, JAVA-WEB-05, JAVA-WEB-06, JAVA-WEB-07, JAVA-WEB-08, JAVA-WEB-09, JAVA-WEB-10, JAVA-WEB-11, JAVA-WEB-12, JAVA-WEB-14, JAVA-WEB-15, JAVA-WEB-16, JAVA-WEB-17, JAVA-ACC-01, JAVA-ACC-03, JAVA-ACC-04, JAVA-ACC-05, JAVA-ACC-06, JAVA-ACC-07, JAVA-ACC-08, JAVA-ACC-09, JAVA-ACC-10, JAVA-FRM-01, JAVA-FRM-02, JAVA-FRM-04, JAVA-FRM-05, JAVA-FRM-06, JAVA-FRM-07, JAVA-FRM-08, JAVA-FRM-09, JAVA-NET-01, JAVA-NET-02, JAVA-NET-04, JAVA-NET-06, JAVA-NET-07, JAVA-NET-08, JAVA-NET-09, JAVA-TLS-02, JAVA-TLS-03, JAVA-TLS-04, JAVA-TLS-06, JAVA-CRY-06, JAVA-CRY-07, JAVA-CRY-08, JAVA-CRY-12, JAVA-CRY-13, JAVA-CRY-15, JAVA-CRY-16, JAVA-CRY-17, JAVA-SEC-02, JAVA-SEC-03, JAVA-SEC-05, JAVA-LOG-02, JAVA-LOG-04, JAVA-LOG-05, JAVA-LOG-06, JAVA-LOG-07, JAVA-LOG-08, JAVA-SCD-01, JAVA-SCD-02, JAVA-SCD-03, JAVA-SCD-04, JAVA-SCD-05, JAVA-SCD-06, JAVA-SCD-07, JAVA-SCD-08, JAVA-SCD-09, JAVA-PRT-01, JAVA-PRT-02, JAVA-PRT-03, JAVA-PRT-04, JAVA-PRT-05, JAVA-PRT-06, JAVA-PRT-07, JAVA-PRT-08, JAVA-PRT-09, JAVA-SAF-01, JAVA-SAF-02, JAVA-SAF-03, JAVA-SAF-04, JAVA-SAF-05, JAVA-SAF-06, JAVA-SAF-07, JAVA-SAF-08, JAVA-SAF-09, JAVA-SAF-10, JAVA-SAF-11, JAVA-SAF-12, JAVA-SAF-13, JAVA-SAF-14, JAVA-EMB-01, JAVA-EMB-02, JAVA-EMB-03, JAVA-EMB-04, JAVA-EMB-05, JAVA-EMB-06, JAVA-EMB-07, JAVA-EMB-08, JAVA-EMB-09, JAVA-EMB-10, JAVA-AND-05, JAVA-AND-07, JAVA-AND-10, JAVA-AND-11, JAVA-GUI-01, JAVA-GUI-02, JAVA-GUI-03, JAVA-GUI-04, JAVA-GUI-05, JAVA-BLD-01, JAVA-BLD-02, JAVA-BLD-03, JAVA-BLD-04, JAVA-BLD-05, JAVA-BLD-06, JAVA-BLD-07, JAVA-BLD-08, JAVA-BLD-09, JAVA-BLD-10, JAVA-BLD-11, JAVA-JAR-01, JAVA-JAR-03, JAVA-JAR-04, JAVA-JAR-05, JAVA-JAR-06, JAVA-JVM-04, JAVA-JVM-05, JAVA-JVM-07, JAVA-OLD-02, JAVA-OLD-03, JAVA-OLD-04, JAVA-OLD-05, JAVA-OLD-06, JAVA-OLD-07, JAVA-OLD-08, JAVA-OLD-10, JAVA-QLT-01, JAVA-QLT-02, JAVA-QLT-05, JAVA-QLT-08, JAVA-QLT-09, JAVA-QLT-10, JAVA-QLT-11, JAVA-QLT-12, JAVA-QLT-13, JAVA-QLT-14, JAVA-QLT-15, JAVA-ANA-01.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.
