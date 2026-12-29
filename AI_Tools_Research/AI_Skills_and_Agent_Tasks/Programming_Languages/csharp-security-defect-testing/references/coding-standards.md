# Checks and the .NET analyzers

Which rule of the .NET analyzers (`CA`), the package tools (`NU`), the runtime (`SYSLIB`) or the compiler (`CS`) covers the same topic as each check. Use it to plan a review, to turn on the matching rule in a build, or to explain a finding to a team that works with them.

It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule, and the rule finds cases that the check does not.

| Check | Defect | Nearest rule |
|---|---|---|
| CS-NUL-01 | Value that is null on this path is used | CS8602 |
| CS-NUL-02 | Result that can be null is used without a check | CS8602 |
| CS-NUL-03 | Checked for null, and also used without a check on the same path | CS8602 |
| CS-NUL-07 | .Value of a nullable number is read without checking that there is one | CS8629 |
| CS-NUL-08 | FirstOrDefault or its family gives null for no match, and the result is used at once | CS8602 |
| CS-NUL-09 | Method that returns an array or collection returns null instead of an empty one | CS8603 |
| CS-NUL-10 | Result of ?. can be null, and is used where null is not allowed: await, foreach, lock, or after brackets | CS8602 |
| CS-NUM-08 | Comparison with NaN, which is always false | CA2242 |
| CS-NUM-19 | Result of TryParse is ignored; the value is 0 when the text is no number | CA1806 |
| CS-TIM-04 | Date read from text without a fixed culture; day and month change places on another computer | CA1305 |
| CS-TIM-05 | Date written to a file, database or message in the format of this computer | CA1305 |
| CS-TIM-08 | Result of AddDays, AddHours or another Add of a date is thrown away | CA1806 |
| CS-TXT-01 | Text compared after ToUpper or ToLower in the culture of this computer; i and I differ in Turkish | CA1304 |
| CS-TXT-02 | Number written to or read from a file, message or controller in the format of this computer; 1.5 becomes 15 or 1,5 | CA1305 |
| CS-TXT-03 | Result of Replace, Trim, ToUpper or another text function is thrown away | CA1806 |
| CS-TXT-05 | string.Format or a log template with more places than values | CA2241 |
| CS-TXT-07 | Text from outside used as a regular expression | CA3012 |
| CS-TXT-14 | Security decision with StartsWith, EndsWith, IndexOf or Compare in the culture of this computer | CA1310 |
| CS-EQL-01 | == on two values typed as object or as an interface compares the place, not the content | CA2013 |
| CS-EQL-02 | Equals without GetHashCode, or the reverse; dictionaries lose the object | CS0659 |
| CS-EQL-04 | Equals can throw for null or another type | CA1065 |
| CS-EQL-06 | ReferenceEquals or == on boxed numbers is always false | CA2013 |
| CS-EQL-07 | Both sides of a comparison are the same | CS1718 |
| CS-COL-07 | Buffer.BlockCopy with a number of elements where bytes are meant | CA2018 |
| CS-COL-09 | Internal array or list handed out or taken in without a copy; others can change it | CA1819 |
| CS-COL-12 | Read returns fewer bytes than asked for, and the rest of the buffer is used as if it were filled | CA2022 |
| CS-LNQ-01 | LINQ query runs again for each use, against a database, file or device | CA1851 |
| CS-LNQ-03 | Count() used where Any() is meant; the whole source is read | CA1827 |
| CS-LNQ-04 | Result of Where, OrderBy or Select is thrown away | CA1806 |
| CS-CLS-01 | Constructor calls a method that a class below replaces; it runs before that class is ready | CA2214 |
| CS-CLS-04 | Property calls itself without end | CA2011 |
| CS-CLS-05 | new hides a method or field of the class above; which one runs depends on the type of the variable | CS0108 |
| CS-CLS-06 | Field or variable set to itself | CS1717 |
| CS-CLS-07 | switch over an enumeration without an answer for unknown values | CS8524 |
| CS-CLS-09 | Enumeration with combined values, but not powers of two, or without Flags | CA2217 |
| CS-CLS-10 | Public static field that everybody can change | CA2211 |
| CS-CLS-12 | Exception thrown in a static constructor or static field; the class is dead until the restart | CA1065 |
| CS-CLS-13 | Pattern or case that can never be reached | CS8120 |
| CS-EXC-01 | Exception is caught and nothing is done | CA1031 |
| CS-EXC-02 | Every exception is caught in one place, also those that mean the program is broken | CA1031 |
| CS-EXC-03 | throw ex loses the place where the error happened | CA2200 |
| CS-EXC-04 | return, throw or break in finally hides the first error | CA2219 |
| CS-EXC-09 | Method throws Exception, SystemException or another type that says nothing | CA2201 |
| CS-EXC-11 | Exception thrown in a finalizer, Dispose or an operator that nobody expects to fail | CA1065 |
| CS-EXC-12 | catch for StackOverflowException, AccessViolationException or OutOfMemoryException, which does not work or hides a broken program | CA2153 |
| CS-ASY-02 | .Result, .Wait() or GetAwaiter().GetResult() on async code; it can wait forever or use up all threads | CA1849 |
| CS-ASY-03 | Task is started and nobody waits for it; errors are lost | CS4014 |
| CS-ASY-05 | Wait, request or read without a time limit or CancellationToken | CA2016 |
| CS-ASY-07 | Thread.Sleep or another blocking call in async code | CA1849 |
| CS-ASY-09 | ValueTask awaited twice, or its Result read directly | CA2012 |
| CS-ASY-10 | Task.Run with new Thread work, or StartNew with an async lambda; it ends at the first await | CA2008 |
| CS-CON-04 | lock on this, a type or a text, which other code can lock, too | CA2002 |
| CS-CON-13 | Thread.Abort, Suspend or Resume; it throws on .NET 5 and later, and leaves locks and data broken before | SYSLIB0006 |
| CS-CON-17 | ThreadStatic field with a first value, or ThreadStatic in async code; other threads see nothing | CA2019 |
| CS-RES-01 | File, connection, socket or handle is not closed | CA2000 |
| CS-RES-02 | Closed only when nothing throws in between | CA2000 |
| CS-RES-03 | Class holds something that must be closed, and has no Dispose | CA1001 |
| CS-RES-08 | GC.SuppressFinalize missing, Dispose of the class above not called, or finalizer without a reason | CA1816 |
| CS-UNS-03 | stackalloc with a size from outside, or inside of a loop | CA2014 |
| CS-NAT-01 | Native library loaded by name only; one in the wrong folder is taken first | CA5392 |
| CS-NAT-02 | Name or path of a library to load comes from outside | CA3011 |
| CS-NAT-04 | Result of a native call is ignored, or the error is read without SetLastError | CA1806 |
| CS-NAT-07 | Declaration without CharSet or marshalling for text; other letters are lost | CA2101 |
| CS-NAT-09 | Native function with great power is public | CA1401 |
| CS-RFL-04 | Assembly from outside is loaded: bytes from the network, a database or an upload | CA3011 |
| CS-SER-01 | BinaryFormatter, SoapFormatter, NetDataContractSerializer, LosFormatter or ObjectStateFormatter reads data from outside | CA2300 |
| CS-SER-02 | One of these formatters is used at all; it cannot be made safe | SYSLIB0011 |
| CS-SER-03 | JSON.NET with TypeNameHandling other than None; the data decides which class is made | CA2326 |
| CS-SER-04 | JavaScriptSerializer with a type resolver, or fastJSON, with types from the data | CA2321 |
| CS-SER-06 | DataSet or DataTable reads XML from outside | CA2351 |
| CS-SER-07 | SerializationBinder that returns null or gives back every type | CA2301 |
| CS-SER-08 | ResourceReader, XamlReader, settings or clipboard data from outside make objects | CA3010 |
| CS-SER-11 | BinaryFormatter brought back with a switch or the compatibility package | SYSLIB0011 |
| CS-RMT-01 | .NET Remoting is used; anybody who can reach the port can run code | SYSLIB0010 |
| CS-XML-01 | XML from outside is read with DTDs or an XmlResolver | CA3075 |
| CS-XML-02 | XML with DTDs allowed can grow without a limit | CA3075 |
| CS-XML-03 | Style sheet from outside, or XsltSettings with script or document() allowed | CA3076 |
| CS-XML-04 | XPath built from text from outside | CA3008 |
| CS-FIL-01 | Path from outside can leave the folder | CA3003 |
| CS-FIL-02 | Name inside of an archive decides where a file is written | CA5389 |
| CS-CMD-01 | Command line for a shell built with text from outside | CA3006 |
| CS-CMD-02 | Arguments of a program built from text from outside | CA3006 |
| CS-CMD-04 | Which program is started comes from outside | CA3006 |
| CS-SQL-01 | SQL text built with text from outside | CA2100 |
| CS-SQL-02 | FromSqlRaw, ExecuteSqlRaw or SqlQueryRaw with a built text | CA2100 |
| CS-SQL-03 | SQL text built by joining, with values that look harmless here | CA2100 |
| CS-INJ-01 | LDAP filter or path built with text from outside | CA3005 |
| CS-WEB-01 | Text from outside goes into the page without encoding: Html.Raw, Response.Write, MarkupString | CA3002 |
| CS-WEB-02 | Redirect to an address from outside | CA3007 |
| CS-WEB-04 | Function that changes something takes a request without a check that it comes from the own page | CA3147 |
| CS-WEB-05 | GET request changes something | CA5395 |
| CS-WEB-07 | Cookie without Secure, HttpOnly or SameSite | CA5382 |
| CS-WEB-09 | Error text or stack trace is sent to the browser | CA3004 |
| CS-WFM-03 | ViewStateUserKey is not set on a Web Forms page that changes something | CA5368 |
| CS-WFM-04 | Request validation is turned off | CA5363 |
| CS-ACC-07 | Token (JWT) read without checking its signature, issuer, audience or end | CA5404 |
| CS-NET-04 | Result of Receive or Read is ignored, or one read is taken as one message | CA2022 |
| CS-TLS-01 | Every certificate is accepted | CA5359 |
| CS-TLS-02 | Old TLS versions fixed in the code or allowed again | CA5397 |
| CS-TLS-04 | Check for revoked certificates is off | CA5399 |
| CS-TLS-06 | Program adds a root certificate to the computer | CA5380 |
| CS-CRY-01 | Broken cipher: DES, 3DES, RC2, RC4 | CA5351 |
| CS-CRY-02 | MD5 or SHA-1 for signatures, passwords or proof that a file is unchanged | CA5350 |
| CS-CRY-03 | ECB mode; equal blocks stay visible | CA5358 |
| CS-CRY-04 | Key is written in the code | CA5390 |
| CS-CRY-05 | Start value (IV or nonce) is fixed or used twice | CA5401 |
| CS-CRY-06 | Random for passwords, tokens, keys or session numbers | CA5394 |
| CS-CRY-08 | Too few rounds, SHA-1 or a fixed salt for a key from a password | CA5387 |
| CS-CRY-09 | RSA key under 2048 bits | CA5385 |
| CS-LOG-02 | Whole exception shown to the user | CA3004 |
| CS-LOG-06 | Log text built with $ or + instead of a template; it costs time and cannot be searched | CA2254 |
| CS-PKG-01 | Package with a known weakness | NU1901 |
| CS-BLD-08 | Project is built for a .NET version without support | NETSDK1138 |
| CS-OLD-01 | Function that .NET marks as obsolete for a security reason | SYSLIB0003 |
| CS-OLD-02 | Function that is gone or throws on current .NET: AppDomain.CreateDomain, Thread.Abort, Remoting, CodeDom compile | SYSLIB0024 |
| CS-OLD-03 | Old classes with a better one: WebClient, HttpWebRequest, ArrayList, Hashtable, System.Data.SqlClient | SYSLIB0014 |
| CS-OLD-05 | Code Access Security, PrincipalPermission or AllowPartiallyTrustedCallers as protection; current .NET ignores it | SYSLIB0003 |
| CS-OLD-08 | Language or library trick for old versions that breaks on new ones: Encoding.Default, UTF-7, string hash codes that are stored | SYSLIB0001 |
| CS-QLT-01 | Function with too many ways through it | CA1502 |
| CS-QLT-03 | Code that never runs | CS0162 |
| CS-QLT-04 | Value is set and never used | CS0219 |

121 of 468 checks have a close match. The others are about plants, protocols, screens, settings, compiled files or age, or about mistakes that no rule of these tools covers: CS-NUL-04, CS-NUL-05, CS-NUL-06, CS-NUL-11, CS-NUL-12, CS-NUM-01, CS-NUM-02, CS-NUM-03, CS-NUM-04, CS-NUM-05, CS-NUM-06, CS-NUM-07, CS-NUM-09, CS-NUM-10, CS-NUM-11, CS-NUM-12, CS-NUM-13, CS-NUM-14, CS-NUM-15, CS-NUM-16, CS-NUM-17, CS-NUM-18, CS-NUM-20, CS-TIM-01, CS-TIM-02, CS-TIM-03, CS-TIM-06, CS-TIM-07, CS-TIM-09, CS-TIM-10, CS-TXT-04, CS-TXT-06, CS-TXT-08, CS-TXT-09, CS-TXT-10, CS-TXT-11, CS-TXT-12, CS-TXT-13, CS-TXT-15, CS-EQL-03, CS-EQL-05, CS-EQL-08, CS-EQL-09, CS-EQL-10, CS-COL-01, CS-COL-02, CS-COL-03, CS-COL-04, CS-COL-05, CS-COL-06, CS-COL-08, CS-COL-10, CS-COL-11, CS-LNQ-02, CS-LNQ-05, CS-LNQ-06, CS-LNQ-07, CS-CLS-02, CS-CLS-03, CS-CLS-08, CS-CLS-11, CS-CLS-14, CS-CLS-15, CS-CLS-16, CS-DLG-01, CS-DLG-02, CS-DLG-03, CS-DLG-04, CS-DLG-05, CS-DLG-06, CS-EXC-05, CS-EXC-06, CS-EXC-07, CS-EXC-08, CS-EXC-10, CS-ASY-01, CS-ASY-04, CS-ASY-06, CS-ASY-08, CS-ASY-11, CS-ASY-12, CS-CON-01, CS-CON-02, CS-CON-03, CS-CON-05, CS-CON-06, CS-CON-07, CS-CON-08, CS-CON-09, CS-CON-10, CS-CON-11, CS-CON-12, CS-CON-14, CS-CON-15, CS-CON-16, CS-CON-18, CS-RES-04, CS-RES-05, CS-RES-06, CS-RES-07, CS-RES-09, CS-RES-10, CS-RES-11, CS-UNS-01, CS-UNS-02, CS-UNS-04, CS-UNS-05, CS-UNS-06, CS-NAT-03, CS-NAT-05, CS-NAT-06, CS-NAT-08, CS-NAT-10, CS-NAT-11, CS-RFL-01, CS-RFL-02, CS-RFL-03, CS-RFL-05, CS-RFL-06, CS-SER-05, CS-SER-09, CS-SER-10, CS-SER-12, CS-RMT-02, CS-RMT-03, CS-RMT-04, CS-RMT-05, CS-RMT-06, CS-RMT-07, CS-RMT-08, CS-RMT-09, CS-XML-05, CS-XML-06, CS-PAR-01, CS-PAR-02, CS-PAR-03, CS-PAR-04, CS-PAR-05, CS-FIL-03, CS-FIL-04, CS-FIL-05, CS-FIL-06, CS-FIL-07, CS-FIL-08, CS-FIL-09, CS-FIL-10, CS-FIL-11, CS-CMD-03, CS-CMD-05, CS-CMD-06, CS-CMD-07, CS-SQL-04, CS-SQL-05, CS-SQL-06, CS-SQL-07, CS-SQL-08, CS-SQL-09, CS-SQL-10, CS-SQL-11, CS-SQL-12, CS-SQL-13, CS-INJ-02, CS-INJ-03, CS-INJ-04, CS-INJ-05, CS-INJ-06, CS-INJ-07, CS-WEB-03, CS-WEB-06, CS-WEB-08, CS-WEB-10, CS-WEB-11, CS-WEB-12, CS-WEB-13, CS-WEB-14, CS-WEB-15, CS-WFM-01, CS-WFM-02, CS-WFM-05, CS-WFM-06, CS-WFM-07, CS-WFM-08, CS-WFM-09, CS-WFM-10, CS-WFM-11, CS-WFM-12, CS-WFM-13, CS-ACC-01, CS-ACC-02, CS-ACC-03, CS-ACC-04, CS-ACC-05, CS-ACC-06, CS-ACC-08, CS-ACC-09, CS-ACC-10, CS-ACC-11, CS-ACC-12, CS-ACC-13, CS-ACC-14, CS-FRM-01, CS-FRM-02, CS-FRM-03, CS-FRM-04, CS-FRM-05, CS-FRM-06, CS-FRM-07, CS-FRM-08, CS-FRM-09, CS-FRM-10, CS-FRM-11, CS-FRM-12, CS-NET-01, CS-NET-02, CS-NET-03, CS-NET-05, CS-NET-06, CS-NET-07, CS-NET-08, CS-TLS-03, CS-TLS-05, CS-TLS-07, CS-CRY-07, CS-CRY-10, CS-CRY-11, CS-CRY-12, CS-CRY-13, CS-CRY-14, CS-CRY-15, CS-SEC-01, CS-SEC-02, CS-SEC-03, CS-SEC-04, CS-SEC-05, CS-LOG-01, CS-LOG-03, CS-LOG-04, CS-LOG-05, CS-GUI-01, CS-GUI-02, CS-GUI-03, CS-GUI-04, CS-GUI-05, CS-GUI-06, CS-GUI-07, CS-GUI-08, CS-GUI-09, CS-GUI-10, CS-WIN-01, CS-WIN-02, CS-WIN-03, CS-WIN-04, CS-WIN-05, CS-WIN-06, CS-WIN-07, CS-WIN-08, CS-WIN-09, CS-SCD-01, CS-SCD-02, CS-SCD-03, CS-SCD-04, CS-SCD-05, CS-SCD-06, CS-SCD-07, CS-SCD-08, CS-SCD-09, CS-SCD-10, CS-PRT-01, CS-PRT-02, CS-PRT-03, CS-PRT-04, CS-PRT-05, CS-PRT-06, CS-PRT-07, CS-PRT-08, CS-PRT-09, CS-PRT-10, CS-PRT-11, CS-PRT-12, CS-PRT-13, CS-PRT-14, CS-SAF-01, CS-SAF-02, CS-SAF-03, CS-SAF-04, CS-SAF-05, CS-SAF-06, CS-SAF-07, CS-SAF-08, CS-SAF-09, CS-SAF-10, CS-SAF-11, CS-SAF-12, CS-EMB-01, CS-EMB-02, CS-EMB-03, CS-EMB-04, CS-EMB-05, CS-EMB-06, CS-PKG-02, CS-PKG-03, CS-PKG-04, CS-PKG-05, CS-PKG-06, CS-PKG-07, CS-PKG-08, CS-PKG-09, CS-PKG-10, CS-BLD-01, CS-BLD-02, CS-BLD-03, CS-BLD-04, CS-BLD-05, CS-BLD-06, CS-BLD-07, CS-BLD-09, CS-BLD-10, CS-ASM-01, CS-ASM-02, CS-ASM-03, CS-ASM-04, CS-ASM-05, CS-ASM-06, CS-ASM-07, CS-ASM-08, CS-RUN-01, CS-RUN-02, CS-RUN-03, CS-RUN-04, CS-RUN-05, CS-RUN-06, CS-OLD-04, CS-OLD-06, CS-OLD-07, CS-QLT-02, CS-QLT-05, CS-QLT-06, CS-QLT-07, CS-QLT-08, CS-QLT-09, CS-QLT-10, CS-QLT-11, CS-QLT-12, CS-QLT-13, CS-QLT-14, CS-QLT-15, CS-ANA-01.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.
