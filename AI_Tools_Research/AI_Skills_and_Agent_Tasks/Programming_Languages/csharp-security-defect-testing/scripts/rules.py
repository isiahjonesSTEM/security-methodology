#!/usr/bin/env python3
"""Every check in one table: weakness, how to prove it, how to repair it, and how serious it is by nature.

  python3 rules.py            list the checks
  python3 rules.py --write    rebuild references/checks.md and references/coding-standards.md from this table

kind: run      outside input here can take over the program, or do something it must not do
      expose   a security control or data is weak
      rely     reliability, logic or portability
proof: T = needs a test (prove.py), I = settled by reading the line, the build, the setting or the compiled file
The last column names the nearest rules of the .NET analyzers (CA), the runtime (SYSLIB) or the compiler (CS), where there is one.
"""
import os
import re
import sys

GROUPS = {"NUL": "Null", "NUM": "Numbers and sizes", "TIM": "Time and dates", "TXT": "Text, culture and patterns", "EQL": "Equality, hashing and order", "COL": "Collections and arrays", "LNQ": "LINQ", "CLS": "Classes, structs, records and patterns", "DLG": "Events, delegates and lambdas",
          "EXC": "Exceptions", "ASY": "Async and tasks", "CON": "Threads, locks and timers", "RES": "Dispose, files and memory", "UNS": "Unsafe code, pointers and spans", "NAT": "Native code, COM and loading of libraries", "RFL": "Reflection, dynamic code and scripts",
          "SER": "Stored objects", "RMT": "Remoting, WCF and DCOM", "XML": "XML", "PAR": "Reading data from outside", "FIL": "File paths and archives", "CMD": "Commands and programs", "SQL": "Databases, Entity Framework and Dapper", "INJ": "Other places where text becomes an instruction",
          "WEB": "Web requests and answers", "WFM": "Web Forms, IIS and web.config", "ACC": "Logins, sessions and rights", "FRM": "ASP.NET Core, Blazor, SignalR and gRPC", "NET": "Network and pipes", "TLS": "TLS and certificates", "CRY": "Cryptography", "SEC": "Secrets",
          "LOG": "Logging, disclosure and debug code", "GUI": "WinForms, WPF and operator screens", "WIN": "Windows services, registry and updates", "SCD": "SCADA, HMI, historian and building automation", "PRT": "Industrial and IoT protocols", "SAF": "Functional safety and control behavior",
          "EMB": "Small devices and controllers", "PKG": "Packages", "BLD": "Builds and containers", "ASM": "Compiled .NET files", "RUN": "Settings of the runtime", "OLD": "Legacy backlog: old versions, functions and libraries", "QLT": "Quality and maintainability", "ANA": "Other analyzers"}
TABLE = """
NUL-01|CWE-476|rely|T|Value that is null on this path is used|Take the path and catch the NullReferenceException|Handle the missing value where it arises|CS8602
NUL-02|CWE-690|rely|T|Result that can be null is used without a check|Make the call find nothing|Check it, or use a default|CS8602
NUL-03|CWE-476|rely|T|Checked for null, and also used without a check on the same path|Pass null|One check before the first use|CS8602
NUL-04|CWE-476|rely|T|Used first, and only then checked for null|Pass null|Move the check up, or remove it when null cannot happen|
NUL-05|CWE-476|rely|T|Check for null joined with the wrong operator, so the second half runs with null|Pass null|&& for "not null and", \\|\\| for "null or"|
NUL-06|CWE-476|rely|T|Result of as is used without a check; it is null when the type is another one|Pass an object of another type|is with a pattern, or a cast that says what went wrong|
NUL-07|CWE-476|rely|T|.Value of a nullable number is read without checking that there is one|Leave the value out|HasValue, GetValueOrDefault, or a pattern|CS8629
NUL-08|CWE-476|rely|T|FirstOrDefault or its family gives null for no match, and the result is used at once|Search for something that is not there|Check the result, or First with a clear error|CS8602
NUL-09|CWE-476|rely|T|Method that returns an array or collection returns null instead of an empty one|Take that path and loop over the result|Return an empty one|CS8603
NUL-10|CWE-476|rely|T|Result of ?. can be null, and is used where null is not allowed: await, foreach, lock, or after brackets|Pass null|?? with a default, or one check before|CS8602
NUL-11|CWE-476|rely|I|Warning about null is silenced with ! on a value that comes from outside or can be missing|Inspection. Read where the value comes from|Check the value, and remove the !|
NUL-12|CWE-476|rely|T|Event is raised without checking that someone listens|Raise it with no listener|Changed?.Invoke(...)|
NUM-01|CWE-190|rely|T|Calculation with a value from outside can overflow, and C# goes on with the wrong number|Pass values near the end of the range|checked, or check the range first|
NUM-02|CWE-191|rely|T|Subtraction with a value from outside can underflow|Pass the lowest value|checked, or check the range first|
NUM-03|CWE-190|rely|T|int calculation stored as long; it overflows before it is stored|Use values above 2 billion|Make one operand long|
NUM-04|CWE-197|rely|T|Value cut off by a cast to a smaller type|Pass a value above the smaller range|checked, Convert.ToInt32, or check the range first|
NUM-05|CWE-369|rely|T|Division or remainder by a value that can be zero|Pass zero|Check it first, and say what the result is then|
NUM-06|CWE-681|rely|T|Whole numbers divided, and the result kept as a decimal number|Divide 1 by 2|Make one operand double|
NUM-07|CWE-1077|rely|T|Decimal numbers compared with == or !=|Compare 0.1 + 0.2 with 0.3|Compare with a tolerance, or use decimal|
NUM-08|CWE-682|rely|I|Comparison with NaN, which is always false|Inspection. Read the line|double.IsNaN|CA2242
NUM-09|CWE-754|rely|T|Number read from text without a check for NaN or infinity, and then used as a limit, setpoint or money|Pass NaN and 1e999|double.IsFinite, then the range|
NUM-10|CWE-682|rely|T|Math.Abs of a value that can be the lowest number of its type; it throws, and an unchecked cast stays negative|Pass int.MinValue|Check it first, or use a larger type|
NUM-11|CWE-682|rely|T|Convert.ToInt32 or Math.Round rounds halves to the even number, where rounding up or cutting off was expected|Convert 2.5|Say how to round: MidpointRounding|
NUM-12|CWE-681|rely|T|Large whole number or decimal turned into float or double loses digits|Use 16777217 with float|Keep it as long or decimal|
NUM-13|CWE-1335|rely|T|Shift by a constant as large as the type or larger; it shifts by the rest|Run it|Correct the constant, or use a larger type|
NUM-14|CWE-783|rely|T|Mixed operators without brackets do something else than the line suggests|Test the cases at the border|Brackets|
NUM-15|CWE-682|rely|T|x = x++ or a similar line that changes nothing|Run it|x++|
NUM-16|CWE-704|rely|T|Signed byte or number widened to an unsigned type, or the reverse, changes its value|Pass -1 or 0xFF|Mask it, or check the sign first|
NUM-17|CWE-248|rely|T|Text from outside turned into a number without catching the error|Pass text that is no number|TryParse, and an answer for bad input|
NUM-18|CWE-190|rely|T|unchecked around a calculation with a value from outside|Pass values near the end of the range|checked, or check the range first|
NUM-19|CWE-682|rely|T|Result of TryParse is ignored; the value is 0 when the text is no number|Pass text that is no number|Use the answer of TryParse|CA1806
NUM-20|CWE-682|rely|T|Loop variable of a decimal type, so the number of rounds is not certain|Count the rounds with steps of 0.1|Count with int, and calculate the value|
TIM-01|CWE-682|rely|T|Local time used for a duration, a timeout or an order of events; it jumps when the clock is set or summer time changes|Set the clock back during the run|Stopwatch, or Environment.TickCount64|
TIM-02|CWE-682|rely|T|Timeout checked with a clock that people and time servers can change|Set the clock back during the run|Stopwatch, or a CancellationToken with a time|
TIM-03|CWE-190|rely|T|Environment.TickCount compared directly; it turns negative after 24.9 days|Use values on both sides of the change|TickCount64, or subtract first|
TIM-04|CWE-1339|rely|T|Date read from text without a fixed culture; day and month change places on another computer|Read 03/04/2026 with en-US and de-DE|ParseExact with InvariantCulture, and one written format|CA1305
TIM-05|CWE-1339|rely|T|Date written to a file, database or message in the format of this computer|Run it with another culture|"o", or a fixed format with InvariantCulture|CA1305
TIM-06|CWE-682|rely|T|Local and UTC times compared or subtracted|Run it in a time zone that is not UTC|One kind everywhere, best DateTimeOffset in UTC|
TIM-07|CWE-682|rely|T|TimeSpan.Seconds or Milliseconds read where the whole duration is meant|Use a duration above one minute|TotalSeconds, TotalMilliseconds|
TIM-08|CWE-682|rely|T|Result of AddDays, AddHours or another Add of a date is thrown away|Run it and look at the date|Store the result|CA1806
TIM-09|CWE-682|rely|T|Year, month or day built from numbers without a check; February 29 stops the program|Use February 29|AddYears and AddMonths, or catch the case|
TIM-10|CWE-682|rely|T|hh where HH is meant, or mm and MM mixed up in a date format|Format a time in the afternoon|HH for 24 hours, MM for the month, mm for the minute|
TXT-01|CWE-597|rely|T|Text compared after ToUpper or ToLower in the culture of this computer; i and I differ in Turkish|Run it with culture tr-TR|string.Equals with StringComparison.OrdinalIgnoreCase|CA1304
TXT-02|CWE-682|rely|T|Number written to or read from a file, message or controller in the format of this computer; 1.5 becomes 15 or 1,5|Run it with culture de-DE|CultureInfo.InvariantCulture|CA1305
TXT-03|CWE-252|rely|T|Result of Replace, Trim, ToUpper or another text function is thrown away|Run it and look at the text|Store the result|CA1806
TXT-04|CWE-134|rely|T|Text from outside used as the format of string.Format|Pass {0} and {9}|Fixed format, with the text as a value|
TXT-05|CWE-685|rely|T|string.Format or a log template with more places than values|Run it|One value for each place|CA2241
TXT-06|CWE-1333|rely|T|Regular expression with nested repeats on text from outside, without a time limit|Pass 40 matching characters and one that does not match|RegexOptions.NonBacktracking, or a timeout|
TXT-07|CWE-625|expose|T|Text from outside used as a regular expression|Pass (a+)+$ and a long text|Regex.Escape, and a timeout|CA3012
TXT-08|CWE-625|expose|T|Check with a regular expression that is not tied to start and end, so the rest of the text is free|Pass good text with something added|^ and \\z|
TXT-09|CWE-777|expose|T|$ at the end of a check also lets one line break pass|Pass good text with a line break at the end|\\z|
TXT-10|CWE-173|rely|T|Text turned into bytes with ASCII or the character set of this computer; other letters are lost|Use a name with \u00e4 and \u00e9|UTF-8, or the character set of the interface|
TXT-11|CWE-682|rely|T|Substring or [ ] on text from outside without checking its length|Pass a shorter text|Check the length first|
TXT-12|CWE-682|rely|T|IndexOf result used without checking for -1|Pass text without the mark|Check for -1 first|
TXT-13|CWE-1046|rely|T|Text built with + in a loop; time grows with the square of the length|Measure 10,000 and 20,000 rounds|StringBuilder, or string.Join|
TXT-14|CWE-597|rely|T|Security decision with StartsWith, EndsWith, IndexOf or Compare in the culture of this computer|Pass text with a zero-width character|StringComparison.Ordinal|CA1310
TXT-15|CWE-20|rely|T|Text checked or searched before it is brought into one form (Trim, Normalize, decode), and changed after the check|Pass the encoded form|Change first, check last|
EQL-01|CWE-595|rely|T|== on two values typed as object or as an interface compares the place, not the content|Compare two equal texts made at run time|Equals|CA2013
EQL-02|CWE-581|rely|T|Equals without GetHashCode, or the reverse; dictionaries lose the object|Put it into a dictionary and look for an equal one|Both, from the same fields|CS0659
EQL-03|CWE-697|rely|T|GetHashCode from a field that changes; the object is lost in a dictionary|Change the field after adding|Use only fields that do not change|
EQL-04|CWE-697|rely|T|Equals can throw for null or another type|Call Equals(null)|is with a pattern|CA1065
EQL-05|CWE-697|rely|T|Comparison made by subtraction overflows and sorts wrong|Compare int.MinValue with 1|CompareTo|
EQL-06|CWE-697|rely|T|ReferenceEquals or == on boxed numbers is always false|Compare two equal numbers|Compare the values|CA2013
EQL-07|CWE-480|rely|I|Both sides of a comparison are the same|Inspection. Read the line|Compare with what was meant|CS1718
EQL-08|CWE-697|rely|T|Arrays or lists compared with == or Equals, which compares the place|Compare two equal arrays|SequenceEqual|
EQL-09|CWE-486|rely|T|Class compared by its name as text; another library can have a class with the same name|Give it a class of the same name from another namespace|typeof, is, or a pattern|
EQL-10|CWE-697|rely|T|Text compared with a plain == for an unknown case: file names, tags and hosts differ in upper and lower case|Pass the same name in capital letters|StringComparison.OrdinalIgnoreCase where the system ignores the case|
COL-01|CWE-129|rely|T|Index from outside, or outside of the array, is used without a check|Pass -1 and the length|Check both limits first|
COL-02|CWE-193|rely|T|Loop runs one step too far, or leaves out the last one|Use an array with one element|< Length|
COL-03|CWE-664|rely|T|List or dictionary changed inside of foreach over it|Run it with two elements|Collect the changes, or go backwards with for|
COL-04|CWE-754|rely|T|Dictionary read with [ ] for a key that can be missing|Ask for a key that is not there|TryGetValue|
COL-05|CWE-754|rely|T|Dictionary.Add with a key that can be there already|Add the same key twice|TryAdd, or [ ] =|
COL-06|CWE-754|rely|T|First, Single, Max, Dequeue, Pop or [0] on a collection that can be empty|Use an empty one|Check Count or Any first, or the OrDefault form|
COL-07|CWE-131|rely|T|Buffer.BlockCopy with a number of elements where bytes are meant|Copy an int array and compare|Count times sizeof|CA2018
COL-08|CWE-789|rely|T|Size of an array, list or buffer comes from outside without an upper limit|Pass 2,000,000,000|Check the size against a limit first|
COL-09|CWE-374|rely|T|Internal array or list handed out or taken in without a copy; others can change it|Change it from outside|Copy, or a read-only type|CA1819
COL-10|CWE-662|rely|T|List or Dictionary used by several threads without a lock|Write from four threads|Concurrent collection, or one lock|
COL-11|CWE-401|rely|T|Static collection only grows|Add for a while and measure the memory|A limit, or remove what is old|
COL-12|CWE-682|rely|T|Read returns fewer bytes than asked for, and the rest of the buffer is used as if it were filled|Use a stream that gives one byte at a time|ReadExactly, or loop until all is there|CA2022
LNQ-01|CWE-1050|rely|T|LINQ query runs again for each use, against a database, file or device|Count how often the source is read|ToList once|CA1851
LNQ-02|CWE-662|rely|T|Query is built in a lock or using, and runs after it|Use the result after the end of the block|ToList inside|
LNQ-03|CWE-1050|rely|T|Count() used where Any() is meant; the whole source is read|Use a source that is slow|Any()|CA1827
LNQ-04|CWE-682|rely|T|Result of Where, OrderBy or Select is thrown away|Run it and look at the list|Store the result|CA1806
LNQ-05|CWE-682|rely|T|Skip and Take without an order; rows come twice or not at all|Read two pages of a table that changes|OrderBy first|
LNQ-06|CWE-682|rely|T|Two OrderBy in a row; the first one is lost|Sort by two columns|ThenBy|
LNQ-07|CWE-662|rely|T|LINQ function changes something outside; order and number of calls are not certain|Run it twice|foreach|
CLS-01|CWE-665|rely|T|Constructor calls a method that a class below replaces; it runs before that class is ready|Make a class below that uses its own field|Call it after construction|CA2214
CLS-02|CWE-1321|rely|T|Struct that can be changed; the change is made to a copy|Change it in a list and read it again|readonly struct, or write it back|
CLS-03|CWE-704|rely|T|Cast to a class that the object may not have|Pass another type|is with a pattern|
CLS-04|CWE-665|rely|T|Property calls itself without end|Read or set the property|Use the field|CA2011
CLS-05|CWE-1061|rely|T|new hides a method or field of the class above; which one runs depends on the type of the variable|Call it through the class above|override, or another name|CS0108
CLS-06|CWE-398|rely|T|Field or variable set to itself|Run it and look at the field|this.x = x|CS1717
CLS-07|CWE-484|rely|T|switch over an enumeration without an answer for unknown values|Pass a number that is not in the enumeration|default that reports it|CS8524
CLS-08|CWE-20|rely|T|Number or text from outside turned into an enumeration without checking that the value exists|Pass 999|Enum.IsDefined, or a switch|
CLS-09|CWE-682|rely|T|Enumeration with combined values, but not powers of two, or without Flags|Combine two values and split them again|1, 2, 4, 8 and [Flags]|CA2217
CLS-10|CWE-500|expose|T|Public static field that everybody can change|Set it from another class|readonly, or a property|CA2211
CLS-11|CWE-665|rely|T|Static field that needs another static field further down, which is still empty|Read it at the start|Change the order, or a static constructor|
CLS-12|CWE-843|rely|T|Exception thrown in a static constructor or static field; the class is dead until the restart|Make it fail once, then use the class again|Lazy, or load it where errors can be handled|CA1065
CLS-13|CWE-561|rely|I|Pattern or case that can never be reached|Inspection. Read the cases above|Change the order, or remove it|CS8120
CLS-14|CWE-685|rely|T|Optional parameter or public const changed in a library; callers keep the old value until they are built again|Build only the library again|static readonly, or an overload|
CLS-15|CWE-1321|rely|T|Record or struct copied with with or =, and both share the same list or array|Change the list of the copy|Copy the list, too, or an immutable one|
CLS-16|CWE-664|rely|T|Object used after Dispose|Call the method after Dispose|Order of the calls, or ObjectDisposedException|
DLG-01|CWE-401|rely|T|Event handler is added and never removed; the object is never freed and answers several times|Open and close ten times, then raise the event once|-= in Dispose or Unloaded|
DLG-02|CWE-772|rely|T|-= with a new lambda removes nothing|Remove it, then raise the event|Keep the handler in a field, or use a method|
DLG-03|CWE-248|rely|T|One listener that throws keeps all others from being told|Add a listener that throws as the first one|Call them one by one, each with its own catch|
DLG-04|CWE-664|rely|T|Lambda in a loop uses the counter of for; all see the last value|Run the lambdas after the loop|Copy into a variable inside of the loop|
DLG-05|CWE-833|rely|T|Event is raised while a lock is held|Listener that waits for another thread, which needs the lock|Copy inside of the lock, raise outside|
DLG-06|CWE-662|rely|T|Checked for null and then raised; the listener can be gone in between|Remove the listener between the check and the call|Changed?.Invoke(...)|
EXC-01|CWE-390|rely|T|Exception is caught and nothing is done|Make it happen and see that nobody learns of it|Handle it, or log it and pass it on|CA1031
EXC-02|CWE-396|rely|T|Every exception is caught in one place, also those that mean the program is broken|Make a NullReferenceException happen inside|Catch what can be handled|CA1031
EXC-03|CWE-755|rely|T|throw ex loses the place where the error happened|Read the stack trace|throw;|CA2200
EXC-04|CWE-460|rely|T|return, throw or break in finally hides the first error|Make both fail|Only cleaning up in finally|CA2219
EXC-05|CWE-755|rely|T|New exception without the one that caused it|Read the inner exception|new X(text, ex)|
EXC-06|CWE-636|expose|T|After an error, the check counts as passed|Make the check fail with an exception|Deny in catch|
EXC-07|CWE-636|rely|T|After an error, an old or invented value is used as if it were measured|Make the read fail and look at the value|Mark it as bad, and let the caller decide|
EXC-08|CWE-460|rely|T|State is changed, then something throws, and the state stays half changed|Make the second step fail|Change the state last, or undo it in catch|
EXC-09|CWE-397|rely|I|Method throws Exception, SystemException or another type that says nothing|Inspection. Read the line|A type that says what went wrong|CA2201
EXC-10|CWE-705|rely|T|Environment.Exit, FailFast or Application.Exit inside of a library, a service or a web page|Take that path in a test program|Throw, and let the program decide|
EXC-11|CWE-1069|rely|T|Exception thrown in a finalizer, Dispose or an operator that nobody expects to fail|Make it throw while another exception is on its way|No throw there|CA1065
EXC-12|CWE-390|rely|T|catch for StackOverflowException, AccessViolationException or OutOfMemoryException, which does not work or hides a broken program|Read what the runtime does|Remove it, and prevent the cause|CA2153
ASY-01|CWE-248|rely|T|async void: an exception ends the whole program, and nobody can wait for it|Let it throw after an await|async Task; async void only for event handlers, with try inside|
ASY-02|CWE-833|rely|T|.Result, .Wait() or GetAwaiter().GetResult() on async code; it can wait forever or use up all threads|Call it from a thread with a synchronization context|await all the way|CA1849
ASY-03|CWE-391|rely|T|Task is started and nobody waits for it; errors are lost|Let it throw and look for a trace|await, or a handler for errors|CS4014
ASY-04|CWE-772|rely|T|Task is returned out of a using block; the object is closed before the work is done|Use a slow stream|await inside of the using|
ASY-05|CWE-400|rely|T|Wait, request or read without a time limit or CancellationToken|Use a server that never answers|A time limit, and pass the token on|CA2016
ASY-06|CWE-662|rely|T|async lambda given to something that expects an Action, such as ForEach or Parallel.ForEach; nobody waits for it|Look whether the work is done after the call|await in a loop, or Parallel.ForEachAsync|
ASY-07|CWE-833|rely|T|Thread.Sleep or another blocking call in async code|Run 100 at the same time|await Task.Delay|CA1849
ASY-08|CWE-662|rely|T|State is checked, then await, then the state is used as if it were the same|Change it during the await|Check again after the await, or SemaphoreSlim|
ASY-09|CWE-664|rely|T|ValueTask awaited twice, or its Result read directly|Run it with a pooled source|Await it once, or AsTask()|CA2012
ASY-10|CWE-1088|rely|T|Task.Run with new Thread work, or StartNew with an async lambda; it ends at the first await|Look whether the work is done|Task.Run with the async method|CA2008
ASY-11|CWE-390|rely|T|OperationCanceledException is treated like a fault, or a fault like a cancel|Cancel it, and look at the result|Own catch for it|
ASY-12|CWE-833|rely|T|SemaphoreSlim is not released when something throws|Let the work throw once, then call again|Release in finally|
CON-01|CWE-662|rely|T|Field changed by several threads without a lock|Count from four threads|Interlocked, or one lock everywhere|
CON-02|CWE-667|rely|T|Field changed inside of a lock in one place, and without it in another|Run both at the same time|The same lock everywhere|
CON-03|CWE-833|rely|T|Two locks taken in different order|Run both methods at the same time|One order everywhere|
CON-04|CWE-662|rely|I|lock on this, a type or a text, which other code can lock, too|Inspection. Read the line|private readonly object, or Lock|CA2002
CON-05|CWE-667|rely|T|lock on an object that is replaced, or that is made anew for each call|Run it from two threads|private readonly|
CON-06|CWE-764|rely|T|Monitor.Enter or another lock without release in finally|Throw inside of it, then take the lock again|lock, or try and finally|
CON-07|CWE-833|rely|T|Slow or waiting call while a lock is held|Measure how long others wait|Copy the data, and call outside of the lock|
CON-08|CWE-835|rely|T|Loop waits for a field that another thread sets, without volatile; it may never see it|Run it as a release build|volatile, ManualResetEventSlim, or a CancellationToken|
CON-09|CWE-609|rely|T|Lazy creation without a correct lock; two objects are made|Ask from four threads at the same time|Lazy, or a static field|
CON-10|CWE-479|rely|T|Timer runs again before the last run is done|Make the work slower than the time between two runs|PeriodicTimer, or a flag that lets only one run at a time|
CON-11|CWE-772|rely|T|Timer only in a local variable; the garbage collector stops it|Collect garbage and look whether it still runs|Keep it in a field|
CON-12|CWE-248|rely|T|Exception in a thread or timer ends the program, or stops the timer without a sign|Let the work throw once|try and catch around the work, with a report|
CON-13|CWE-477|rely|T|Thread.Abort, Suspend or Resume; it throws on .NET 5 and later, and leaves locks and data broken before|Run it|CancellationToken|SYSLIB0006
CON-14|CWE-400|rely|T|A new thread or task for each request, without a limit|Send many requests|A queue with a limit, or the thread pool|
CON-15|CWE-662|rely|T|Concurrent dictionary checked and then changed in two steps|Run both steps from two threads|GetOrAdd, AddOrUpdate, TryRemove|
CON-16|CWE-662|rely|T|Long or double read and written by several threads; on 32 bits it can be half old and half new|Run it as a 32-bit program|Interlocked.Read, or a lock|
CON-17|CWE-821|rely|T|ThreadStatic field with a first value, or ThreadStatic in async code; other threads see nothing|Read it from a second thread|ThreadLocal, or AsyncLocal|CA2019
CON-18|CWE-833|rely|T|Wait without a time limit for another thread, process or event|Let the other side never answer|A time limit, and an answer for that case|
RES-01|CWE-772|rely|T|File, connection, socket or handle is not closed|Repeat it and count the open handles|using|CA2000
RES-02|CWE-772|rely|T|Closed only when nothing throws in between|Throw in between and look at the handles|using, or finally|CA2000
RES-03|CWE-772|rely|I|Class holds something that must be closed, and has no Dispose|Inspection. Read the class|IDisposable|CA1001
RES-04|CWE-400|rely|T|HttpClient made for each request; ports run out|Send 1,000 requests and count the ports|One HttpClient, or IHttpClientFactory|
RES-05|CWE-400|rely|T|Stream from outside read to its end without a limit|Send without an end|Count, and stop at a limit|
RES-06|CWE-459|rely|T|Temporary file is not deleted|Run it and look into the folder|Delete it in finally|
RES-07|CWE-401|rely|T|Cache or static event keeps objects forever|Add for a while and measure the memory|A limit, or weak references|
RES-08|CWE-672|rely|T|GC.SuppressFinalize missing, Dispose of the class above not called, or finalizer without a reason|Make many objects and watch the memory|The Dispose pattern|CA1816
RES-09|CWE-1091|rely|T|Buffer from ArrayPool is not returned, returned twice, or used after it was returned|Rent again after the second return|Return once, in finally|
RES-10|CWE-252|rely|T|Written text is lost because the writer is never closed or flushed|Read the file after the run|using|
RES-11|CWE-404|rely|T|Transaction without Commit or Rollback on every path|Throw in between and look for locks|using, and Commit as the last step|
UNS-01|CWE-119|run|T|Pointer or fixed buffer used with a place or size from outside|Pass a size above the buffer|Span, or a check of the size first|
UNS-02|CWE-787|run|T|Unsafe.Add, MemoryMarshal, Marshal.Copy or Marshal.Write with a place or size from outside|Pass a size above the buffer|Check it first, or Span|
UNS-03|CWE-770|rely|T|stackalloc with a size from outside, or inside of a loop|Pass 10,000,000|A fixed upper limit, else an array|CA2014
UNS-04|CWE-416|run|T|Address used after fixed, GCHandle.Free or FreeHGlobal|Collect garbage in between|Keep it pinned as long as it is used|
UNS-05|CWE-401|rely|T|AllocHGlobal, GCHandle or StringToHGlobal without a matching free|Repeat it and measure the memory|Free in finally, or SafeHandle|
UNS-06|CWE-119|rely|I|Unsafe code allowed for the whole project, and no unsafe code in it|Inspection. Read the project file|Remove AllowUnsafeBlocks|
NAT-01|CWE-427|run|T|Native library loaded by name only; one in the wrong folder is taken first|Put a harmless library of that name into the working folder|DefaultDllImportSearchPaths with System32, or the full path|CA5392
NAT-02|CWE-114|run|T|Name or path of a library to load comes from outside|Pass the path of another harmless library|A fixed list|CA3011
NAT-03|CWE-131|rely|T|Text buffer given to native code with another size than the native side is told|Let the native side fill the whole buffer|The same number in both places|
NAT-04|CWE-252|rely|T|Result of a native call is ignored, or the error is read without SetLastError|Make the call fail|SetLastError = true, and check the result|CA1806
NAT-05|CWE-664|rely|T|Delegate given to native code and not kept; the garbage collector takes it away|Collect garbage, then let the native side call|Keep it in a field, or GC.KeepAlive|
NAT-06|CWE-704|rely|I|Handle or pointer kept as int; it is cut off on 64 bits|Inspection. Read the declaration|IntPtr, nint or SafeHandle|
NAT-07|CWE-838|rely|I|Declaration without CharSet or marshalling for text; other letters are lost|Inspection. Read the declaration|CharSet.Unicode, or StringMarshalling.Utf16|CA2101
NAT-08|CWE-772|rely|T|COM object, such as Excel or OPC, is not released; the program behind it stays open|Repeat it and count the processes|Marshal.ReleaseComObject in finally, and Quit|
NAT-09|CWE-668|expose|I|Native function with great power is public|Inspection. Read the declaration|private or internal|CA1401
NAT-10|CWE-248|rely|T|Exception leaves a function that native code calls; the program ends|Let it throw|catch all inside, and return an error code|
NAT-11|CWE-427|run|T|Assembly loaded from the working folder, a user folder or a share|Put a harmless assembly there|Signed, from a folder that only administrators can write|
RFL-01|CWE-470|run|T|Type or method is chosen by text from outside|Pass the name of another type|A fixed list of names|
RFL-02|CWE-94|run|T|Code from outside is compiled or run: Roslyn scripts, CodeDom, CSharpScript, dynamic LINQ|Pass code that writes a marker file|No code from outside, or a separate computer with no rights|
RFL-03|CWE-471|rely|T|Reflection reads or writes private members of another class or library|Update the library|A public interface|
RFL-04|CWE-829|run|T|Assembly from outside is loaded: bytes from the network, a database or an upload|Load a harmless one that writes a marker file|Signed and from a fixed place|CA3011
RFL-05|CWE-915|expose|T|Object is filled from outside by the names of its properties|Pass a property that must not be set|A class with only the allowed properties|
RFL-06|CWE-754|rely|T|dynamic value from outside is used without a check of its members|Leave a member out|A typed class|
SER-01|CWE-502|run|T|BinaryFormatter, SoapFormatter, NetDataContractSerializer, LosFormatter or ObjectStateFormatter reads data from outside|Give it a harmless object of another type|JSON or protobuf into fixed types|CA2300
SER-02|CWE-502|expose|I|One of these formatters is used at all; it cannot be made safe|Inspection. Read the line|Another format, with a plan for stored data|SYSLIB0011
SER-03|CWE-502|run|T|JSON.NET with TypeNameHandling other than None; the data decides which class is made|Pass $type with a harmless class|None, and a converter for the few types that are needed|CA2326
SER-04|CWE-502|run|T|JavaScriptSerializer with a type resolver, or fastJSON, with types from the data|Pass __type with a harmless class|System.Text.Json with fixed types|CA2321
SER-05|CWE-502|run|T|XmlSerializer or DataContractSerializer whose type comes from the data|Pass another type|A fixed type|
SER-06|CWE-502|run|T|DataSet or DataTable reads XML from outside|Pass a harmless type in the schema|Read it into own classes|CA2351
SER-07|CWE-502|expose|T|SerializationBinder that returns null or gives back every type|Pass a type that is not on the list|Throw for every type that is not on the list|CA2301
SER-08|CWE-502|run|T|ResourceReader, XamlReader, settings or clipboard data from outside make objects|Pass a file with a harmless object|Only own files, checked with a signature|CA3010
SER-09|CWE-502|run|T|YAML, MessagePack typeless or another reader that takes types from the data|Pass a type tag with a harmless class|The safe setting of the library|
SER-10|CWE-499|expose|I|Class with secrets can be stored as an object|Inspection. Read the class|NonSerialized, JsonIgnore, or another class for storage|
SER-11|CWE-502|expose|T|BinaryFormatter brought back with a switch or the compatibility package|Inspection. Read the project file|Remove it, and convert the stored data once|SYSLIB0011
SER-12|CWE-20|rely|T|Object from JSON or XML is used without checking that the values are there and in range|Leave fields out, and send -1|Check every field after reading|
RMT-01|CWE-502|run|T|.NET Remoting is used; anybody who can reach the port can run code|Connect from another computer on a test network|gRPC or HTTPS with a login|SYSLIB0010
RMT-02|CWE-319|expose|I|WCF binding without security: None, BasicHttpBinding without TLS|Inspection. Read the binding|Transport with certificates or Windows logins|
RMT-03|CWE-306|expose|T|WCF service without a login for functions that change something|Call it without a login|ClientCredentialType, and a check of the role|
RMT-04|CWE-209|expose|T|WCF sends the whole exception to the caller|Make it fail and read the answer|includeExceptionDetailInFaults = false|
RMT-05|CWE-200|expose|I|WCF or old web service shows its whole description to everybody|Inspection. Read the setting|Turn it off on the running system|
RMT-06|CWE-770|expose|I|WCF limits set to int.MaxValue|Inspection. Read the numbers|Limits that fit the real messages|
RMT-07|CWE-662|rely|T|WCF service with one object for all and several calls at the same time, without a lock|Call it from four clients|ConcurrencyMode.Single, or a lock|
RMT-08|CWE-287|expose|I|DCOM or COM+ opened to everybody, or the login level set to None|Inspection. Read the call or setting|Packet integrity, and named users|
RMT-09|CWE-404|rely|T|WCF client closed with using or Close after a fault; the first error is lost and the channel stays|Let the server fail|Abort in catch, Close otherwise|
XML-01|CWE-611|run|T|XML from outside is read with DTDs or an XmlResolver|Pass a DTD that reads a harmless marker file|DtdProcessing.Prohibit, XmlResolver = null|CA3075
XML-02|CWE-776|rely|T|XML with DTDs allowed can grow without a limit|Pass a small file with nested entities|DtdProcessing.Prohibit|CA3075
XML-03|CWE-91|run|T|Style sheet from outside, or XsltSettings with script or document() allowed|Pass one that writes a marker file|Fixed style sheets, XsltSettings.Default|CA3076
XML-04|CWE-643|run|T|XPath built from text from outside|Pass ' or '1'='1|Variables, or LINQ to XML|CA3008
XML-05|CWE-347|run|T|Signature of an XML file is checked, but not which part is signed, or the key comes from the file itself|Add an unsigned part|Own key, and use only the signed part|
XML-06|CWE-91|run|T|XML built by joining text|Pass </a><b>|XmlWriter, or XElement|
PAR-01|CWE-1287|rely|T|Fields of a message from outside are used without checking that it is long enough|Cut the message after each byte|Check the length before each field|
PAR-02|CWE-130|rely|T|Length inside of the message is believed|Give a length above the real one|Compare it with what really came|
PAR-03|CWE-674|rely|T|Reader calls itself for each level of the data, without a limit|Nest 10,000 levels|A limit for the depth|
PAR-04|CWE-20|rely|T|Byte order taken from this computer for data from a device|Compare with the byte order in the manual|BinaryPrimitives with the order in its name|
PAR-05|CWE-834|rely|T|Number of rounds comes from the message|Pass the largest number|A limit|
FIL-01|CWE-22|run|T|Path from outside can leave the folder|Pass ..\\..\\ and an absolute path|GetFullPath, and compare with the folder including the separator|CA3003
FIL-02|CWE-22|run|T|Name inside of an archive decides where a file is written|Use an archive with ../ in a name|ExtractToDirectory of current .NET, or check each full path|CA5389
FIL-03|CWE-409|rely|T|Archive is unpacked without a limit for size and number|Use a small archive that becomes large|Count the bytes while unpacking|
FIL-04|CWE-22|run|T|Path.Combine with a second part that can be absolute; the first part is lost|Pass C:\\ or / at the start|Path.Join and a check of the full path|
FIL-05|CWE-367|run|T|File is checked first and opened later; it can be another one by then|Exchange it in between|Open it, and handle the error|
FIL-06|CWE-377|expose|T|Temporary file with a name that can be guessed, or in a folder for everybody|Make the file first|Path.GetRandomFileName in an own folder, FileMode.CreateNew|
FIL-07|CWE-732|expose|T|File, folder, key or registry entry opened to everybody|Read the rights after the run|Only the account that needs it|
FIL-08|CWE-22|run|T|Path is checked by looking for .. or by StartsWith without a separator|Pass a folder whose name begins the same way|GetFullPath, and compare with the folder including the separator|
FIL-09|CWE-434|run|T|Uploaded file keeps its name or type, or lands in a folder of the web server|Upload a harmless .aspx or .cshtml as a marker|Own name, a list of allowed types, outside of the web folder|
FIL-10|CWE-362|rely|T|Settings, recipe or state file is overwritten in place; a power failure leaves half a file|Stop it while it writes|Write a new file, then File.Replace|
FIL-11|CWE-59|run|T|Folder is deleted or copied with links followed|Put a link to another folder inside|Check for links first|
CMD-01|CWE-78|run|T|Command line for a shell built with text from outside|Pass & with a harmless command|Start the program directly, with ArgumentList|CA3006
CMD-02|CWE-88|run|T|Arguments of a program built from text from outside|Pass a text that begins with a dash or holds a quote|ArgumentList, and -- before names|CA3006
CMD-03|CWE-426|run|T|Program started by name only, without its folder|Put a harmless program of that name first|Full path|
CMD-04|CWE-78|run|T|Which program is started comes from outside|Pass another program|A fixed list|CA3006
CMD-05|CWE-833|rely|T|Output of a started program is redirected and not read, or read after WaitForExit; both wait forever|Start one that writes 100 KB|Read it while it runs|
CMD-06|CWE-250|expose|I|Program started with the right of an administrator (runas), or with a login in the code|Inspection. Read the line|A service with only the rights it needs|
CMD-07|CWE-601|run|T|Address or file from outside opened with UseShellExecute; Windows runs whatever it is|Pass the path of a harmless program|Allow only https and known hosts|
SQL-01|CWE-89|run|T|SQL text built with text from outside|Pass ' OR '1'='1|SqlParameter|CA2100
SQL-02|CWE-89|run|T|FromSqlRaw, ExecuteSqlRaw or SqlQueryRaw with a built text|Pass ' OR '1'='1|FromSqlInterpolated, or parameters|CA2100
SQL-03|CWE-89|expose|I|SQL text built by joining, with values that look harmless here|Inspection. Follow the values|SqlParameter|CA2100
SQL-04|CWE-89|run|T|Name of a table, column or order from outside in SQL|Pass a name with a bracket|A fixed list of names|
SQL-05|CWE-639|expose|T|Row chosen by a number from the request, without checking that it belongs to the user|Ask for the number of another user|Add the user to the condition|
SQL-06|CWE-943|run|T|Query for MongoDB, InfluxDB or another store built with text from outside|Pass a harmless extra condition|The builder of the library|
SQL-07|CWE-252|rely|T|Number of changed rows is ignored where one row must change|Change a row that is not there|Compare it with 1|
SQL-08|CWE-1050|rely|T|Query inside of a loop|Count the queries for 100 rows|One query with a join or Include|
SQL-09|CWE-1067|rely|T|Lazy loading after the DbContext is closed, or one DbContext in several threads|Read a related row after the end|Include, and one context for each request|
SQL-10|CWE-704|rely|T|Value from the database is used without checking for DBNull|Store NULL|IsDBNull first|
SQL-11|CWE-250|expose|I|Program logs in as sa, root or another administrator|Inspection. Read the connection text|A user with only the rights it needs|
SQL-12|CWE-319|expose|I|Connection to the database without encryption, or any certificate accepted|Inspection. Read the connection text|Encrypt=Strict or True, TrustServerCertificate=False|
SQL-13|CWE-1066|rely|T|SaveChanges missing, or called for each row|Read the row again in a new context|Once, at the end|
INJ-01|CWE-90|run|T|LDAP filter or path built with text from outside|Pass *)(uid=*|Encode it, or a list of allowed characters|CA3005
INJ-02|CWE-93|run|T|Header, mail or FTP command with a line break from outside|Pass a line break and a second header|Remove line breaks, or refuse|
INJ-03|CWE-117|expose|T|Text from outside is written to the log with its line breaks|Pass a line break and a false entry|Structured logging, or remove line breaks|
INJ-04|CWE-99|run|T|Connection text built with text from outside|Pass ;Server=... of a test computer|SqlConnectionStringBuilder|
INJ-05|CWE-1236|run|T|Text from outside is written to a CSV or Excel file|Pass =1+1|A quote in front of = + - @|
INJ-06|CWE-1336|run|T|Text from outside used as a template: Razor, Scriban, Handlebars, StringTemplate|Pass a template that adds two numbers|Fixed templates, with the text as data|
INJ-07|CWE-917|run|T|Text from outside used as an expression: DataTable.Compute, DataView.RowFilter, dynamic LINQ, NCalc|Pass a second condition|A fixed expression with parameters|
WEB-01|CWE-79|run|T|Text from outside goes into the page without encoding: Html.Raw, Response.Write, MarkupString|Pass <b>x</b>|Razor encodes by itself; else HtmlEncoder|CA3002
WEB-02|CWE-601|run|T|Redirect to an address from outside|Pass https://example.org|LocalRedirect, or Url.IsLocalUrl|CA3007
WEB-03|CWE-918|run|T|Server opens an address from outside|Pass the address of a test server on this machine|A fixed list of hosts|
WEB-04|CWE-352|expose|T|Function that changes something takes a request without a check that it comes from the own page|Send it from another page|ValidateAntiForgeryToken, or AutoValidate for all|CA3147
WEB-05|CWE-650|expose|T|GET request changes something|Open the address twice|POST, PUT or DELETE|CA5395
WEB-06|CWE-942|expose|I|Every website may send requests with the login of the user (CORS)|Inspection. Read the policy|Named origins|
WEB-07|CWE-614|expose|I|Cookie without Secure, HttpOnly or SameSite|Inspection. Read the options|Set all three|CA5382
WEB-08|CWE-915|expose|T|Request is bound straight to a class of the database; fields can be set that are not on the page|Send IsAdmin=true|A class for the request|
WEB-09|CWE-209|expose|T|Error text or stack trace is sent to the browser|Make it fail and read the answer|A short text with a number, the rest in the log|CA3004
WEB-10|CWE-400|expose|T|Request size limit is turned off or very high|Send a large body|A limit that fits|
WEB-11|CWE-20|expose|T|Request is used without looking at ModelState or checking its values|Leave fields out|[ApiController], or ModelState.IsValid|
WEB-12|CWE-548|expose|I|Folder listing, or static files from a folder with settings or data|Inspection. Read the setting|Only wwwroot|
WEB-13|CWE-644|expose|T|Host header is used to build links, such as for a new password|Send another Host|A fixed address from the settings|
WEB-14|CWE-117|expose|T|X-Forwarded-For or another header that anybody can send is used for a decision|Send the header|ForwardedHeaders with known proxies|
WEB-15|CWE-497|expose|I|Swagger, health details, trace or a debug page is open on the running system|Inspection. Read the start code|Only in development|
WFM-01|CWE-502|run|I|machineKey written into web.config; who knows it can run code through ViewState|Inspection. Compare with other installations|AutoGenerate, IsolateApps, or one secret key for each installation|
WFM-02|CWE-642|run|I|ViewState without a signature: enableViewStateMac false, or validation set to nothing|Inspection. Read the setting|Remove the setting|
WFM-03|CWE-352|expose|I|ViewStateUserKey is not set on a Web Forms page that changes something|Inspection. Read Page_Init|ViewStateUserKey = Session.SessionID|CA5368
WFM-04|CWE-79|expose|I|Request validation is turned off|Inspection. Read the page or web.config|Leave it on, and encode every output|CA5363
WFM-05|CWE-11|expose|I|debug="true" on the running system|Inspection. Read web.config|debug="false"|
WFM-06|CWE-12|expose|I|customErrors off, or no error page; the browser shows source and paths|Inspection. Read web.config|RemoteOnly or On|
WFM-07|CWE-215|expose|I|Trace, elmah or another debug page is open to others|Inspection. Read web.config|localOnly, or a login|
WFM-08|CWE-614|expose|I|Cookies without httpOnlyCookies or requireSSL, or session number in the address|Inspection. Read web.config|httpOnlyCookies and requireSSL true, cookieless UseCookies|
WFM-09|CWE-256|expose|I|Password in clear in web.config or app.config: credentials, connection, impersonation|Inspection. Read the file|Protected section, managed account or a secret store|
WFM-10|CWE-306|expose|I|Everybody is allowed: allow users="*" before deny, or no authorization at all for an admin folder|Inspection. Read the rules in their order|deny users="?" first|
WFM-11|CWE-319|expose|I|Forms login or Basic login without TLS|Inspection. Read the setting|requireSSL="true"|
WFM-12|CWE-650|expose|I|WebDAV, PUT or DELETE open, or handlers for every file type|Inspection. Read the handlers|Only what is needed|
WFM-13|CWE-1104|expose|I|targetFramework, compatibility or requestValidationMode set to an old behavior|Inspection. Read web.config|The current version, after a test|
ACC-01|CWE-862|expose|T|Function that changes or shows something important has no Authorize|Call it without a login|[Authorize] with a role or policy, and a rule for all as the base|
ACC-02|CWE-798|expose|I|User name or password compared with a fixed text|Inspection. Read the line|Accounts with their own hashed passwords|
ACC-03|CWE-602|expose|T|Right is checked only by hiding a button or in the program of the client|Call the function directly|Check it on the server|
ACC-04|CWE-384|expose|T|Session number stays the same after the login|Compare it before and after|New session at the login|
ACC-05|CWE-613|expose|I|Session or token that never ends, or lives very long|Inspection. Read the time|Hours, and a way to end it|
ACC-06|CWE-307|expose|T|No limit for wrong passwords|Try 20 wrong ones|lockoutOnFailure: true|
ACC-07|CWE-347|run|T|Token (JWT) read without checking its signature, issuer, audience or end|Change the content|ValidateToken with all checks on|CA5404
ACC-08|CWE-290|expose|T|Decision by IP address, computer name or user name from the client|Send another name|A real login|
ACC-09|CWE-863|expose|T|[AllowAnonymous] on a class or function that also has Authorize, so nobody is checked|Call it without a login|Remove it, or move the open function|
ACC-10|CWE-521|expose|I|Password rules weaker than the default|Inspection. Read the options|At least 12 characters, and a list of known passwords|
ACC-11|CWE-269|expose|T|Role or right is taken from the request, a cookie or a hidden field|Send another role|From the account on the server|
ACC-12|CWE-208|expose|T|Password, key or signature compared with == or SequenceEqual; the time tells how much is right|Measure many tries|CryptographicOperations.FixedTimeEquals|
ACC-13|CWE-250|expose|T|Impersonation is not ended when something throws; the next step runs as the other user|Throw inside, then ask for the user name|using, or RunImpersonated|
ACC-14|CWE-306|expose|T|Shared operator login, or automatic login, for functions that change the plant|Read who the record names|A named person for each change|
FRM-01|CWE-489|expose|I|UseDeveloperExceptionPage also outside of development|Inspection. Read the start code|Only when IsDevelopment()|
FRM-02|CWE-696|expose|T|Order of the steps is wrong: UseAuthorization before UseAuthentication, or files before the login|Call a protected page|Routing, authentication, authorization, endpoints|
FRM-03|CWE-319|expose|I|No HTTPS redirect or HSTS, or Kestrel opened on all addresses without TLS|Inspection. Read the start code|UseHttpsRedirection, UseHsts|
FRM-04|CWE-862|expose|T|Minimal API or SignalR hub without RequireAuthorization, for functions that change something|Call it without a login|RequireAuthorization, or a fallback policy|
FRM-05|CWE-668|rely|T|Service for one request is held by one that lives forever; users share data|Two users at the same time|The same or a shorter life|
FRM-06|CWE-567|rely|T|Singleton service with fields that requests change|Two requests at the same time|No state, or a lock|
FRM-07|CWE-79|run|T|Blazor or Razor shows text from outside as MarkupString or Html.Raw, or gives it to JavaScript|Pass <b>x</b>|@text without Raw|
FRM-08|CWE-603|expose|I|Secret or decision in Blazor WebAssembly; the browser has the whole program|Inspection. Read what is sent to the browser|On the server|
FRM-09|CWE-770|expose|I|SignalR, gRPC or WebSocket without a limit for message size, or with the limit removed|Inspection. Read the options|A limit that fits|
FRM-10|CWE-209|expose|I|EnableDetailedErrors or IncludeErrorDetails on the running system|Inspection. Read the options|Only in development|
FRM-11|CWE-532|expose|I|EnableSensitiveDataLogging, or logging of whole requests|Inspection. Read the options|Off on the running system|
FRM-12|CWE-668|rely|T|HttpContext used after the end of the request, or in a background task|Read it after the answer was sent|Copy what is needed first|
NET-01|CWE-1327|expose|I|Server opened on all addresses|Inspection. Read the address|The address of the network it is for|
NET-02|CWE-319|expose|I|Clear-text protocol for logins, commands or files: HTTP, FTP, Telnet, SMTP without TLS|Inspection. Read the address|TLS|
NET-03|CWE-400|rely|T|Network call without a time limit|Use a server that never answers|ReceiveTimeout, or a CancellationToken|
NET-04|CWE-252|rely|T|Result of Receive or Read is ignored, or one read is taken as one message|Send the message in two parts|Read until the message is complete|CA2022
NET-05|CWE-306|expose|T|Own server takes commands without a login|Connect with a plain client|TLS with client certificates, or a login|
NET-06|CWE-732|expose|T|Named pipe opened to everybody, or without PipeOptions.CurrentUserOnly|Connect as another user|PipeSecurity for the accounts that need it|
NET-07|CWE-400|rely|T|Server handles one client at a time, or ends when one client makes an error|Connect and send nothing|One task for each client, with a limit and a catch|
NET-08|CWE-350|expose|T|Decision by a name from DNS or GetHostEntry|Use an own hosts file|A certificate|
TLS-01|CWE-295|expose|T|Every certificate is accepted|Use a self-signed one|Remove it, or compare with one known certificate|CA5359
TLS-02|CWE-327|expose|I|Old TLS versions fixed in the code or allowed again|Inspection. Read the line|None, so that the system chooses|CA5397
TLS-03|CWE-295|expose|T|Certificate chain is built, and its result or errors are ignored|Use one that has ended|Check the result|
TLS-04|CWE-299|expose|I|Check for revoked certificates is off|Inspection. Read the line|Online, with a decision for the case that the server is not there|CA5399
TLS-05|CWE-295|expose|T|Certificate compared by subject or name instead of its thumbprint or key|Make another one with the same name|Compare the SHA-256 thumbprint, or the chain|
TLS-06|CWE-296|expose|I|Program adds a root certificate to the computer|Inspection. Read the line|An administrator does it, with a record|CA5380
TLS-07|CWE-322|expose|T|SSH or SFTP host key is not checked|Use another host key|Compare with the known key|
CRY-01|CWE-327|expose|I|Broken cipher: DES, 3DES, RC2, RC4|Inspection. Read the line|AES-GCM|CA5351
CRY-02|CWE-328|expose|I|MD5 or SHA-1 for signatures, passwords or proof that a file is unchanged|Inspection. Read what it is for|SHA-256 or higher|CA5350
CRY-03|CWE-327|expose|T|ECB mode; equal blocks stay visible|Encrypt two equal blocks|AES-GCM|CA5358
CRY-04|CWE-321|expose|I|Key is written in the code|Inspection. Read the line|Key store, DPAPI, or a secret from outside|CA5390
CRY-05|CWE-329|expose|T|Start value (IV or nonce) is fixed or used twice|Encrypt the same text twice|New random one for each message|CA5401
CRY-06|CWE-338|expose|I|Random for passwords, tokens, keys or session numbers|Inspection. Read what it is for|RandomNumberGenerator|CA5394
CRY-07|CWE-916|expose|I|Password stored with a fast hash|Inspection. Read the line|PasswordHasher, or Rfc2898DeriveBytes with 600,000 rounds and SHA-256|
CRY-08|CWE-916|expose|I|Too few rounds, SHA-1 or a fixed salt for a key from a password|Inspection. Read the numbers|600,000 rounds, SHA-256, 16 random bytes|CA5387
CRY-09|CWE-326|expose|I|RSA key under 2048 bits|Inspection. Read the number|3072, or an elliptic curve|CA5385
CRY-10|CWE-780|expose|I|RSA with PKCS#1 v1.5 padding for encryption|Inspection. Read the line|OaepSHA256|
CRY-11|CWE-353|expose|T|Encrypted with CBC and without proof that nothing was changed|Change one byte|AES-GCM, or HMAC over all|
CRY-12|CWE-347|expose|T|Result of VerifyData, VerifyHash or CheckSignature is ignored|Change one byte|Stop when it is false|
CRY-13|CWE-327|expose|I|Own cipher, XOR or Base64 used as protection|Inspection. Read the line|AES-GCM|
CRY-14|CWE-312|expose|I|DPAPI with LocalMachine and no entropy; every program on the computer can read it|Inspection. Read the line|CurrentUser of a service account, or entropy|
CRY-15|CWE-335|expose|T|Random made with a fixed start value, or several at the same moment, for something that must differ|Run it twice|RandomNumberGenerator, or Random.Shared|
SEC-01|CWE-798|expose|I|Password, key or token in the code|Inspection. Read the line, and change the secret|Secret store, or a setting outside of the program|
SEC-02|CWE-256|expose|I|Password or key in clear in a settings file|Inspection. Read the file, and change the secret|Secret store, or a protected section|
SEC-03|CWE-522|expose|T|Password in an address, on a command line or in a cookie|Look at the address or the list of processes|A header or the body, with TLS|
SEC-04|CWE-316|expose|I|Password kept as text in a field for as long as the program runs|Inspection. Read the class|Only as long as it is needed, or a token|
SEC-05|CWE-257|expose|I|Password can be turned back into clear text, with a key that lies beside it|Inspection. Read where the key is|Hash it, or a key store|
LOG-01|CWE-532|expose|T|Password, token or key is written to the log|Run it and search the log|Leave it out|
LOG-02|CWE-209|expose|T|Whole exception shown to the user|Make it fail and read the text|A short text with a number|CA3004
LOG-03|CWE-489|expose|I|Debug code, test login or a back way that is still there|Inspection. Read the line|Remove it|
LOG-04|CWE-778|expose|I|Login, change of a right or command to the plant leaves no record|Inspection. Read the function|Who, what, when and from where|
LOG-05|CWE-1295|expose|I|Debug.Assert carries out work or protects something; it is gone in a release build|Inspection. Read the line|if and throw|
LOG-06|CWE-117|rely|I|Log text built with $ or + instead of a template; it costs time and cannot be searched|Inspection. Read the line|LogInformation("... {Tag}", tag)|CA2254
GUI-01|CWE-833|rely|T|Slow work on the thread of the screen; the screen stands still|Use a device that does not answer, and watch the screen|async, or a background task|
GUI-02|CWE-662|rely|T|Screen changed from another thread|Run it from a timer|Invoke, Dispatcher, or await|
GUI-03|CWE-833|rely|T|Invoke waits for the screen while the screen waits for this thread|Close the window during the work|BeginInvoke, or await|
GUI-04|CWE-754|rely|T|Value on the screen stays when the connection is lost; the operator sees an old one|Cut the connection and look at the screen|Mark it as old, with its time|
GUI-05|CWE-837|rely|T|Button can be pressed twice, and the command goes out twice|Press it twice quickly|Disable it until the answer is there|
GUI-06|CWE-359|expose|I|Password box shows its text, or allows it to be copied|Inspection. Read the settings of the box|PasswordBox, or UseSystemPasswordChar|
GUI-07|CWE-356|rely|T|Command that moves or stops equipment goes out without asking|Press it once|A question that names the equipment and the effect|
GUI-08|CWE-248|rely|T|No handler for errors that nobody caught, or one that hides them|Make a button fail|ThreadException and UnhandledException, with a record and a clear message|
GUI-09|CWE-470|run|T|WebBrowser or WebView2 opens pages from outside with access to the program|Open a test page that calls into the program|No host objects for pages from outside|
GUI-10|CWE-451|rely|I|State shown only by color|Inspection. Look at the screen|Color with text or a shape|
WIN-01|CWE-428|run|I|Path of a service or program with spaces and without quotes|Inspection. Read the path|Quotes around the path|
WIN-02|CWE-250|expose|I|Service runs as LocalSystem, or the manifest asks for an administrator|Inspection. Read the installer or manifest|A virtual or managed service account|
WIN-03|CWE-732|expose|I|Service, folder or registry key can be changed by every user|Inspection. Read the rights|Only administrators|
WIN-04|CWE-494|run|T|Update is downloaded and started without checking its signature|Offer a harmless other file|Check the signature with an own key before the start|
WIN-05|CWE-494|run|I|ClickOnce without a real certificate, from http, or with full trust|Inspection. Read the manifest|https, and a certificate of the maker|
WIN-06|CWE-20|expose|T|Registry value of the user decides something that needs higher rights|Change it as a normal user|HKLM, with rights for administrators only|
WIN-07|CWE-248|rely|T|OnStart does the work itself; Windows ends the service after 30 seconds|Make the first connection slow|Start a task, and return|
WIN-08|CWE-404|rely|T|OnStop does not stop the work; outputs and connections are left as they are|Stop the service during the work|Cancel, wait, bring outputs into a known state|
WIN-09|CWE-668|expose|T|Protocol handler, window message or shared memory takes commands from every program|Send one from another program|Check who sends, or ask the user|
SCD-01|CWE-862|expose|T|Write to a tag or point without checking the right of the person|Write as an operator without the right|Check on the server for each point|
SCD-02|CWE-20|rely|T|Setpoint, recipe or limit from outside is written without a check of range, unit and state|Pass a value above the range|Check range, rate and state first|
SCD-03|CWE-754|rely|T|Value is used without looking at its quality or time|Give a value with bad quality|Check quality and age first|
SCD-04|CWE-778|expose|I|Change to the plant leaves no record of who, what, old and new value|Inspection. Read the function|A record for each change|
SCD-05|CWE-400|rely|T|Alarms are dropped, held back or lost when the queue or connection is full|Send 10,000 alarms|A limit with a report, and store them until they are sent|
SCD-06|CWE-693|expose|I|Alarm is switched off, hidden or acknowledged by the program|Inspection. Read the function|Only a person, with a reason and an end time|
SCD-07|CWE-682|rely|T|Values stored with local time or without a zone; the hour of the change is there twice|Store values in the night of the change|UTC|
SCD-08|CWE-749|expose|I|TIA Openness, FactoryTalk or another engineering interface loads or changes a controller without a person who confirms|Inspection. Read the function|A named person confirms, on a copy first|
SCD-09|CWE-94|run|T|Script of a screen, NetLogic or macro is taken from a place that operators can write|Put a harmless script there|Only from the project, with rights for engineers|
SCD-10|CWE-672|rely|T|Command is stored while the connection is down and sent later|Cut the connection, press start, connect again|Drop old commands, and tell the operator|
PRT-01|CWE-306|expose|I|OPC UA with SecurityMode None, policy None or anonymous login|Inspection. Read the endpoint|SignAndEncrypt, with certificates and named users|
PRT-02|CWE-295|expose|T|OPC UA accepts every certificate|Use a certificate that nobody knows|A trust list, filled by a person|
PRT-03|CWE-327|expose|I|Old OPC UA policy: Basic128Rsa15 or Basic256|Inspection. Read the policy|Basic256Sha256 or newer|
PRT-04|CWE-754|rely|T|Status code of an OPC UA or OPC Classic value or write is ignored|Write to a node that refuses|Check StatusCode of each result|
PRT-05|CWE-306|expose|I|Protocol without a login writes to a controller: S7, Modbus, ADS, EtherNet/IP, FINS, MC|Inspection. Read the function and the network|Separate network, firewall that lets only this computer write, and a password in the controller|
PRT-06|CWE-682|rely|T|Register, byte or bit address is off by one, or word order is mixed up|Read a known value|Test each address with a known value|
PRT-07|CWE-319|expose|I|MQTT without TLS, or without a login|Inspection. Read the options|WithTls, and an account for each device|
PRT-08|CWE-668|expose|I|MQTT subscribed to # or taking commands from any topic|Inspection. Read the topic|The exact topics|
PRT-09|CWE-20|rely|T|Message from a device or broker is used without a check of length, type and range|Send a short message and a wrong one|Check all three before use|
PRT-10|CWE-252|rely|T|Error code of a protocol library is ignored (Sharp7, libplctag, FOCAS); the old value is used|Cut the connection and read|Check the code after each call|
PRT-11|CWE-400|rely|T|Reconnects at once and without end|Turn the device off and count the tries|Longer and longer waits, with a limit and a report|
PRT-12|CWE-662|rely|T|One connection to a controller used by several threads|Read from four threads|One lock or queue for each connection|
PRT-13|CWE-284|expose|I|OPC Classic (DCOM) used from another computer|Inspection. Read the address|OPC UA, or a gateway on the same computer|
PRT-14|CWE-798|expose|I|Default community or login of a device: SNMP public or private, or the login from the manual|Inspection. Read the line, and change the login|SNMPv3, and an own login|
SAF-01|CWE-1384|rely|I|Program writes to a safety controller, a bypass, a force or a safety limit|Inspection. A person with responsibility for functional safety looks at it|Read only. Changes go through the safety system and its procedure|
SAF-02|CWE-693|rely|T|Interlock, permissive or emergency stop is made in this program|Stop the program and look at the equipment|In the controller or safety system, never in .NET on a PC|
SAF-03|CWE-754|rely|T|Output keeps its last value when the program stops, throws or loses the connection|Stop the program during a run|Safe state in the controller, with a watchdog|
SAF-04|CWE-754|rely|T|Heartbeat or watchdog is written by a timer that also runs when the real work stands still|Stop the work, and look at the heartbeat|Write it from the work itself|
SAF-05|CWE-665|rely|T|Output is written at the start, before the real state was read|Start the program while the plant runs|Read first, then take over|
SAF-06|CWE-691|rely|T|Several commands that belong together are sent without looking whether each one worked|Let the second one fail|Check each step, and a way back|
SAF-07|CWE-1339|rely|T|Limit compared without a tolerance or with the wrong sign, so that it switches at the wrong place|Test just below, at, and just above the limit|Compare as in the specification, with hysteresis|
SAF-08|CWE-1384|rely|I|Garbage collection, async or a PC timer decides about time for control|Inspection. Read what depends on the time|In the controller|
SAF-09|CWE-682|rely|T|Two units mixed: bar and psi, Celsius and Fahrenheit, seconds and milliseconds|Pass a known value and compare|One unit inside, turned at the border, with the unit in the name|
SAF-10|CWE-1384|rely|I|Simulation, test mode or override can be switched on in the running system, and nothing shows it|Inspection. Read the switch|Only with a key, on the screen, with an end time|
SAF-11|CWE-223|rely|T|Command is reported as done before the equipment answered|Let the equipment not move|Wait for the feedback, with a time limit|
SAF-12|CWE-1384|rely|I|Text, number or decision of an AI model goes to the plant without a person or a fixed limit in between|Inspection. Follow the value|Fixed limits in the controller, and a person who confirms|
EMB-01|CWE-401|rely|T|Memory is requested in the cycle of a small device or a controller|Run it for an hour and watch the cycle time|Request it once at the start|
EMB-02|CWE-1384|rely|I|C# function in a controller (PLCnext eCLR) waits, opens files or uses the network in the cycle|Inspection. Read the function|In a separate task|
EMB-03|CWE-835|rely|T|Endless loop without a pause or watchdog on a small device|Measure the load|Thread.Sleep, or an event|
EMB-04|CWE-284|expose|I|Pin, relay or bus written directly without a known state for start and end|Inspection. Read start and end|Safe level first, and on Dispose|
EMB-05|CWE-319|expose|I|Wi-Fi password, key or certificate in the code of a device|Inspection. Read the line|Protected storage of the device|
EMB-06|CWE-1277|expose|I|Compact Framework or Micro Framework, which get no fixes|Inspection. Read the project file|A plan for the change, and a separate network until then|
PKG-01|CWE-1395|expose|I|Package with a known weakness|Inspection. Read the advisory|The fixed version|NU1901
PKG-02|CWE-506|run|I|Package known to be malicious|Inspection. Do not start the program, tell the security team|Remove it, and check every computer that had it|
PKG-03|CWE-1357|expose|I|Package name close to a known one, or one that nobody knows, for a plant protocol|Inspection. Compare name and maker|The right package|
PKG-04|CWE-829|expose|I|Version is not fixed: *, or a range without an upper end|Inspection. Read the project file|A fixed version, and packages.lock.json|
PKG-05|CWE-427|run|I|Several package sources without a rule which package comes from where|Inspection. Read nuget.config|packageSourceMapping, and clear|
PKG-06|CWE-319|run|I|Package source without TLS|Inspection. Read nuget.config|https|
PKG-07|CWE-256|expose|I|Password for a package source in clear|Inspection. Read nuget.config, and change it|A credential provider|
PKG-08|CWE-494|expose|I|No lock file, or the build does not insist on it|Inspection. Read the project|RestorePackagesWithLockFile, and --locked-mode|
PKG-09|CWE-1104|expose|I|Package that gets no fixes any more|Inspection. Read its page|One that is cared for|
PKG-10|CWE-1395|expose|I|Warnings about weak packages are turned off (NuGetAudit, NoWarn NU1901 to NU1904)|Inspection. Read the project file|Turn them on|
BLD-01|CWE-1127|rely|I|Warnings are turned off for the whole project, or for errors that matter|Inspection. Read NoWarn and the pragma lines|Only for one line, with a reason|
BLD-02|CWE-1007|rely|I|Null checks of the compiler, or the .NET analyzers, are turned off|Inspection. Read the project file|Nullable enable, EnableNETAnalyzers true|
BLD-03|CWE-78|run|I|Build runs a command or script from outside, or downloads and starts something|Inspection. Read the targets|Fixed tools with a checked hash|
BLD-04|CWE-489|expose|I|Release build with DEBUG, or a published debug build|Inspection. Read the project file|Release without DEBUG|
BLD-05|CWE-347|expose|I|No signature on the assemblies or the installer|Inspection. Look at the files|Sign them with a certificate|
BLD-06|CWE-321|expose|I|Key file (.snk or .pfx) lies beside the source|Inspection. Read the folder, and make a new key|In a key store|
BLD-07|CWE-250|expose|I|Container runs as root, or on an image without fixes|Inspection. Read the Dockerfile|USER app, and a supported image|
BLD-08|CWE-1104|expose|I|Project is built for a .NET version without support|Inspection. Read TargetFramework|A supported version, after a test|NETSDK1138
BLD-09|CWE-1395|rely|I|Program carries its own copy of the runtime (self-contained), and nobody updates it|Inspection. Read the publish settings|A build after every monthly update|
BLD-10|CWE-494|rely|I|Assembly taken from a folder (HintPath) without a source and version|Inspection. Read the reference|A package, or a list with version and hash|
ASM-01|CWE-1104|expose|I|Compiled file for a .NET version without support|Inspection. Read the list|A supported version, after a test|
ASM-02|CWE-489|expose|I|Compiled as a debug build|Inspection. Read the list|Release build|
ASM-03|CWE-347|expose|I|Compiled file without a strong name and without a signature|Inspection. Read the list|Sign it|
ASM-04|CWE-502|expose|I|Compiled file uses BinaryFormatter, Remoting or another dangerous part|Inspection. Ask the maker, or look for the place with a decompiler where the license allows it|Another version|
ASM-05|CWE-1395|expose|I|Compiled file is a library version with a known weakness|Inspection. Read the advisory|The fixed version|
ASM-06|CWE-693|expose|I|Protection of Windows is missing in the file: ASLR, DEP or control flow guard for mixed code|Inspection. Read the list|Build again with current settings|
ASM-07|CWE-1007|rely|I|Mixed, obfuscated or damaged file that cannot be read by the skill|Inspection. Ask the maker|Source, or a list of components|
ASM-08|CWE-668|expose|I|Debug symbols (.pdb) or documentation files lie beside the program on the running system|Inspection. Read the folder|Keep them in the archive|
RUN-01|CWE-1104|expose|I|Runtime setting brings back an old, unsafe behavior: AppContext switches, legacy flags|Inspection. Read runtimeconfig.json or app.config|Remove it, after a test|
RUN-02|CWE-250|expose|I|Trust or code access setting that .NET no longer checks, or loadFromRemoteSources|Inspection. Read the setting|Rights of the operating system|
RUN-03|CWE-489|expose|I|ASPNETCORE_ENVIRONMENT=Development, or diagnostics ports open, on the running system|Inspection. Read the start|Production|
RUN-04|CWE-1104|rely|I|rollForward or a missing exact version lets another runtime start than the one that was tested|Inspection. Read the setting|A decision, written down|
RUN-05|CWE-755|rely|I|legacyUnhandledExceptionPolicy or a similar setting hides errors in threads|Inspection. Read app.config|Remove it|
RUN-06|CWE-250|expose|I|AllowedHosts is *, or the log level is Debug on the running system|Inspection. Read appsettings.json|Named hosts, Information|
OLD-01|CWE-477|expose|I|Function that .NET marks as obsolete for a security reason|Inspection. Read the line|The one named in the message|SYSLIB0003
OLD-02|CWE-477|rely|I|Function that is gone or throws on current .NET: AppDomain.CreateDomain, Thread.Abort, Remoting, CodeDom compile|Inspection. Read the line|See the page on old versions|SYSLIB0024
OLD-03|CWE-477|rely|I|Old classes with a better one: WebClient, HttpWebRequest, ArrayList, Hashtable, System.Data.SqlClient|Inspection. Read the line|HttpClient, List, Dictionary, Microsoft.Data.SqlClient|SYSLIB0014
OLD-04|CWE-1104|expose|I|Old framework: Web Forms, WCF server, Silverlight, Windows Phone, Workflow, Remoting, .NET Compact|Inspection. Read the project|A plan for the change|
OLD-05|CWE-477|expose|I|Code Access Security, PrincipalPermission or AllowPartiallyTrustedCallers as protection; current .NET ignores it|Inspection. Read the line|A check in the code, and rights of the system|SYSLIB0003
OLD-06|CWE-1104|expose|I|Library without support: Enterprise Library, log4net 1, EF 4 and 5, IdentityServer3 and 4, Newtonsoft before 13|Inspection. Read the version|A supported one|
OLD-07|CWE-1104|rely|I|Project format, tool or package list of an old time (packages.config, .NET Core tools of old versions)|Inspection. Read the file|SDK project with PackageReference|
OLD-08|CWE-477|rely|I|Language or library trick for old versions that breaks on new ones: Encoding.Default, UTF-7, string hash codes that are stored|Inspection. Read the line|A fixed character set, an own hash|SYSLIB0001
QLT-01|CWE-1121|rely|I|Function with too many ways through it|Inspection. Count the branches|Split it|CA1502
QLT-02|CWE-1080|rely|I|File, class or function is very long|Inspection. Count the lines|Split it|
QLT-03|CWE-561|rely|I|Code that never runs|Inspection. Read the line|Remove it|CS0162
QLT-04|CWE-563|rely|I|Value is set and never used|Inspection. Read the line|Remove it, or use it|CS0219
QLT-05|CWE-1041|rely|I|The same code in several places|Inspection. Compare the places|One function|
QLT-06|CWE-1071|rely|I|Empty block|Inspection. Read the line|Remove it, or say why it is empty|
QLT-07|CWE-546|rely|I|TODO, FIXME or HACK about security, safety or data in released code|Inspection. Read the note|Do it, or make an entry in the list of open points|
QLT-08|CWE-1064|rely|I|Function with too many parameters|Inspection. Count them|A class for what belongs together|
QLT-09|CWE-571|rely|T|Condition is always true or always false|Run both cases|Correct it, or remove it|
QLT-10|CWE-481|rely|T|= where == was meant|Run both cases|==|
QLT-11|CWE-483|rely|T|Line looks as if it belonged to the if or loop above, and does not|Run it with a false condition|Curly brackets|
QLT-12|CWE-835|rely|T|Loop without an end|Run it with a time limit|A condition that ends it|
QLT-13|CWE-674|rely|T|Function that calls itself without an end|Run it|A condition that ends it|
QLT-14|CWE-1164|rely|T|Both branches do the same, or the same condition is asked twice|Run both cases|Correct the second one|
QLT-15|CWE-1106|rely|I|Number without a name that decides about a limit, time or address of the plant|Inspection. Read the line|A named constant with its unit|
ANA-01|CWE-710|rely|I|Finding of another analyzer|See its rule|See its rule|
"""
RULES, KIND, PROOF, REPAIR, NEAREST, INSPECTION = {}, {}, {}, {}, {}, set()
for _row in TABLE.strip().split("\n"):
    _p = [x.replace("\0", "|") for x in _row.replace("\\|", "\0").split("|")]
    if len(_p) != 8:
        raise ValueError(f"row with {len(_p)} parts: {_row[:80]}")
    _rid = "CS-" + _p[0]
    if _rid in RULES:
        raise ValueError(f"{_rid} twice")
    RULES[_rid] = (_p[1], _p[4])
    KIND[_rid], PROOF[_rid], REPAIR[_rid] = _p[2], _p[5], _p[6]
    if _p[7]:
        NEAREST[_rid] = _p[7]
    if _p[3] == "I":
        INSPECTION.add(_rid)


def standards():
    out = ["# Checks and the .NET analyzers", "", "Which rule of the .NET analyzers (`CA`), the package tools (`NU`), the runtime (`SYSLIB`) or the compiler (`CS`) covers the same topic as each check. Use it to plan a review, to turn on the matching rule in a build, or to explain a finding to a team that works with them.", "",
           "It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule, and the rule finds cases that the check does not.", "",
           "| Check | Defect | Nearest rule |", "|---|---|---|"]
    out += [f"| {k} | {RULES[k][1].replace('|', '&#124;').replace('<', '&lt;')} | {v} |" for k, v in NEAREST.items()]
    rest = [r for r in RULES if r not in NEAREST]
    out += ["", f"{len(NEAREST)} of {len(RULES)} checks have a close match. The others are about plants, protocols, screens, settings, compiled files or age, or about mistakes that no rule of these tools covers: {', '.join(rest)}.", "",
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
