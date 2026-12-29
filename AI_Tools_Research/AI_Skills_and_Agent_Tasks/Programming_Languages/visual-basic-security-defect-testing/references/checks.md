# Checks

The 401 checks the tools make by themselves. For each one: what is wrong, what to observe in a test, and in which direction to repair it. "Inspection" means the line, the build, the setting or the compiled file settles the question and no test is needed.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.

## Values, Variant and objects that are not there

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-VAL-01 | Module without Option Explicit; a mistyped name becomes a new, empty variable (CWE-457) | Inspection. Read the first lines | Option Explicit, and declare every variable |
| VB-VAL-02 | Name that is declared nowhere; it is Empty, counts as 0 and as "" (CWE-457) | Run the line and print the name | Declare it, or correct the spelling |
| VB-VAL-03 | Object variable is used while it is Nothing on this path (error 91) (CWE-476) | Take the path | Set it first, or check it |
| VB-VAL-04 | Result that can be Nothing is used without a check: Find, SelectSingleNode, TryCast and similar (CWE-690) | Search for something that is not there | Check with Is Nothing before the first use |
| VB-VAL-05 | Check for Nothing and use of the object joined with And; both sides always run before .NET, and with And in .NET (CWE-476) | Pass Nothing | Two nested If, or AndAlso in .NET |
| VB-VAL-06 | Null from a database or registry stored in a String, number or date (error 94, or a crash with DBNull) (CWE-476) | Read a row where the field is empty | Check IsNull or IsDBNull, or give a default |
| VB-VAL-07 | Compared with = Null or &lt;> Null; the answer is always Null and never True (CWE-697) | Run both cases | IsNull(x) |
| VB-VAL-08 | Object assigned without Set; the default value is copied, or error 91 or 450 comes (CWE-480) | Run the line and look at TypeName | Set x = ... |
| VB-VAL-09 | Set used for a value that is no object (error 424) (CWE-480) | Run the line | Leave Set out |
| VB-VAL-10 | Function has a path that never sets its result; the caller gets 0, "" or Nothing (CWE-908) | Take that path | Set the result on every path |
| VB-VAL-11 | As on the last name only: Dim a, b As Long makes a a Variant (CWE-704) | Inspection. Read the line | A type for each name |
| VB-VAL-12 | Text compared with a number; "10" is smaller than "9" as text, and Variants compare by their type (CWE-697) | Compare "10" with "9" and with 9 | Convert both sides first |
| VB-VAL-13 | + joins texts or adds, depending on what is inside; Null makes everything Null (CWE-704) | Pass "1" and 2, and Null | & for texts, CDbl or CLng for numbers |
| VB-VAL-14 | Not on a number gives a number that is still True: Not 1 is -2 (CWE-480) | Pass 1 and 2 | x = 0, or CBool first |
| VB-VAL-15 | True compared with 1, or a truth value from another system compared with True; True is -1 here (CWE-697) | Pass 1 and -1 | &lt;> 0, or CBool |
| VB-VAL-16 | IsMissing on an Optional with a type; it is always False (CWE-665) | Leave the argument out | A default value, or Optional as Variant |
| VB-VAL-17 | Argument passed ByRef without saying so, and the procedure changes it; the variable of the caller changes too (CWE-628) | Call it twice with the same variable | ByVal, or a result |
| VB-VAL-18 | a = b = c or a &lt; b &lt; c does not compare three values (CWE-783) | Run the cases at the border | a = b And b = c |
| VB-VAL-19 | Date or number changed by hidden conversion between text and value (CWE-704) | Run it with another regional setting | Convert on purpose, with a fixed format |
| VB-VAL-20 | IIf or Choose runs all its parts, also the one that must not run, such as a division by zero (CWE-480) | Pass the value that the condition protects against | If ... Then ... Else, or If() in .NET |
| VB-VAL-21 | Value kept from an earlier call: Static or module variable is not reset, or Dim in a loop is taken for a reset (CWE-665) | Call it twice | Set it at the start |
| VB-VAL-22 | Select Case without Case Else for a value from a device, a user or a file (CWE-484) | Pass a value that is not in the list | Case Else with a safe answer |
| VB-VAL-23 | Objects compared with = instead of Is; the default values are compared, or error 438 comes (CWE-595) | Compare two objects with the same value | Is |
| VB-VAL-24 | IsEmpty or IsNull asked about a variable that has a type; the answer is always False (CWE-697) | Pass "" and 0 | = "", or Len(x) = 0 |
| VB-VAL-25 | Brackets around the only argument of a call: Foo (x) hands over a copy, or the default value of an object (CWE-628) | Look at TypeName inside of the procedure | Foo x, or Call Foo(x) |

## Numbers

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-NUM-01 | Integer calculation goes above 32767 (error 6), also with constants such as 24 * 3600 (CWE-190) | Run it with real sizes | Long, or CLng on the first value |
| VB-NUM-02 | Row number, file size, counter or time in ms kept in an Integer; it ends at 32767 (CWE-190) | Use 40000 rows or more | Long |
| VB-NUM-03 | Division by a value that can be zero (error 11), or a result that is not a number in .NET (CWE-369) | Pass zero | Check it first, and say what the result is then |
| VB-NUM-04 | CInt, CLng and Round round halves to the even number: 2.5 becomes 2 (CWE-682) | Convert 0.5, 1.5 and 2.5 | Say how to round, such as Int(x + 0.5) |
| VB-NUM-05 | Decimal numbers compared with = or &lt;> (CWE-1077) | Compare 0.1 + 0.2 with 0.3 | Abs(a - b) &lt; tolerance |
| VB-NUM-06 | For with a decimal step; the number of rounds is not certain (CWE-682) | Count the rounds from 0 to 1 with 0.1 | Count with Long, and calculate the value |
| VB-NUM-07 | \ or Mod cuts decimal numbers to whole ones first (CWE-681) | 7.9 \ 2.6 and 5.5 Mod 2 | / with Int, or whole numbers |
| VB-NUM-08 | &H8000 to &HFFFF is a negative Integer: &HFFFF is -1, and And with a Long keeps the wrong bits (CWE-196) | Print &HFFFF | &HFFFF& |
| VB-NUM-09 | Text from outside turned into a number without a check (error 13) (CWE-20) | Pass text that is no number | IsNumeric or TryParse, then the range |
| VB-NUM-10 | Val stops at the first strange sign and knows only the point: Val("1,5") is 1, and bad text is 0 (CWE-20) | Pass "1,5", "" and "abc" | CDbl after IsNumeric, with a rule for the decimal sign |
| VB-NUM-11 | IsNumeric taken as proof: it accepts "1e5", "&H10", "$5" and "(3)" (CWE-20) | Pass these texts | Check the signs and the range too |
| VB-NUM-12 | Large value written to Byte or Integer without a check; error 6, or wrong bytes with RemoveIntegerChecks (CWE-190) | Pass 256 and 70000 | Check the range first |
| VB-NUM-13 | -2 ^ 2 is -4, and Not a = b means Not (a = b): order of operators differs from what the line suggests (CWE-783) | Run the line | Brackets |
| VB-NUM-14 | Currency, Single and Double mixed; digits get lost (CWE-682) | Add 0.01 many times | Currency or Decimal for money, Double for measured values |
| VB-NUM-15 | Rnd without Randomize; the same numbers come after each start (CWE-338) | Start it twice | Randomize, and a secure source for keys |
| VB-NUM-16 | Result of / stored in a whole number; it is rounded, not cut (CWE-681) | Use 5 / 2 and 7 / 2 | \ to cut, or say how to round |
| VB-NUM-17 | Loop variable used after the loop; it is one step too far when the loop ran to its end (CWE-682) | Search for something that is not there | A variable of its own for the result |
| VB-NUM-18 | For with a Byte to 255 or an Integer to 32767; Next goes one further (error 6) (CWE-190) | Run it to the end | Long |

## Time and dates

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-TIM-01 | Timer used for a waiting time; it goes back to 0 at midnight and the loop never ends (CWE-682) | Start it at 23:59:58 | Handle the step back, or GetTickCount with its overflow |
| VB-TIM-02 | Date read from text; day and month change places on another computer (CWE-1339) | Read 03/04/2026 with two regional settings | DateSerial, or yyyy-mm-dd |
| VB-TIM-03 | Date joined into SQL, a file name or a message in the format of this computer (CWE-1339) | Run it with another regional setting | Format(d, "yyyy-mm-dd hh:nn:ss") |
| VB-TIM-04 | Waiting loop without DoEvents or Sleep; the screen freezes and one processor is busy (CWE-835) | Run it and click | A timer event, or Application.OnTime |
| VB-TIM-05 | Now, Date and Time read separately; around midnight they do not belong together (CWE-682) | Run it at midnight | Read Now once |
| VB-TIM-06 | m and n mixed up in Format, or hh without AM/PM (CWE-1339) | Format 10:05 | n for minutes |
| VB-TIM-07 | DateDiff counts borders, not full units: 23:59 to 00:01 is one day (CWE-682) | Use two times around midnight | Count in seconds and divide |
| VB-TIM-08 | Local time used for order or length; it jumps with summer time and when the clock is set (CWE-682) | Set the clock back during the run | UTC, or a running counter |
| VB-TIM-09 | Year with two digits; 30 becomes 1930 and 29 becomes 2029 (CWE-1339) | Use 29 and 30 | Four digits |
| VB-TIM-10 | GetTickCount compared directly; it turns negative after 24.9 days and starts again after 49.7 (CWE-190) | Use values on both sides | Difference with overflow in mind, or GetTickCount64 |
| VB-TIM-11 | Sleep or Application.Wait in the code of a screen or macro; nothing else runs, alarms included (CWE-1322) | Click while it waits | A timer event |

## Text

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-TXT-01 | Number joined into SQL, a file or a command with the decimal sign of this computer (CWE-1339) | Run it with a decimal comma | Str, or ToString with InvariantCulture |
| VB-TXT-02 | Texts compared without regard to Option Compare; capital letters count here and not there (CWE-178) | Compare "Pump" with "PUMP" in both settings | StrComp with vbTextCompare or vbBinaryCompare |
| VB-TXT-03 | Like with text from outside as the pattern; * ? # and [ have a meaning (CWE-625) | Pass "*" | Replace the signs, or InStr |
| VB-TXT-04 | Mid, Left or Right with a length that can be negative or 0 (error 5) (CWE-126) | Pass a text without the separator | Check the result of InStr first |
| VB-TXT-05 | Asc, Chr or a file written with the character set of this computer; other letters become ? (CWE-176) | Use ä, Ω and 中 | AscW, ChrW, and UTF-8 |
| VB-TXT-06 | Fixed-length text or a buffer of an API used without cutting it at the end sign (CWE-193) | Compare it with the short text | Left$(s, n), or cut at Chr(0) |
| VB-TXT-07 | CSV line split with Split; a comma in quotes or a missing field moves all values (CWE-20) | Read "a,b" with a comma in quotes, and a short line | A real reader, and check the number of fields |
| VB-TXT-08 | Text built with & in a loop over many rows; the time grows with the square (CWE-407) | Run 1,000 and 50,000 rows | Join, or StringBuilder |
| VB-TXT-09 | RegExp with nested repeats on text from outside (CWE-1333) | Pass a long text that almost fits | A simpler pattern, and a limit on the length |

## Arrays and collections

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-COL-01 | Index from outside or calculated, without a check (error 9) (CWE-129) | Pass 0, -1 and a large number | Compare with LBound and UBound |
| VB-COL-02 | Loop starts or ends at a fixed number instead of LBound and UBound (CWE-193) | Run it with Option Base 1, and with Array and Split | LBound(a) To UBound(a) |
| VB-COL-03 | Dynamic array is used before ReDim, also with UBound (error 9) (CWE-824) | Take the path without ReDim | ReDim first, or a flag |
| VB-COL-04 | ReDim without Preserve in a loop; everything before is lost (CWE-665) | Look at the first element | ReDim Preserve, best in larger steps |
| VB-COL-05 | Items removed from a Collection, list or rows while the loop counts up; the next one is skipped (CWE-834) | Remove two that follow each other | Loop backwards |
| VB-COL-06 | Key of a Collection or Dictionary read or added without a check; error 5 or 457, or a new empty entry in a Dictionary (CWE-754) | Ask for a missing key, and add one twice | Exists, or handle the error |
| VB-COL-07 | Item of Split read without checking how many there are (CWE-129) | Pass a text without the separator | UBound first |
| VB-COL-08 | Last element left out, or one too many: To Count - 1 in a list from 1, or To Count in a list from 0 (CWE-193) | Use a list with one item | Know where the list starts |
| VB-COL-09 | Array size from outside without a limit (CWE-1284) | Pass 100 million | Check the size first |
| VB-COL-10 | Array or collection is changed while For Each runs over it (CWE-662) | Add an item inside the loop | Collect first, change after |

## Errors

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-ERR-01 | On Error Resume Next stays on for the rest of the procedure; every later error is lost (CWE-391) | Make a later line fail | On Error GoTo 0 right after the one line |
| VB-ERR-02 | Error is ignored: Err is never read after On Error Resume Next (CWE-390) | Make the line fail | Read Err.Number after each line that can fail |
| VB-ERR-03 | Handler that does nothing, or only Resume Next (CWE-390) | Make the line fail | Say what happened, and go to a safe state |
| VB-ERR-04 | Normal run falls into the error handler, because Exit Sub is missing before it (CWE-705) | Run it without an error | Exit Sub or Exit Function before the label |
| VB-ERR-05 | Resume tries the same line again without an end (CWE-835) | Make the line fail for good | Count the attempts |
| VB-ERR-06 | Error inside of the handler; it is not caught any more and ends the program (CWE-755) | Make the handler fail | Keep handlers simple, and clean up with care |
| VB-ERR-07 | File, network, device or database is used in an event procedure without any error handling; in a compiled program the error ends it (CWE-754) | Take the file or server away | A handler in each event procedure |
| VB-ERR-08 | If with a condition that fails under On Error Resume Next; the lines inside then run (CWE-393) | Make the condition fail | Work out the condition first, and check Err |
| VB-ERR-09 | Err checked after a call that resets it, or after On Error, which clears it (CWE-252) | Make the first line fail | Copy Err.Number at once |
| VB-ERR-10 | Err.Description, path or SQL text shown to every user or sent to a browser (CWE-209) | Inspection. Read the line | Short message for the user, details in the log |
| VB-ERR-11 | Settings are not put back after an error: EnableEvents, Calculation, Interactive, Cursor (CWE-460) | Make a line fail and look at the setting | Put them back in the exit part that every path takes |
| VB-ERR-12 | Catch without a type, or Catch ex As Exception, with nothing done (CWE-396) | Make it fail | Catch what you expect, report the rest |
| VB-ERR-13 | Err.Raise with a number that Windows or VBA uses, or without vbObjectError; callers take it for another error (CWE-248) | Raise it and read the number | vbObjectError + 512 + n |
| VB-ERR-14 | Return, Exit Sub or Throw loses the first error: Throw ex, or an error raised in Finally (CWE-584) | Read the stack trace | Throw without ex |
| VB-ERR-15 | End, or Stop left in released code; End stops everything at once, without closing files or outputs (CWE-705) | Inspection. Read the line | A clean way out; remove Stop |
| VB-ERR-16 | GoTo jumps into a loop, back over many lines, or GoSub without Return (CWE-691) | Inspection. Follow the jump | Loops and procedures |
| VB-ERR-17 | Error number checked for one value only; all others go on as success (CWE-1069) | Raise another number | Case Else that reports |
| VB-ERR-18 | Handler left with GoTo instead of Resume; the next error is not caught any more (CWE-755) | Make it fail twice | Resume label |

## COM objects

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-OBJ-01 | Excel, Word or another program started with CreateObject and never told to quit; it stays in memory (CWE-404) | Run it and look at the list of processes | Quit in the part that every path takes, then Set to Nothing |
| VB-OBJ-02 | Recordset, connection or COM object is not closed on every path (CWE-772) | Make a line fail and count the connections | Close in the exit part that every path takes |
| VB-OBJ-03 | Two objects hold each other; neither is ever freed before .NET (CWE-401) | Create and drop them 10,000 times | A method that cuts the link |
| VB-OBJ-04 | As New: the object comes back by itself, and Is Nothing is never True (CWE-665) | Set it to Nothing and check it | Dim, then Set ... = New |
| VB-OBJ-05 | Late binding: name of a member is checked only when it runs (error 438) (CWE-440) | Call the member | Early binding, or a test for each member |
| VB-OBJ-06 | Default member used without its name; changes of the object change the result (CWE-1188) | Print TypeName and the value | Write .Value or the name |
| VB-OBJ-07 | Two points in one COM line of .NET leave hidden references; Excel does not close (CWE-662) | Run it and look at the processes | One variable per object, and release each |
| VB-OBJ-08 | Object is used after Close, Quit or Set to Nothing (CWE-672) | Run the line | Order of the lines |

## Files, handles and memory

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-RES-01 | File opened with Open or OpenTextFile and not closed on every path (CWE-772) | Make a line fail and open it again | Close in the exit part that every path takes |
| VB-RES-02 | Fixed file number: Open ... As #1; it is taken when another part uses it (error 55) (CWE-694) | Call it while another file is open | FreeFile |
| VB-RES-03 | Close or Reset without a number closes the files of all other parts too (CWE-404) | Open two files and close one | Close with its number |
| VB-RES-04 | Collection, array or list box grows for as long as the program runs (CWE-400) | Run it for a day, or 100,000 rounds | An upper limit |
| VB-RES-05 | Forms or controls loaded again and again, or Unload without Set to Nothing (CWE-401) | Open and close it 1,000 times | Unload, then Set ... = Nothing |
| VB-RES-06 | Handle of Windows (GDI, file, registry, library) is not given back (CWE-404) | Count the handles in the task list | The matching Close, Delete or Release call on every path |
| VB-RES-07 | IDisposable of .NET without Using or Dispose (CWE-404) | Make it fail and count the handles | Using ... End Using |
| VB-RES-08 | Temporary file is left behind, or its name can be guessed (CWE-459) | Run it twice and look at the folder | Random name, and Kill in the exit part |
| VB-RES-09 | Record of a random file does not fit the Type: Len missing or wrong, or text without a fixed length (CWE-1284) | Write two records and read them back | Len = Len(record), and String * n |
| VB-RES-10 | Shared file is written without Lock, so two users mix their lines (CWE-667) | Write from two copies at once | Lock Write, and try again when it is taken |

## Events, timers and threads

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-EVT-01 | DoEvents or a dialog lets the same event start again before it ends (CWE-674) | Click twice while it runs | A flag, or disable the button |
| VB-EVT-02 | Change event writes to its own sheet or control and starts itself again (CWE-674) | Change one cell | EnableEvents = False with a safe way back, or a flag |
| VB-EVT-03 | Timer event can run while the last one is not finished, or stays on during a dialog (CWE-662) | Make one round longer than the interval | Switch the timer off first, on again at the end |
| VB-EVT-04 | Interval of a VB6 Timer above 65535, or 0, which switches it off (CWE-190) | Set 70000 | Count shorter rounds |
| VB-EVT-05 | Application.OnTime is never cancelled; it opens the closed workbook again (CWE-772) | Close the workbook and wait | Cancel it with the same time in BeforeClose |
| VB-EVT-06 | Screen or shared data changed from another thread in .NET without Invoke or SyncLock (CWE-567) | Run it many times | Invoke, or SyncLock |
| VB-EVT-07 | .Result, .Wait() or GetAwaiter().GetResult() on the thread of the screen (CWE-833) | Run it from a click | Await |
| VB-EVT-08 | Async Sub that is no event; its errors end the program (CWE-248) | Make it fail | Async Function As Task |
| VB-EVT-09 | Task or thread started and never waited for; its error is lost (CWE-662) | Make it fail | Await it, or report its errors |
| VB-EVT-10 | AddHandler without RemoveHandler on an object that lives longer (CWE-772) | Create it 10,000 times | RemoveHandler when it closes |
| VB-EVT-11 | Two copies of the program run at the same time and write the same file or device (CWE-362) | Start it twice | App.PrevInstance, or a named Mutex |
| VB-EVT-12 | SendKeys or AppActivate steers another window; the keys go to whatever is in front (CWE-1322) | Click another window while it runs | The functions or files of the other program |

## Windows functions and native code

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-NAT-01 | Declare without PtrSafe, or Long for a pointer or handle; it does not run, or crashes, in 64-bit Office (CWE-704) | Inspection. Read the declaration | PtrSafe and LongPtr |
| VB-NAT-02 | Buffer for an API is shorter than the length that is given, or was never filled with Space$ or String$ (CWE-131) | Run it with a long result | Space$(n), and the same n |
| VB-NAT-03 | Result of an API is not checked (CWE-476) | Make the call fail | Check it, and read Err.LastDllError at once |
| VB-NAT-04 | GetLastError called through Declare; VB itself has already changed it (CWE-252) | Make the call fail and compare | Err.LastDllError, or Marshal.GetLastWin32Error |
| VB-NAT-05 | Pointer functions: VarPtr, StrPtr, ObjPtr, CopyMemory or RtlMoveMemory with a calculated address or length (CWE-822) | Use the borders of the length | A safe way, or check the length first |
| VB-NAT-06 | Declared types do not fit the DLL: String for a W function, ByRef and ByVal mixed up, Boolean for BOOL, Integer for int (CWE-628) | Compare with the documentation of the DLL | The types of the documentation |
| VB-NAT-07 | AddressOf for a callback or hook; the program ends when the form is closed or the code is stopped (CWE-825) | Close it while the hook is on | Take the hook off before anything closes |
| VB-NAT-08 | DLL without a folder, or from the current folder; another file of the same name can be loaded (CWE-427) | Inspection. Read the declaration and the folder | Full path, or a folder that only administrators can write |
| VB-NAT-09 | Functions that run code in memory or in another program: VirtualAlloc, WriteProcessMemory, CreateRemoteThread, CallWindowProc with data (CWE-782) | Inspection. Read why it is there | Remove it, or have a person approve the reason |
| VB-NAT-10 | ActiveX control of a web page or form that is marked as safe, or unsigned OCX that is loaded (CWE-623) | Inspection. Read the control and its source | A signed one, or without ActiveX |
| VB-NAT-11 | Library loaded with a name from outside: LoadLibrary, regsvr32, Assembly.LoadFrom (CWE-114) | Pass another path | A fixed list |
| VB-NAT-12 | HiWord, LoWord or colors calculated with \ or And on signed numbers (CWE-704) | Use values above &H7FFF | Mask before and after |

## Commands and code made from text

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-CMD-01 | Command line for Shell, Run or Exec built with text from outside (CWE-78) | Pass text with a space, a quote and & | Fixed program, list of allowed values |
| VB-CMD-02 | cmd /c, PowerShell or another interpreter with text from outside (CWE-78) | Pass & and a harmless command | Call the program directly |
| VB-CMD-03 | Argument from outside can become an option of the program (CWE-88) | Pass text that begins with - or / | Allowed values, quotes, and -- |
| VB-CMD-04 | Path with a space and without quotes in Shell or Run; C:\Program.exe runs instead (CWE-428) | Put a harmless program at that place on a test computer | Quotes around the path |
| VB-CMD-05 | Program started by its name only; the one in the current folder can win (CWE-426) | Put a harmless program of that name in the folder | Full path |
| VB-CMD-06 | Execute, ExecuteGlobal, Eval, Application.Run or ScriptControl with text from outside (CWE-95) | Pass an expression with a harmless mark | A table of allowed actions |
| VB-CMD-07 | Code or class chosen by outside text: CreateObject, GetObject, CallByName, Activator.CreateInstance (CWE-94) | Pass another class name | A fixed list |
| VB-CMD-08 | Downloaded file or script is run without a check (CWE-494) | Serve another harmless file | HTTPS, signature or hash, then run |
| VB-CMD-09 | Shell goes on at once; the next line needs a result that is not there yet (CWE-252) | Make the program slow | Run with wait, or WaitForSingleObject |
| VB-CMD-10 | Hidden window, PowerShell with an encoded command, or a switch that goes around the rules for scripts (CWE-912) | Inspection. Read why | Show it, and sign the script |
| VB-CMD-11 | Code written into VBProject, Normal.dot or another workbook while it runs (CWE-829) | Inspection. Read why | An add-in with a signature |
| VB-CMD-12 | Program started with administrator rights, or password for runas in the code (CWE-250) | Inspection. Read the line | A service or task with only the rights that it needs |
| VB-CMD-13 | LDAP filter or XPath built with text from outside (CWE-643) | Pass text with ( and *, or with a quote | Escape the signs, or allowed values |

## Databases

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-SQL-01 | SQL built with text from outside (CWE-89) | Pass text with a quote | Parameters: ADODB.Command, or SqlCommand with Parameters |
| VB-SQL-02 | SQL built with & and a variable; one quote in the text breaks it (CWE-89) | Pass O'Brien | Parameters |
| VB-SQL-03 | Only quotes are doubled; numbers without quotes, LIKE and names stay open (CWE-89) | Pass text in the place of a number | Parameters, and allowed values for names |
| VB-SQL-04 | Name of a table, column or sort order from outside (CWE-89) | Pass another name | A fixed list |
| VB-SQL-05 | Criteria of DLookup, Filter, FindFirst or RowSource built with text (CWE-89) | Pass text with a quote | Double the quotes with one function, or a parameter query |
| VB-SQL-06 | Several changes that belong together, without a transaction (CWE-662) | Break off after the first one | BeginTrans, CommitTrans and RollbackTrans |
| VB-SQL-07 | Execute without dbFailOnError, or the number of changed rows is not checked (CWE-252) | Change a row that is locked or not there | dbFailOnError, and RecordsAffected |
| VB-SQL-08 | Record read without checking EOF (CWE-754) | Search for something that is not there | If Not rs.EOF |
| VB-SQL-09 | Query inside of a loop (CWE-1073) | Inspection. Count the queries | One query with a join |
| VB-SQL-10 | SELECT *, or all rows read to find one (CWE-1049) | Use a large table | Columns by name, and WHERE |
| VB-SQL-11 | DELETE or UPDATE without WHERE, or WHERE that can be empty (CWE-862) | Run it on a copy | WHERE that is never empty |
| VB-SQL-12 | DoCmd.SetWarnings False hides every question and error of Access (CWE-471) | Inspection. Read the line | CurrentDb.Execute with dbFailOnError |
| VB-SQL-13 | Connection without encryption, or one that trusts every certificate (CWE-319) | Inspection. Read the connection text | Encrypt=yes and a checked certificate |
| VB-SQL-14 | Connection as sa, root or administrator (CWE-250) | Inspection. Read the connection text | An account with only the rights that it needs |
| VB-SQL-15 | Access or Jet file as a database for several users: open share, no rights, password of the file in the code (CWE-276) | Inspection. Read the path | A database server with accounts |
| VB-SQL-16 | Read, change and write back without a lock; the change of another user is lost (CWE-567) | Run two at the same time | One UPDATE, or a check of the old value |
| VB-SQL-17 | SQL that starts programs of the server: xp_cmdshell, sp_OACreate, OPENROWSET (CWE-78) | Inspection. Read why | Remove it, and keep it switched off |

## Files and folders

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-FIL-01 | Path built with text from outside (CWE-22) | Pass ..\ and a full path | Check the full path against the folder |
| VB-FIL-02 | File name from outside is deleted, copied, moved or overwritten (CWE-73) | Pass another name | A fixed list, or a check of the folder |
| VB-FIL-03 | Dir or FileExists first, then use; the file can change in between (CWE-367) | Remove it between the two lines | Open it, and handle the error |
| VB-FIL-04 | ChDir or a path without a folder; the current folder changes with every file dialog (CWE-693) | Open a dialog first | ThisWorkbook.Path, App.Path or a full path |
| VB-FIL-05 | Program, script or settings in a folder that every user can write (CWE-732) | Inspection. Read the path and its rights | Program Files, or rights for administrators only |
| VB-FIL-06 | File overwritten in place; when it breaks off, both versions are gone (CWE-459) | Stop it in the middle | Write a new file, then rename it |
| VB-FIL-07 | Kill or DeleteFile with * or a folder variable that can be empty (CWE-706) | Run it on a copy with an empty variable | Full name, and check that it is not empty |
| VB-FIL-08 | Folder read with Dir inside of a loop that uses Dir itself (CWE-834) | Use two folders | Collect the names first |
| VB-FIL-09 | Uploaded or received file is stored under its own name and type (CWE-434) | Upload a harmless .asp or .vbs | New name, allowed types, folder without scripts |
| VB-FIL-10 | File read without checking its size, end or number of fields (CWE-1284) | Read an empty, a cut off and a huge file | Check LOF, EOF and the number of fields |

## Network

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-NET-01 | Password, setpoint or data sent over HTTP, FTP or Telnet without encryption (CWE-319) | Inspection. Read the address | HTTPS, SFTP or a VPN |
| VB-NET-02 | Errors of the certificate are ignored: Option 4 of ServerXMLHTTP or WinHttp, or a callback that returns True (CWE-295) | Inspection. Read the line | Check the certificate; add your own CA to Windows |
| VB-NET-03 | Old TLS or SSL version is set, or an old component that knows no TLS 1.2 (CWE-327) | Inspection. Read the line and the component | Let Windows choose; TLS 1.2 or later |
| VB-NET-04 | Request without a time limit, or synchronous on the thread of the screen (CWE-400) | Use a server that never answers | setTimeouts, and an answer for the user |
| VB-NET-05 | Status of the answer is not checked; an error page is read as data (CWE-252) | Answer with 500 and with 302 | If .Status = 200, then check the content |
| VB-NET-06 | Winsock or TcpListener accepts every sender (CWE-346) | Connect from another computer | List of allowed addresses, login, and a firewall |
| VB-NET-07 | Data from the network or serial line is taken as one full message (CWE-1284) | Send half of a message, and two at once | Collect until the length or end sign, with a time limit |
| VB-NET-08 | Address of a request comes from outside (CWE-918) | Pass an address on this computer | A fixed list |
| VB-NET-09 | Mail server gets the login without encryption, or takes mail without one (CWE-319) | Inspection. Read the settings of the mail | TLS, and an account for this only |

## Classic ASP and web pages

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-WEB-01 | Text from outside goes into the page without encoding (CWE-79) | Pass &lt;b>x&lt;/b> | Server.HTMLEncode |
| VB-WEB-02 | Request read without saying where from: Request("id") also takes cookies (CWE-20) | Send the value as a cookie | Request.Form or Request.QueryString |
| VB-WEB-03 | Change with a GET request, or without a token against foreign pages (CWE-352) | Send it from another page | POST with a token of the session |
| VB-WEB-04 | Page that changes something does not check the login (CWE-862) | Call it without a login | One check, included first in every page |
| VB-WEB-05 | Redirect to an address from outside (CWE-601) | Pass another address | Fixed targets |
| VB-WEB-06 | Session number stays the same after the login, or there is no logout (CWE-613) | Compare it before and after | Session.Abandon and a new session |
| VB-WEB-07 | Errors are shown to the browser (CWE-209) | Inspection. Read the settings | Own error page, details in the log |
| VB-WEB-08 | Code or data in a file that the server gives out as text: .inc, .bak, .old, .mdb, .txt (CWE-538) | Inspection. Ask the test server for it | .asp for includes, and data outside of the web folder |
| VB-WEB-09 | Cookie without Secure and HttpOnly (CWE-614) | Inspection. Read the line | Both flags, and SameSite |
| VB-WEB-10 | Text from outside in a header, cookie or mail address (CWE-113) | Pass a line break | Remove line breaks |
| VB-WEB-11 | Server.Execute, Server.Transfer or an include with a name from outside (CWE-434) | Pass another page | A fixed list |
| VB-WEB-12 | Application variable changed without Application.Lock, or an object kept in Session or Application (CWE-567) | Use two browsers | Lock and Unlock, and no objects |
| VB-WEB-13 | HTA or VBScript in a page: runs with the rights of the user, or only in Internet Explorer (CWE-79) | Inspection. Read who opens it | A web page without VBScript |
| VB-WEB-14 | Check of the login only shows a message, or Redirect goes on with False; the rest of the page still runs (CWE-841) | Call it without a login and look at the whole answer | Response.End after it |
| VB-WEB-15 | Page may run very long or read any amount: ScriptTimeout, BinaryRead(Request.TotalBytes) (CWE-400) | Send a large request | A limit |
| VB-WEB-16 | Every other site may read the answers: Access-Control-Allow-Origin with * (CWE-942) | Inspection. Read the header | A list of allowed sites |

## Scripts of Windows

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-WSH-01 | VBScript is needed: a feature that Windows will switch off and then remove (CWE-477) | Inspection. List who uses it | Plan the change to PowerShell or a program |
| VB-WSH-02 | Encoded or scrambled script: .vbe, long Chr() rows, Execute with a decoded text (CWE-506) | Inspection. Decode it as text, never run it | Plain source, signed |
| VB-WSH-03 | Script is started from a place that users can write (CWE-693) | Inspection. Read the path and its rights | A folder that only administrators can write |
| VB-WSH-04 | Password for net use, MapNetworkDrive or a remote WMI connection in the script (CWE-522) | Inspection. Read the line | Account of the task, or a managed one |
| VB-WSH-05 | Script changes protection of Windows: firewall, Defender, UAC, macro settings, services (CWE-693) | Inspection. Read why | Group policy, with a named approval |
| VB-WSH-06 | Script gives no exit code after an error; the scheduled task shows success (CWE-390) | Make it fail and read the code | WScript.Quit with a number |
| VB-WSH-07 | MsgBox, InputBox or WScript.Echo in a script that runs without a person; it waits for ever (CWE-662) | Run it as a task | A log, or //B and //T |
| VB-WSH-08 | WMI event loop or endless script without a way to stop it (CWE-835) | Run it for a day | A stop file, or a service |
| VB-WSH-09 | WMI query or path built with text from outside (CWE-79) | Pass text with a quote | Allowed values |
| VB-WSH-10 | Script makes itself start again: Run key, startup folder or a scheduled task (CWE-506) | Inspection. Read why | Set up by an administrator, with a note |

## Office macros

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-OFF-01 | Macro starts by itself: Workbook_Open, Auto_Open, Document_Open, AutoExec and similar (CWE-506) | Inspection. Read what it does | A button, or a signed add-in |
| VB-OFF-02 | Stored code differs from the source: names in the compiled part are missing in the source (CWE-912) | Inspection. Compare the two with this tool, never run it | Take the file out of use, and find who changed it |
| VB-OFF-03 | Module is hidden from the editor, or is not listed in the project (CWE-912) | Inspection. Read the list of streams | Find out why, and use a clean copy |
| VB-OFF-04 | Excel 4 macro sheet (XLM) (CWE-477) | Inspection. Read the sheet | Remove it, and switch these macros off |
| VB-OFF-05 | Password of the VBA project taken as protection; it only hides, and is removed in minutes (CWE-656) | Inspection. Read the project settings | Rights on the file, and a signature |
| VB-OFF-06 | Macros without a signature (CWE-347) | Inspection. Read the file | Sign them, and allow only signed macros |
| VB-OFF-07 | Macro security is lowered: AutomationSecurity, VBAWarnings, AccessVBOM or a trusted folder set by code (CWE-693) | Inspection. Read the line | Leave it to group policy |
| VB-OFF-08 | Template, object or picture is loaded from another place when the file opens (CWE-829) | Inspection. Read the links | Remove the link |
| VB-OFF-09 | Object is packed into the file, such as a program or script (CWE-912) | Inspection. Read what it is | Remove it |
| VB-OFF-10 | Range, Cells, Sheets or Rows without saying which sheet or workbook; the active one is used (CWE-1188) | Run it while another sheet or workbook is active | ThisWorkbook.Worksheets("name").Range(...) |
| VB-OFF-11 | ActiveWorkbook, ActiveSheet, Selection or Activate decides what is changed (CWE-1188) | Click another window while it runs | Variables for workbook and sheet |
| VB-OFF-12 | Last row found with End(xlDown), UsedRange or a fixed number; empty rows and 65536 break it (CWE-193) | Use an empty row in the middle, and one filled row | Cells(Rows.Count, 1).End(xlUp), or a table |
| VB-OFF-13 | Find without LookIn, LookAt and MatchCase; it uses what a person searched last (CWE-754) | Search by hand with other settings first | Give all three |
| VB-OFF-14 | VLookup, Match or WorksheetFunction without handling the error when nothing is found (CWE-754) | Search for something that is not there | Application.Match and IsError |
| VB-OFF-15 | VLookup or Match without the exact option; it gives a neighbor (CWE-697) | Use an unsorted list | False or 0 as the last argument |
| VB-OFF-16 | DisplayAlerts = False: files are overwritten and sheets deleted without a question (CWE-391) | Run it on a copy | Check first, and switch it on again at once |
| VB-OFF-17 | Cell holds an error, text or nothing, and the code calculates with it (error 13) (CWE-693) | Use #N/A, text and an empty cell | IsError and IsNumeric first |
| VB-OFF-18 | Text from outside written into a cell can become a formula (CWE-94) | Pass text that begins with = | A leading apostrophe, or NumberFormat = "@" |
| VB-OFF-19 | Workbook opened by code with its links and macros on (CWE-829) | Inspection. Read the arguments of Open | UpdateLinks:=0, ReadOnly:=True, and macros off |
| VB-OFF-20 | Sheet or workbook password in the code (CWE-656) | Inspection. Read the line | Rights on the file |
| VB-OFF-21 | Reference to a library that is missing on other computers, or to a fixed Office version (CWE-1093) | Inspection. Read the references | Late binding, or a check at the start |
| VB-OFF-22 | Mail is sent by code, or files are attached, without a person seeing it (CWE-829) | Inspection. Read what is sent and to whom | .Display instead of .Send |
| VB-OFF-23 | Path or mail address of a person, server or customer in the file (CWE-506) | Inspection. Read the text | A setting outside of the file |
| VB-OFF-24 | Unprotect without Protect on every path; the sheet stays open after an error (CWE-460) | Make a line fail and look at the sheet | Protect again in the exit part |
| VB-OFF-25 | Copy, Paste and Select over the clipboard; a person who copies something at that moment changes the result (CWE-662) | Copy something else while it runs | target.Value = source.Value |
| VB-OFF-26 | Cells are read or written one by one in a long loop (CWE-1050) | Measure it with 100 and 50,000 rows | Read and write the whole range as an array |
| VB-OFF-27 | SaveAs without FileFormat; the content does not fit the ending, or macros are lost (CWE-628) | Open the new file | FileFormat |

## Engineering workbooks

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-XLS-01 | Formula gives an error now: #REF!, #DIV/0!, #N/A, #NAME? or #VALUE! (CWE-682) | Inspection. Open the cell | Correct it, or IFERROR with a clear text |
| VB-XLS-02 | One cell in a row or column of equal formulas is different (CWE-682) | Inspection. Compare it with its neighbors | The same formula, or a note why |
| VB-XLS-03 | Number typed over a formula (CWE-682) | Inspection. Compare it with its neighbors | The formula again, and a lock on the cell |
| VB-XLS-04 | Number without a name inside of a formula, such as a factor, limit or offset (CWE-1106) | Inspection. Read the formula | A cell with name and unit |
| VB-XLS-05 | Formula or link to another workbook (CWE-829) | Inspection. Read the link | The data in this file, or a checked import |
| VB-XLS-06 | Hidden or very hidden sheet, row or column that formulas use (CWE-497) | Inspection. Show it | Visible, or a note on the first sheet |
| VB-XLS-07 | Sheet with limits, setpoints or calculations is not protected (CWE-732) | Inspection. Read the protection | Protect it, with only input cells open |
| VB-XLS-08 | Input cell that others calculate with has no data validation (CWE-20) | Inspection. Type a text and a huge number | Validation with limits, and stop as the answer |
| VB-XLS-09 | Automatic calculation is off, or iteration is on; values on the screen can be old or not settled (CWE-682) | Inspection. Read the settings of the file | Automatic, and formulas without circles |
| VB-XLS-10 | Precision as displayed is on; the digits are cut for good (CWE-681) | Inspection. Read the settings of the file | Switch it off |
| VB-XLS-11 | VLOOKUP, HLOOKUP or MATCH without the exact option (CWE-697) | Inspection. Read the formula | FALSE or 0, or XLOOKUP |
| VB-XLS-12 | Number stored as text; SUM leaves it out (CWE-704) | Inspection. Compare SUM with the cells | Turn it into a number |
| VB-XLS-13 | Units mixed in one column or formula without a conversion: bar and psi, °C and °F, m and ft (CWE-682) | Inspection. Read the headings | One unit per column, and named factors |
| VB-XLS-14 | DDE, WEBSERVICE, HYPERLINK, RTD or CALL in a cell reaches out of the file (CWE-94) | Inspection. Read the formula | Remove it, or a list of allowed servers |
| VB-XLS-15 | Data connection with a password, or one that refreshes when the file opens (CWE-522) | Inspection. Read the connections | Login of the user, refresh by hand |
| VB-XLS-16 | Name points to #REF!, to another file, or is hidden (CWE-710) | Inspection. Read the list of names | Remove or correct it |
| VB-XLS-17 | Range of SUM, AVERAGE or MAX leaves out the rows next to it (CWE-193) | Inspection. Compare the range with the data | The whole range, or a table |
| VB-XLS-18 | IF, nested many times, or IFERROR that hides every error as 0 or empty (CWE-682) | Inspection. Read the formula | A table to look up; show errors |
| VB-XLS-19 | Workbook counts dates from 1904; copied dates are 4 years off (CWE-682) | Inspection. Read the settings of the file | 1900 dates |
| VB-XLS-20 | Engineering workbook without version, date, author or list of changes (CWE-1059) | Inspection. Read the first sheet | A sheet with version, changes and approval |
| VB-XLS-21 | Formula with NOW, TODAY, RAND, OFFSET or INDIRECT in a calculation; the result changes by itself or does not follow moved cells (CWE-682) | Inspection. Read the formula | A typed date, or INDEX |

## HMI and SCADA scripts

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-SCD-01 | Script writes a tag, setpoint or command without checking the rights of the user (CWE-862) | Press it as a user without rights | Check the right in the script and in the controller |
| VB-SCD-02 | Value typed by a person or read from a file goes to a tag without a check of the range (CWE-20) | Type 0, -1, 99999 and text | Limits in the script and in the controller |
| VB-SCD-03 | Write to a tag is not checked: result, error or read back (CWE-252) | Make the write fail | Check LastError or the result, and read it back |
| VB-SCD-04 | Value of a tag is used without looking at its quality or time (CWE-754) | Pull the cable of the controller | Quality first, and a clear sign for a bad value |
| VB-SCD-05 | Operator action leaves no record: who, what, old and new value (CWE-778) | Do it and look for the record | A record with user, time, old and new value |
| VB-SCD-06 | Dangerous command without a second question (CWE-356) | Press it once | A question that names the device and the action |
| VB-SCD-07 | Long work, waiting or a dialog inside of a screen or runtime script; other scripts and screens wait (CWE-1322) | Run it and change the screen | Split it, or do it in another program |
| VB-SCD-08 | Alarm is switched off, hidden or acknowledged by a script (CWE-778) | Run it and look at the alarm list | A person decides, with a record and an end time |
| VB-SCD-09 | Several tags that belong together are written one by one (CWE-662) | Break off in the middle | One write, or a "new data" tag at the end |
| VB-SCD-10 | Database or COM object opened in a script that runs in cycles (CWE-404) | Inspection. Count the calls per hour | One place that keeps it, or a longer cycle |
| VB-SCD-11 | Tag name, station or address built or written in many places (CWE-1106) | Inspection. Count the places | One list of names |
| VB-SCD-12 | Tag that does not exist, or a mistyped name, gives no error under On Error Resume Next (CWE-754) | Rename the tag | Check the object and its last error |
| VB-SCD-13 | Old value stays on the screen when the connection is lost (CWE-672) | Stop the server | Show the age, and mark it |
| VB-SCD-14 | Script of a screen runs text or a file that operators can change (CWE-94) | Change the file with a harmless mark | Code only inside of the project |
| VB-SCD-15 | Command is stored while the connection is lost, and sent later (CWE-1188) | Stop the controller, press, start it again | Drop old commands, and tell the operator |
| VB-SCD-16 | Simulation, test mode or a back door for service in a released screen or script (CWE-912) | Inspection. Read who can switch it on | Remove it, or show it clearly |
| VB-SCD-17 | Script ends the HMI, opens the desktop, a file window or a browser (CWE-250) | Inspection. Read who can press it | Only for service, with a login |
| VB-SCD-18 | Recipe or parameter file goes to a device without checking its name, version, product or completeness (CWE-354) | Load the file of another product, and half a file | Check all four before the first write |
| VB-SCD-19 | Batch record, report or operator log is overwritten, or a file that everybody can change (CWE-471) | Inspection. Read how the file is opened | Append only, with rights, or a database |

## Industrial protocols

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-PRT-01 | Protocol without login or encryption is used from an office program or across zones: Modbus, S7, DDE, OPC DA (CWE-319) | Inspection. Read the address and the zone | A protected path, or a gateway with rights |
| VB-PRT-02 | OPC DA over DCOM with rights for everybody (CWE-284) | Inspection. Read the settings of DCOM | OPC UA, or rights for one account |
| VB-PRT-03 | Answer is not checked: CRC, length, station, function code or transaction number (CWE-354) | Send a wrong one of each | Check all before the value is used |
| VB-PRT-04 | Waiting for an answer without a time limit, or without a limit on attempts (CWE-400) | Never answer | A time limit, a count, and a safe state |
| VB-PRT-05 | Bytes or words of a value put together in the wrong order, or signed and unsigned mixed (CWE-198) | Send 1.0, 32768 and -1 | One tested function for each type |
| VB-PRT-06 | Register number and address mixed up: 40001 is address 0 (CWE-193) | Read a known register | One place that converts |
| VB-PRT-07 | Several parts use one port or connection at the same time; answers go to the wrong one (CWE-662) | Run two requests at once | A queue for each port |
| VB-PRT-08 | Number of registers or length in a frame comes from outside without a check (CWE-130) | Ask for 0, 126 and 65535 | Limits of the protocol |
| VB-PRT-09 | Fixed address, rack, slot, password or community of a device in the code (CWE-798) | Inspection. Read the line | A settings file with rights |
| VB-PRT-10 | Port or connection stays open after an error, or is opened for each value (CWE-772) | Make it fail 1,000 times | Close on every path, keep one open |
| VB-PRT-11 | Telnet, FTP or a web page of a device is used by a script with a fixed login (CWE-940) | Inspection. Read the line | SSH or SFTP with a key |
| VB-PRT-12 | Errors of each single item in an OPC read or write are not looked at (CWE-252) | Write to an item that is not there | Check the array Errors |
| VB-PRT-13 | OPC value for a decision is read from the cache, or without its time (CWE-672) | Stop the device and read | Read from the device, or check time and quality |

## Functional safety and control behavior

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-SAF-01 | Program, workbook or script writes to a safety system, a bypass or a force (CWE-1384) | Inspection. The functional safety person decides | Read only; changes with the tool and process of the safety system |
| VB-SAF-02 | Interlock, trip or limit of protection is calculated in a screen, macro or script (CWE-691) | Stop the program and see what protects | In the safety system or controller |
| VB-SAF-03 | Output stays on when an error, a stop or a lost connection ends the procedure (CWE-460) | Make each line after the start fail | Off in the part that every path takes, and a watchdog in the controller |
| VB-SAF-04 | On Error Resume Next is on while something is written to a device (CWE-390) | Make the write fail | Handle each error, and go to the safe state |
| VB-SAF-05 | Bad, missing or old value becomes 0 and is then compared with a limit (CWE-1287) | Give a bad value | Treat it as an alarm |
| VB-SAF-06 | Condition for a safe state is not complete: a value that is Null, equal or between two limits does nothing (CWE-1023) | Use each border and Null | A last Else that is the safe state |
| VB-SAF-07 | Two commands that exclude each other can be on together, such as open and close (CWE-662) | Send both | One place that decides, and a check in the controller |
| VB-SAF-08 | Units, scale or offset differ between the code and the device (CWE-1339) | Send a known value | Unit in the name, one place that converts |
| VB-SAF-09 | Heartbeat goes on from a timer although the work behind it has stopped (CWE-835) | Stop only the work | Heartbeat at the end of the work |
| VB-SAF-10 | Value from an office file, mail, web page or AI goes to a plant without a person who releases it (CWE-807) | Change the file | Release by a person, limits in the controller |
| VB-SAF-11 | Start value or value after a restart is dangerous or not known (CWE-1188) | Restart in each state | A safe start value, and a question |
| VB-SAF-12 | Workbook decides about safety limits, trip points or proof tests without a check by a second person (CWE-778) | Inspection. Read the release | Independent check, version and lock |
| VB-SAF-13 | Something is written to a plant by an event that runs by itself: open, load, change, timer or calculation (CWE-1188) | Open the file or screen | A person starts it, after a question |

## Forms and dialogs

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-GUI-01 | Long work in a click event; the window is frozen and does not show alarms (CWE-1322) | Run it and click | A timer, DoEvents with a flag, or Async |
| VB-GUI-02 | Text box used without a check for empty, text and range (CWE-754) | Leave it empty, type text | Check it before use, and say what is wrong |
| VB-GUI-03 | Cancel of a dialog is treated like an answer (CWE-754) | Press Cancel | Check for "", False and vbCancel |
| VB-GUI-04 | Default button of a dangerous question is Yes (CWE-356) | Press Enter | vbDefaultButton2 |
| VB-GUI-05 | Password box shows the text, or a password is asked with InputBox (CWE-549) | Inspection. Look at the form | PasswordChar, or the login of Windows |
| VB-GUI-06 | Event procedure without its control, or control without a name of its own; the code never runs (CWE-1068) | Inspection. Compare form and code | Rename or remove it |
| VB-GUI-07 | Window closed with the cross goes around the code that cleans up or asks (CWE-404) | Close it with the cross | QueryUnload or FormClosing |
| VB-GUI-08 | State is shown only by color (CWE-1110) | Inspection. Look at the screen without color | Text or symbol too |
| VB-GUI-09 | MsgBox in a timer or a loop; windows pile up, or the work stops until somebody clicks (CWE-400) | Let it run alone | A line in the window, or a log |
| VB-GUI-10 | Dangerous button reacts to Enter, because it is the default button of the form (CWE-356) | Inspection. Read the form | Cancel as the default button |

## Secrets

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-SEC-01 | Password, key or token in the code (CWE-798) | Inspection. Replace it first | Login of Windows, or a store for secrets |
| VB-SEC-02 | Password inside of a connection text (CWE-798) | Inspection. Replace it first | Integrated Security, or a protected setting |
| VB-SEC-03 | Password kept readable in the registry, an INI file, a sheet or a text file (CWE-312) | Inspection. Read the place | Do not keep it, or DPAPI |
| VB-SEC-04 | Password "encrypted" with Xor, Chr, Asc, Caesar or a table of its own (CWE-257) | Turn it back | Hash for a check, DPAPI for a store |
| VB-SEC-05 | Password on a command line, in an address or in SendKeys (CWE-214) | Look at the list of processes | Another way to pass it |

## Logins and rights

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-ACC-01 | Login compared with a fixed text in the code (CWE-259) | Inspection. Replace it first | Accounts of Windows or a directory |
| VB-ACC-02 | Rights checked only by hiding a button, sheet or menu (CWE-602) | Call the procedure directly | Check inside of the procedure, and on the server |
| VB-ACC-03 | User found by Environ("USERNAME"), computer name or an address; everybody can change it (CWE-290) | Set the variable and start it | GetUserName of Windows, or a real login |
| VB-ACC-04 | No limit on wrong logins (CWE-307) | Try 100 times | A limit and a pause |
| VB-ACC-05 | Password compared as plain text with a table or sheet (CWE-256) | Read the table | A salted hash that is slow on purpose |
| VB-ACC-06 | Error during the check of a login or right lets the user in (CWE-636) | Make the check fail | Closed by default |
| VB-ACC-07 | Password or name compared without regard to capital letters (CWE-178) | Use the other case | vbBinaryCompare |

## Cryptography

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-CRY-01 | Broken cipher or hash: DES, RC2, RC4, MD5, SHA-1, CAPICOM (CWE-327) | Inspection. Read the line | AES-GCM, SHA-256 |
| VB-CRY-02 | Fixed key, salt or start value (CWE-321) | Inspection. Read the line | A new random one, and a key store |
| VB-CRY-03 | Rnd or Random for a password, token, key or session number (CWE-338) | Start it twice | RNGCryptoServiceProvider, or BCryptGenRandom |
| VB-CRY-04 | Checksum or CRC used against changes on purpose (CWE-353) | Change data and checksum | HMAC or a signature |
| VB-CRY-05 | Cipher in ECB mode, or without a check against changes (CWE-327) | Inspection. Read the line | AES-GCM, or CBC with an HMAC |
| VB-CRY-06 | Password kept as a simple hash, without salt or with few rounds (CWE-916) | Inspection. Read the line | PBKDF2 with a salt and many rounds |

## Records and privacy

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-LOG-01 | Password, token or personal data written to a log, Debug.Print or MsgBox (CWE-532) | Inspection. Read the line | Leave it out |
| VB-LOG-02 | Text from outside goes into a log with its line breaks (CWE-117) | Pass a line break | Remove line breaks |
| VB-LOG-03 | Log that can stop the work: no error handling, no limit on its size (CWE-778) | Fill the disk, lock the file | Handle the error, limit the size |
| VB-LOG-04 | Personal data (health, birth date, address) without need or protection (CWE-359) | Inspection. Read what is kept | Leave it out, or limit who sees it |

## Visual Basic .NET

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-DOT-01 | Option Strict Off in .NET: hidden conversions and calls that are checked only when they run (CWE-704) | Inspection. Read the file and the project | Option Strict On |
| VB-DOT-02 | RemoveIntegerChecks: overflow gives a wrong number without an error (CWE-190) | Inspection. Read the project | Switch it off |
| VB-DOT-03 | = Nothing on a value: 0, False and "" count as Nothing (CWE-697) | Pass 0 and "" | Is Nothing, HasValue, or a comparison with 0 |
| VB-DOT-04 | Nullable compared with =; when it has no value, the answer is Nothing and If takes the other way (CWE-697) | Pass Nothing | HasValue first |
| VB-DOT-05 | Stored data made into objects with BinaryFormatter, SoapFormatter, LosFormatter or NetDataContractSerializer (CWE-502) | Read a type that is harmless and not expected | JSON or XML with fixed types |
| VB-DOT-06 | JSON.NET with TypeNameHandling, or JavaScriptSerializer with a type resolver (CWE-502) | Pass a harmless other type | TypeNameHandling.None |
| VB-DOT-07 | XML from outside read with DTD and outside entities (CWE-611) | Pass a file with an entity | DtdProcessing.Prohibit, XmlResolver = Nothing |
| VB-DOT-08 | ToString, Parse or CDbl with the culture of this computer in a file, message or setting (CWE-1339) | Run it with de-DE | CultureInfo.InvariantCulture |
| VB-DOT-09 | Text method whose result is not used: s.Replace(...) changes nothing (CWE-563) | Print s | s = s.Replace(...) |
| VB-DOT-10 | My.Settings, My.Computer or Application settings hold a password or path of the plant (CWE-582) | Inspection. Read the settings | A protected setting |
| VB-DOT-11 | On Error in .NET code; it is mixed with Try, or hides errors line by line (CWE-691) | Inspection. Read the line | Try ... Catch |
| VB-DOT-12 | Default instance of a form (Form2.Show) from another thread makes a second, invisible one (CWE-1188) | Call it from a thread | New Form2 |
| VB-DOT-13 | LINQ query runs again with each use, or is changed while it runs (CWE-834) | Count how often the source is read | ToList once |
| VB-DOT-14 | Structure changed through a copy: list(i).X = 1, or property that returns a structure (CWE-1024) | Read it again | Take it out, change it, put it back |
| VB-DOT-15 | CType or DirectCast of a value from outside without a check (CWE-478) | Pass another type | TryCast, or TypeOf ... Is |
| VB-DOT-16 | ValidateRequest off, EnableViewStateMac off, or debug on in a Web Forms page (CWE-693) | Inspection. Read the page | Leave them on; debug off |
| VB-DOT-17 | Public field, module or Shared variable holds the state of one user in a web application (CWE-1061) | Inspection. Use two browsers | Session, or a parameter |
| VB-DOT-18 | WCF or Remoting service that is open to everyone (CWE-306) | Inspection. Read the binding | Transport security and a login |
| VB-DOT-19 | New HttpClient for each call; the ports run out (CWE-400) | Call it 20,000 times | One for the whole program |
| VB-DOT-20 | DllImport without CharSet or SetLastError where it is needed, or Structure without StructLayout (CWE-628) | Compare with the documentation of the DLL | Say both |
| VB-DOT-21 | New Random for each call or in a loop; the same numbers come again (CWE-335) | Call it twice at once | One for the whole program |
| VB-DOT-22 | SyncLock on Me, GetType or a text; other code can hold the same lock (CWE-667) | Take the lock from outside | A private object only for this |
| VB-DOT-23 | Shared or module-level list or dictionary changed by several threads (CWE-366) | Add from many threads | SyncLock, or a Concurrent collection |
| VB-DOT-24 | Thread.Abort, Suspend or Resume; work stops anywhere, and new .NET does not support it (CWE-705) | Stop it in the middle of its work | CancellationToken |
| VB-DOT-25 | Archive unpacked with the names inside of it; ..\ leads out of the folder (CWE-22) | Use an archive with ..\ and a harmless file | Check the full path of each entry |
| VB-DOT-26 | Windows service with long work in OnStart, or without OnStop (CWE-404) | Start and stop it | Start the work in its own thread, and end it in OnStop |
| VB-DOT-27 | Registry key, file, pipe or Mutex with rights for Everyone (CWE-732) | Inspection. Read the rights | Only the account that needs it |
| VB-DOT-28 | Class holds something disposable and has no Dispose itself (CWE-404) | Create it 10,000 times | IDisposable |
| VB-DOT-29 | Function gives back Nothing for an array or list (CWE-476) | Take that path and loop over it | An empty one |
| VB-DOT-30 | Equals without GetHashCode; the object is not found again in a Dictionary (CWE-581) | Use it as a key | Both |
| VB-DOT-31 | Sub New calls an Overridable method; the class below is not ready yet (CWE-665) | Override it and read a field | Call it later |
| VB-DOT-32 | Lambda or query uses the variable of a For loop; all of them see its last value (CWE-682) | Run them after the loop | A copy inside of the loop |
| VB-DOT-33 | Web method or page method that changes something, without a check of the login (CWE-862) | Call it without a login | Authorize, or a check at the start |

## Legacy backlog

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-OLD-01 | Visual Basic 6 or older: the tool has had no support since April 8, 2008 (CWE-1104) | Inspection. Read the project | A plan for the change, and no new functions |
| VB-OLD-02 | Control or library without support: MSCOMCTL before its last update, MSWINSCK, MSCOMM32, MSFLXGRD, COMCTL32, DAO 3.x, Jet 4.0, Crystal Reports 8 (CWE-1104) | Inspection. Read the version | A supported one, or none |
| VB-OLD-03 | Old function with a better one: GoSub, Call by line number, DefInt, While ... Wend, Rem, type signs (CWE-477) | Inspection. Read the line | The modern form |
| VB-OLD-04 | Function that new Windows or Office does not know: Application.FileSearch, SendKeys tricks, Assistant, CommandBars, DDE (CWE-477) | Inspection. Read the line | A supported way |
| VB-OLD-05 | Component that exists only as 32 bit: Jet, MSScriptControl, VB6 controls, old OPC wrapper (CWE-477) | Inspection. Read the component | One for 64 bit, or a separate 32-bit process |
| VB-OLD-06 | Old Windows, Office or .NET is needed or checked for: Windows XP, Office 97 to 2016, .NET before 4.6.2 (CWE-1104) | Inspection. Read the check | A supported version |
| VB-OLD-07 | Code that was converted from VB6 and still uses the compatibility library, or marks such as UPGRADE_ISSUE (CWE-477) | Inspection. Read the marks | Finish the change |
| VB-OLD-08 | Classic ASP, Internet Explorer automation, or a page that needs ActiveX (CWE-477) | Inspection. Read who uses it | A supported web technology |
| VB-OLD-09 | MSXML 3 to 5, WinHttp 5.0, XMLHTTP without version, or ADO components of an old time (CWE-477) | Inspection. Read the name | MSXML2.XMLHTTP.6.0, ServerXMLHTTP.6.0 |

## Projects and builds

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-BLD-01 | VB6 project removes the checks for array borders, overflow or floating point (CWE-119) | Inspection. Read the .vbp file | Keep all checks on |
| VB-BLD-02 | Reference or control is missing, without version, or on a private path (CWE-1093) | Inspection. Read the .vbp file | Files with version in the installer |
| VB-BLD-03 | Project or log file with user names, private paths or passwords (CWE-540) | Inspection. Read the file | Remove them |
| VB-BLD-04 | Setup, program or OCX without a signature, or registered with regsvr32 from an open folder (CWE-353) | Inspection. Read the file | Sign it, and install as administrator |
| VB-BLD-05 | Binary compatibility is off for a COM DLL or OCX; every build breaks the programs that use it (CWE-1051) | Inspection. Read the .vbp file | Binary compatibility with a kept version |
| VB-BLD-06 | Program without version number, or number that never goes up (CWE-1059) | Inspection. Read the project | Raise it with each release |
| VB-BLD-07 | Debug build, symbols or source files are delivered with the program (CWE-489) | Inspection. Read the folder | Release build, only what is needed |

## Compiled files

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-BIN-01 | Compiled Visual Basic program without its source (CWE-1104) | Inspection. Read the file | Find the source, or plan a replacement |
| VB-BIN-02 | Program is built without the protection of Windows: ASLR, DEP or high addresses (CWE-693) | Inspection. Read the file | Set them, or limit where it runs |
| VB-BIN-03 | Password, connection text or address inside of a compiled file (CWE-798) | Inspection. Replace it first | Take it out of the program |
| VB-BIN-04 | Compiled program needs old parts: MSVBVM50, MSVBVM60, VB40032 or old OCX files (CWE-477) | Inspection. Read the list of imports | A plan for the change |

## Quality and maintainability

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-QLT-01 | Procedure with too many ways through it (CWE-1121) | Inspection. Count the branches | Split it |
| VB-QLT-02 | Module or procedure is very long (CWE-1080) | Inspection. Count the lines | Split it |
| VB-QLT-03 | Code that never runs, or a private procedure that nobody calls (CWE-561) | Inspection. Search for the name | Remove it |
| VB-QLT-04 | Variable is set and never used (CWE-563) | Inspection. Search for the name | Remove it, or use it |
| VB-QLT-05 | The same code in several places (CWE-1041) | Inspection. Compare the places | One procedure |
| VB-QLT-06 | Empty If, loop, Case or event procedure (CWE-1071) | Inspection. Read the line | Remove it, or say why it is empty |
| VB-QLT-07 | TODO, FIXME or HACK about security, safety or data in released code (CWE-546) | Inspection. Read the note | Do it, or make an entry in the list of open points |
| VB-QLT-08 | Condition is always true or always false (CWE-571) | Run both cases | Correct it, or remove it |
| VB-QLT-09 | Loop without an end (CWE-835) | Run it with a time limit | A condition that ends it |
| VB-QLT-10 | Procedure that calls itself without an end, or a property that sets itself (CWE-674) | Run it | A condition that ends it |
| VB-QLT-11 | Both branches do the same, or the same condition or Case is asked twice (CWE-1164) | Run both cases | Correct the second one |
| VB-QLT-12 | One variable or name used for different things, or the name of a function of the language (CWE-1109) | Inspection. Read its uses | Names of their own |
| VB-QLT-13 | Number without a name that decides about a limit, time, column or address (CWE-1106) | Inspection. Read the line | A constant with its unit |
| VB-QLT-14 | Large blocks of code that are commented out (CWE-1085) | Inspection. Read them | Remove them; the version control keeps them |

## Other analyzers

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| VB-ANA-01 | Finding of another analyzer (CWE-710) | See its rule | See its rule |
