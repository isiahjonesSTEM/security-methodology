#!/usr/bin/env python3
"""Every check in one table: weakness, how to prove it, how to repair it, and how serious it is by nature.

  python3 rules.py            list the checks
  python3 rules.py --write    rebuild references/checks.md and references/coding-standards.md from this table

kind: run      outside input here can take over the program, or do something it must not do
      expose   a security control or data is weak
      rely     reliability, logic or portability
proof: T = needs a test (prove.py), I = settled by reading the line, the build, the setting or the compiled file
The last column names the nearest inspection of Rubberduck, or rule of the .NET analyzers (CA) or the Visual Basic compiler (BC), where there is one.
"""
import os
import re
import sys

GROUPS = {"VAL": "Values, Variant and objects that are not there", "NUM": "Numbers", "TIM": "Time and dates", "TXT": "Text", "COL": "Arrays and collections", "ERR": "Errors", "OBJ": "COM objects", "RES": "Files, handles and memory",
          "EVT": "Events, timers and threads", "NAT": "Windows functions and native code", "CMD": "Commands and code made from text", "SQL": "Databases", "FIL": "Files and folders", "NET": "Network", "WEB": "Classic ASP and web pages",
          "WSH": "Scripts of Windows", "OFF": "Office macros", "XLS": "Engineering workbooks", "SCD": "HMI and SCADA scripts", "PRT": "Industrial protocols", "SAF": "Functional safety and control behavior", "GUI": "Forms and dialogs",
          "SEC": "Secrets", "ACC": "Logins and rights", "CRY": "Cryptography", "LOG": "Records and privacy", "DOT": "Visual Basic .NET", "OLD": "Legacy backlog", "BLD": "Projects and builds", "BIN": "Compiled files", "QLT": "Quality and maintainability", "ANA": "Other analyzers"}
TABLE = r"""
VAL-01|CWE-457|rely|I|Module without Option Explicit; a mistyped name becomes a new, empty variable|Inspection. Read the first lines|Option Explicit, and declare every variable|OptionExplicit
VAL-02|CWE-457|rely|T|Name that is declared nowhere; it is Empty, counts as 0 and as ""|Run the line and print the name|Declare it, or correct the spelling|UndeclaredVariable
VAL-03|CWE-476|rely|T|Object variable is used while it is Nothing on this path (error 91)|Take the path|Set it first, or check it|ObjectVariableNotSet
VAL-04|CWE-690|rely|T|Result that can be Nothing is used without a check: Find, SelectSingleNode, TryCast and similar|Search for something that is not there|Check with Is Nothing before the first use|ExcelMemberMayReturnNothing
VAL-05|CWE-476|rely|T|Check for Nothing and use of the object joined with And; both sides always run before .NET, and with And in .NET|Pass Nothing|Two nested If, or AndAlso in .NET|
VAL-06|CWE-476|rely|T|Null from a database or registry stored in a String, number or date (error 94, or a crash with DBNull)|Read a row where the field is empty|Check IsNull or IsDBNull, or give a default|
VAL-07|CWE-697|rely|T|Compared with = Null or <> Null; the answer is always Null and never True|Run both cases|IsNull(x)|
VAL-08|CWE-480|rely|T|Object assigned without Set; the default value is copied, or error 91 or 450 comes|Run the line and look at TypeName|Set x = ...|ObjectVariableNotSet
VAL-09|CWE-480|rely|T|Set used for a value that is no object (error 424)|Run the line|Leave Set out|
VAL-10|CWE-908|rely|T|Function has a path that never sets its result; the caller gets 0, "" or Nothing|Take that path|Set the result on every path|NonReturningFunction
VAL-11|CWE-704|rely|I|As on the last name only: Dim a, b As Long makes a a Variant|Inspection. Read the line|A type for each name|MultipleDeclarations
VAL-12|CWE-697|rely|T|Text compared with a number; "10" is smaller than "9" as text, and Variants compare by their type|Compare "10" with "9" and with 9|Convert both sides first|
VAL-13|CWE-704|rely|T|+ joins texts or adds, depending on what is inside; Null makes everything Null|Pass "1" and 2, and Null|& for texts, CDbl or CLng for numbers|
VAL-14|CWE-480|rely|T|Not on a number gives a number that is still True: Not 1 is -2|Pass 1 and 2|x = 0, or CBool first|
VAL-15|CWE-697|rely|T|True compared with 1, or a truth value from another system compared with True; True is -1 here|Pass 1 and -1|<> 0, or CBool|
VAL-16|CWE-665|rely|T|IsMissing on an Optional with a type; it is always False|Leave the argument out|A default value, or Optional as Variant|IsMissingOnInappropriateArgument
VAL-17|CWE-628|rely|T|Argument passed ByRef without saying so, and the procedure changes it; the variable of the caller changes too|Call it twice with the same variable|ByVal, or a result|ImplicitByRefModifier
VAL-18|CWE-783|rely|T|a = b = c or a < b < c does not compare three values|Run the cases at the border|a = b And b = c|
VAL-19|CWE-704|rely|T|Date or number changed by hidden conversion between text and value|Run it with another regional setting|Convert on purpose, with a fixed format|
VAL-20|CWE-480|rely|T|IIf or Choose runs all its parts, also the one that must not run, such as a division by zero|Pass the value that the condition protects against|If ... Then ... Else, or If() in .NET|
VAL-21|CWE-665|rely|T|Value kept from an earlier call: Static or module variable is not reset, or Dim in a loop is taken for a reset|Call it twice|Set it at the start|
VAL-22|CWE-484|rely|T|Select Case without Case Else for a value from a device, a user or a file|Pass a value that is not in the list|Case Else with a safe answer|
VAL-23|CWE-595|rely|T|Objects compared with = instead of Is; the default values are compared, or error 438 comes|Compare two objects with the same value|Is|
VAL-24|CWE-697|rely|T|IsEmpty or IsNull asked about a variable that has a type; the answer is always False|Pass "" and 0|= "", or Len(x) = 0|
VAL-25|CWE-628|rely|T|Brackets around the only argument of a call: Foo (x) hands over a copy, or the default value of an object|Look at TypeName inside of the procedure|Foo x, or Call Foo(x)|
NUM-01|CWE-190|rely|T|Integer calculation goes above 32767 (error 6), also with constants such as 24 * 3600|Run it with real sizes|Long, or CLng on the first value|IntegerDataType
NUM-02|CWE-190|rely|T|Row number, file size, counter or time in ms kept in an Integer; it ends at 32767|Use 40000 rows or more|Long|IntegerDataType
NUM-03|CWE-369|rely|T|Division by a value that can be zero (error 11), or a result that is not a number in .NET|Pass zero|Check it first, and say what the result is then|
NUM-04|CWE-682|rely|T|CInt, CLng and Round round halves to the even number: 2.5 becomes 2|Convert 0.5, 1.5 and 2.5|Say how to round, such as Int(x + 0.5)|
NUM-05|CWE-1077|rely|T|Decimal numbers compared with = or <>|Compare 0.1 + 0.2 with 0.3|Abs(a - b) < tolerance|
NUM-06|CWE-682|rely|T|For with a decimal step; the number of rounds is not certain|Count the rounds from 0 to 1 with 0.1|Count with Long, and calculate the value|
NUM-07|CWE-681|rely|T|\ or Mod cuts decimal numbers to whole ones first|7.9 \ 2.6 and 5.5 Mod 2|/ with Int, or whole numbers|
NUM-08|CWE-196|rely|T|&H8000 to &HFFFF is a negative Integer: &HFFFF is -1, and And with a Long keeps the wrong bits|Print &HFFFF|&HFFFF&|
NUM-09|CWE-20|rely|T|Text from outside turned into a number without a check (error 13)|Pass text that is no number|IsNumeric or TryParse, then the range|
NUM-10|CWE-20|rely|T|Val stops at the first strange sign and knows only the point: Val("1,5") is 1, and bad text is 0|Pass "1,5", "" and "abc"|CDbl after IsNumeric, with a rule for the decimal sign|
NUM-11|CWE-20|rely|T|IsNumeric taken as proof: it accepts "1e5", "&H10", "$5" and "(3)"|Pass these texts|Check the signs and the range too|
NUM-12|CWE-190|rely|T|Large value written to Byte or Integer without a check; error 6, or wrong bytes with RemoveIntegerChecks|Pass 256 and 70000|Check the range first|
NUM-13|CWE-783|rely|T|-2 ^ 2 is -4, and Not a = b means Not (a = b): order of operators differs from what the line suggests|Run the line|Brackets|
NUM-14|CWE-682|rely|T|Currency, Single and Double mixed; digits get lost|Add 0.01 many times|Currency or Decimal for money, Double for measured values|
NUM-15|CWE-338|expose|T|Rnd without Randomize; the same numbers come after each start|Start it twice|Randomize, and a secure source for keys|
NUM-16|CWE-681|rely|T|Result of / stored in a whole number; it is rounded, not cut|Use 5 / 2 and 7 / 2|\ to cut, or say how to round|
NUM-17|CWE-682|rely|T|Loop variable used after the loop; it is one step too far when the loop ran to its end|Search for something that is not there|A variable of its own for the result|
NUM-18|CWE-190|rely|T|For with a Byte to 255 or an Integer to 32767; Next goes one further (error 6)|Run it to the end|Long|
TIM-01|CWE-682|rely|T|Timer used for a waiting time; it goes back to 0 at midnight and the loop never ends|Start it at 23:59:58|Handle the step back, or GetTickCount with its overflow|
TIM-02|CWE-1339|rely|T|Date read from text; day and month change places on another computer|Read 03/04/2026 with two regional settings|DateSerial, or yyyy-mm-dd|
TIM-03|CWE-1339|rely|T|Date joined into SQL, a file name or a message in the format of this computer|Run it with another regional setting|Format(d, "yyyy-mm-dd hh:nn:ss")|
TIM-04|CWE-835|rely|T|Waiting loop without DoEvents or Sleep; the screen freezes and one processor is busy|Run it and click|A timer event, or Application.OnTime|
TIM-05|CWE-682|rely|T|Now, Date and Time read separately; around midnight they do not belong together|Run it at midnight|Read Now once|
TIM-06|CWE-1339|rely|T|m and n mixed up in Format, or hh without AM/PM|Format 10:05|n for minutes|
TIM-07|CWE-682|rely|T|DateDiff counts borders, not full units: 23:59 to 00:01 is one day|Use two times around midnight|Count in seconds and divide|
TIM-08|CWE-682|rely|T|Local time used for order or length; it jumps with summer time and when the clock is set|Set the clock back during the run|UTC, or a running counter|
TIM-09|CWE-1339|rely|T|Year with two digits; 30 becomes 1930 and 29 becomes 2029|Use 29 and 30|Four digits|
TIM-10|CWE-190|rely|T|GetTickCount compared directly; it turns negative after 24.9 days and starts again after 49.7|Use values on both sides|Difference with overflow in mind, or GetTickCount64|
TIM-11|CWE-1322|rely|T|Sleep or Application.Wait in the code of a screen or macro; nothing else runs, alarms included|Click while it waits|A timer event|
TXT-01|CWE-1339|rely|T|Number joined into SQL, a file or a command with the decimal sign of this computer|Run it with a decimal comma|Str, or ToString with InvariantCulture|
TXT-02|CWE-178|rely|T|Texts compared without regard to Option Compare; capital letters count here and not there|Compare "Pump" with "PUMP" in both settings|StrComp with vbTextCompare or vbBinaryCompare|
TXT-03|CWE-625|rely|T|Like with text from outside as the pattern; * ? # and [ have a meaning|Pass "*"|Replace the signs, or InStr|
TXT-04|CWE-126|rely|T|Mid, Left or Right with a length that can be negative or 0 (error 5)|Pass a text without the separator|Check the result of InStr first|
TXT-05|CWE-176|rely|T|Asc, Chr or a file written with the character set of this computer; other letters become ?|Use ä, Ω and 中|AscW, ChrW, and UTF-8|
TXT-06|CWE-193|rely|T|Fixed-length text or a buffer of an API used without cutting it at the end sign|Compare it with the short text|Left$(s, n), or cut at Chr(0)|
TXT-07|CWE-20|rely|T|CSV line split with Split; a comma in quotes or a missing field moves all values|Read "a,b" with a comma in quotes, and a short line|A real reader, and check the number of fields|
TXT-08|CWE-407|rely|T|Text built with & in a loop over many rows; the time grows with the square|Run 1,000 and 50,000 rows|Join, or StringBuilder|
TXT-09|CWE-1333|expose|T|RegExp with nested repeats on text from outside|Pass a long text that almost fits|A simpler pattern, and a limit on the length|
COL-01|CWE-129|rely|T|Index from outside or calculated, without a check (error 9)|Pass 0, -1 and a large number|Compare with LBound and UBound|
COL-02|CWE-193|rely|T|Loop starts or ends at a fixed number instead of LBound and UBound|Run it with Option Base 1, and with Array and Split|LBound(a) To UBound(a)|
COL-03|CWE-824|rely|T|Dynamic array is used before ReDim, also with UBound (error 9)|Take the path without ReDim|ReDim first, or a flag|
COL-04|CWE-665|rely|T|ReDim without Preserve in a loop; everything before is lost|Look at the first element|ReDim Preserve, best in larger steps|
COL-05|CWE-834|rely|T|Items removed from a Collection, list or rows while the loop counts up; the next one is skipped|Remove two that follow each other|Loop backwards|
COL-06|CWE-754|rely|T|Key of a Collection or Dictionary read or added without a check; error 5 or 457, or a new empty entry in a Dictionary|Ask for a missing key, and add one twice|Exists, or handle the error|
COL-07|CWE-129|rely|T|Item of Split read without checking how many there are|Pass a text without the separator|UBound first|
COL-08|CWE-193|rely|T|Last element left out, or one too many: To Count - 1 in a list from 1, or To Count in a list from 0|Use a list with one item|Know where the list starts|
COL-09|CWE-1284|rely|T|Array size from outside without a limit|Pass 100 million|Check the size first|
COL-10|CWE-662|rely|T|Array or collection is changed while For Each runs over it|Add an item inside the loop|Collect first, change after|
ERR-01|CWE-391|rely|T|On Error Resume Next stays on for the rest of the procedure; every later error is lost|Make a later line fail|On Error GoTo 0 right after the one line|UnhandledOnErrorResumeNext
ERR-02|CWE-390|rely|T|Error is ignored: Err is never read after On Error Resume Next|Make the line fail|Read Err.Number after each line that can fail|UnhandledOnErrorResumeNext
ERR-03|CWE-390|rely|T|Handler that does nothing, or only Resume Next|Make the line fail|Say what happened, and go to a safe state|
ERR-04|CWE-705|rely|T|Normal run falls into the error handler, because Exit Sub is missing before it|Run it without an error|Exit Sub or Exit Function before the label|
ERR-05|CWE-835|rely|T|Resume tries the same line again without an end|Make the line fail for good|Count the attempts|
ERR-06|CWE-755|rely|T|Error inside of the handler; it is not caught any more and ends the program|Make the handler fail|Keep handlers simple, and clean up with care|
ERR-07|CWE-754|rely|T|File, network, device or database is used in an event procedure without any error handling; in a compiled program the error ends it|Take the file or server away|A handler in each event procedure|
ERR-08|CWE-393|rely|T|If with a condition that fails under On Error Resume Next; the lines inside then run|Make the condition fail|Work out the condition first, and check Err|
ERR-09|CWE-252|rely|T|Err checked after a call that resets it, or after On Error, which clears it|Make the first line fail|Copy Err.Number at once|
ERR-10|CWE-209|expose|I|Err.Description, path or SQL text shown to every user or sent to a browser|Inspection. Read the line|Short message for the user, details in the log|
ERR-11|CWE-460|rely|T|Settings are not put back after an error: EnableEvents, Calculation, Interactive, Cursor|Make a line fail and look at the setting|Put them back in the exit part that every path takes|
ERR-12|CWE-396|rely|T|Catch without a type, or Catch ex As Exception, with nothing done|Make it fail|Catch what you expect, report the rest|CA1031
ERR-13|CWE-248|rely|T|Err.Raise with a number that Windows or VBA uses, or without vbObjectError; callers take it for another error|Raise it and read the number|vbObjectError + 512 + n|
ERR-14|CWE-584|rely|T|Return, Exit Sub or Throw loses the first error: Throw ex, or an error raised in Finally|Read the stack trace|Throw without ex|CA2200
ERR-15|CWE-705|rely|I|End, or Stop left in released code; End stops everything at once, without closing files or outputs|Inspection. Read the line|A clean way out; remove Stop|StopKeyword
ERR-16|CWE-691|rely|I|GoTo jumps into a loop, back over many lines, or GoSub without Return|Inspection. Follow the jump|Loops and procedures|
ERR-17|CWE-1069|rely|T|Error number checked for one value only; all others go on as success|Raise another number|Case Else that reports|
ERR-18|CWE-755|rely|T|Handler left with GoTo instead of Resume; the next error is not caught any more|Make it fail twice|Resume label|
OBJ-01|CWE-404|rely|T|Excel, Word or another program started with CreateObject and never told to quit; it stays in memory|Run it and look at the list of processes|Quit in the part that every path takes, then Set to Nothing|
OBJ-02|CWE-772|rely|T|Recordset, connection or COM object is not closed on every path|Make a line fail and count the connections|Close in the exit part that every path takes|
OBJ-03|CWE-401|rely|T|Two objects hold each other; neither is ever freed before .NET|Create and drop them 10,000 times|A method that cuts the link|
OBJ-04|CWE-665|rely|T|As New: the object comes back by itself, and Is Nothing is never True|Set it to Nothing and check it|Dim, then Set ... = New|SelfAssignedDeclaration
OBJ-05|CWE-440|rely|T|Late binding: name of a member is checked only when it runs (error 438)|Call the member|Early binding, or a test for each member|
OBJ-06|CWE-1188|rely|T|Default member used without its name; changes of the object change the result|Print TypeName and the value|Write .Value or the name|ImplicitDefaultMemberAccess
OBJ-07|CWE-662|rely|T|Two points in one COM line of .NET leave hidden references; Excel does not close|Run it and look at the processes|One variable per object, and release each|
OBJ-08|CWE-672|rely|T|Object is used after Close, Quit or Set to Nothing|Run the line|Order of the lines|
RES-01|CWE-772|rely|T|File opened with Open or OpenTextFile and not closed on every path|Make a line fail and open it again|Close in the exit part that every path takes|
RES-02|CWE-694|rely|T|Fixed file number: Open ... As #1; it is taken when another part uses it (error 55)|Call it while another file is open|FreeFile|
RES-03|CWE-404|rely|T|Close or Reset without a number closes the files of all other parts too|Open two files and close one|Close with its number|
RES-04|CWE-400|rely|T|Collection, array or list box grows for as long as the program runs|Run it for a day, or 100,000 rounds|An upper limit|
RES-05|CWE-401|rely|T|Forms or controls loaded again and again, or Unload without Set to Nothing|Open and close it 1,000 times|Unload, then Set ... = Nothing|
RES-06|CWE-404|rely|T|Handle of Windows (GDI, file, registry, library) is not given back|Count the handles in the task list|The matching Close, Delete or Release call on every path|
RES-07|CWE-404|rely|T|IDisposable of .NET without Using or Dispose|Make it fail and count the handles|Using ... End Using|CA2000
RES-08|CWE-459|rely|T|Temporary file is left behind, or its name can be guessed|Run it twice and look at the folder|Random name, and Kill in the exit part|
RES-09|CWE-1284|rely|T|Record of a random file does not fit the Type: Len missing or wrong, or text without a fixed length|Write two records and read them back|Len = Len(record), and String * n|
RES-10|CWE-667|rely|T|Shared file is written without Lock, so two users mix their lines|Write from two copies at once|Lock Write, and try again when it is taken|
EVT-01|CWE-674|rely|T|DoEvents or a dialog lets the same event start again before it ends|Click twice while it runs|A flag, or disable the button|
EVT-02|CWE-674|rely|T|Change event writes to its own sheet or control and starts itself again|Change one cell|EnableEvents = False with a safe way back, or a flag|
EVT-03|CWE-662|rely|T|Timer event can run while the last one is not finished, or stays on during a dialog|Make one round longer than the interval|Switch the timer off first, on again at the end|
EVT-04|CWE-190|rely|T|Interval of a VB6 Timer above 65535, or 0, which switches it off|Set 70000|Count shorter rounds|
EVT-05|CWE-772|rely|T|Application.OnTime is never cancelled; it opens the closed workbook again|Close the workbook and wait|Cancel it with the same time in BeforeClose|
EVT-06|CWE-567|rely|T|Screen or shared data changed from another thread in .NET without Invoke or SyncLock|Run it many times|Invoke, or SyncLock|
EVT-07|CWE-833|rely|T|.Result, .Wait() or GetAwaiter().GetResult() on the thread of the screen|Run it from a click|Await|
EVT-08|CWE-248|rely|T|Async Sub that is no event; its errors end the program|Make it fail|Async Function As Task|
EVT-09|CWE-662|rely|T|Task or thread started and never waited for; its error is lost|Make it fail|Await it, or report its errors|
EVT-10|CWE-772|rely|T|AddHandler without RemoveHandler on an object that lives longer|Create it 10,000 times|RemoveHandler when it closes|
EVT-11|CWE-362|rely|T|Two copies of the program run at the same time and write the same file or device|Start it twice|App.PrevInstance, or a named Mutex|
EVT-12|CWE-1322|rely|T|SendKeys or AppActivate steers another window; the keys go to whatever is in front|Click another window while it runs|The functions or files of the other program|
NAT-01|CWE-704|rely|I|Declare without PtrSafe, or Long for a pointer or handle; it does not run, or crashes, in 64-bit Office|Inspection. Read the declaration|PtrSafe and LongPtr|
NAT-02|CWE-131|rely|T|Buffer for an API is shorter than the length that is given, or was never filled with Space$ or String$|Run it with a long result|Space$(n), and the same n|
NAT-03|CWE-476|rely|T|Result of an API is not checked|Make the call fail|Check it, and read Err.LastDllError at once|
NAT-04|CWE-252|rely|T|GetLastError called through Declare; VB itself has already changed it|Make the call fail and compare|Err.LastDllError, or Marshal.GetLastWin32Error|
NAT-05|CWE-822|expose|T|Pointer functions: VarPtr, StrPtr, ObjPtr, CopyMemory or RtlMoveMemory with a calculated address or length|Use the borders of the length|A safe way, or check the length first|
NAT-06|CWE-628|rely|T|Declared types do not fit the DLL: String for a W function, ByRef and ByVal mixed up, Boolean for BOOL, Integer for int|Compare with the documentation of the DLL|The types of the documentation|
NAT-07|CWE-825|rely|T|AddressOf for a callback or hook; the program ends when the form is closed or the code is stopped|Close it while the hook is on|Take the hook off before anything closes|
NAT-08|CWE-427|expose|I|DLL without a folder, or from the current folder; another file of the same name can be loaded|Inspection. Read the declaration and the folder|Full path, or a folder that only administrators can write|
NAT-09|CWE-782|expose|I|Functions that run code in memory or in another program: VirtualAlloc, WriteProcessMemory, CreateRemoteThread, CallWindowProc with data|Inspection. Read why it is there|Remove it, or have a person approve the reason|
NAT-10|CWE-623|expose|I|ActiveX control of a web page or form that is marked as safe, or unsigned OCX that is loaded|Inspection. Read the control and its source|A signed one, or without ActiveX|
NAT-11|CWE-114|run|T|Library loaded with a name from outside: LoadLibrary, regsvr32, Assembly.LoadFrom|Pass another path|A fixed list|
NAT-12|CWE-704|rely|T|HiWord, LoWord or colors calculated with \ or And on signed numbers|Use values above &H7FFF|Mask before and after|
CMD-01|CWE-78|run|T|Command line for Shell, Run or Exec built with text from outside|Pass text with a space, a quote and &|Fixed program, list of allowed values|
CMD-02|CWE-78|run|T|cmd /c, PowerShell or another interpreter with text from outside|Pass & and a harmless command|Call the program directly|
CMD-03|CWE-88|run|T|Argument from outside can become an option of the program|Pass text that begins with - or /|Allowed values, quotes, and --|
CMD-04|CWE-428|expose|T|Path with a space and without quotes in Shell or Run; C:\Program.exe runs instead|Put a harmless program at that place on a test computer|Quotes around the path|
CMD-05|CWE-426|expose|T|Program started by its name only; the one in the current folder can win|Put a harmless program of that name in the folder|Full path|
CMD-06|CWE-95|run|T|Execute, ExecuteGlobal, Eval, Application.Run or ScriptControl with text from outside|Pass an expression with a harmless mark|A table of allowed actions|
CMD-07|CWE-94|run|T|Code or class chosen by outside text: CreateObject, GetObject, CallByName, Activator.CreateInstance|Pass another class name|A fixed list|
CMD-08|CWE-494|run|T|Downloaded file or script is run without a check|Serve another harmless file|HTTPS, signature or hash, then run|
CMD-09|CWE-252|rely|T|Shell goes on at once; the next line needs a result that is not there yet|Make the program slow|Run with wait, or WaitForSingleObject|
CMD-10|CWE-912|expose|I|Hidden window, PowerShell with an encoded command, or a switch that goes around the rules for scripts|Inspection. Read why|Show it, and sign the script|
CMD-11|CWE-829|expose|I|Code written into VBProject, Normal.dot or another workbook while it runs|Inspection. Read why|An add-in with a signature|
CMD-12|CWE-250|expose|I|Program started with administrator rights, or password for runas in the code|Inspection. Read the line|A service or task with only the rights that it needs|
CMD-13|CWE-643|run|T|LDAP filter or XPath built with text from outside|Pass text with ( and *, or with a quote|Escape the signs, or allowed values|
SQL-01|CWE-89|run|T|SQL built with text from outside|Pass text with a quote|Parameters: ADODB.Command, or SqlCommand with Parameters|CA2100
SQL-02|CWE-89|run|T|SQL built with & and a variable; one quote in the text breaks it|Pass O'Brien|Parameters|CA2100
SQL-03|CWE-89|run|T|Only quotes are doubled; numbers without quotes, LIKE and names stay open|Pass text in the place of a number|Parameters, and allowed values for names|
SQL-04|CWE-89|run|T|Name of a table, column or sort order from outside|Pass another name|A fixed list|
SQL-05|CWE-89|run|T|Criteria of DLookup, Filter, FindFirst or RowSource built with text|Pass text with a quote|Double the quotes with one function, or a parameter query|
SQL-06|CWE-662|rely|T|Several changes that belong together, without a transaction|Break off after the first one|BeginTrans, CommitTrans and RollbackTrans|
SQL-07|CWE-252|rely|T|Execute without dbFailOnError, or the number of changed rows is not checked|Change a row that is locked or not there|dbFailOnError, and RecordsAffected|
SQL-08|CWE-754|rely|T|Record read without checking EOF|Search for something that is not there|If Not rs.EOF|
SQL-09|CWE-1073|rely|I|Query inside of a loop|Inspection. Count the queries|One query with a join|
SQL-10|CWE-1049|rely|T|SELECT *, or all rows read to find one|Use a large table|Columns by name, and WHERE|
SQL-11|CWE-862|rely|T|DELETE or UPDATE without WHERE, or WHERE that can be empty|Run it on a copy|WHERE that is never empty|
SQL-12|CWE-471|expose|I|DoCmd.SetWarnings False hides every question and error of Access|Inspection. Read the line|CurrentDb.Execute with dbFailOnError|
SQL-13|CWE-319|expose|I|Connection without encryption, or one that trusts every certificate|Inspection. Read the connection text|Encrypt=yes and a checked certificate|
SQL-14|CWE-250|expose|I|Connection as sa, root or administrator|Inspection. Read the connection text|An account with only the rights that it needs|
SQL-15|CWE-276|expose|I|Access or Jet file as a database for several users: open share, no rights, password of the file in the code|Inspection. Read the path|A database server with accounts|
SQL-16|CWE-567|rely|T|Read, change and write back without a lock; the change of another user is lost|Run two at the same time|One UPDATE, or a check of the old value|
SQL-17|CWE-78|run|I|SQL that starts programs of the server: xp_cmdshell, sp_OACreate, OPENROWSET|Inspection. Read why|Remove it, and keep it switched off|
FIL-01|CWE-22|run|T|Path built with text from outside|Pass ..\ and a full path|Check the full path against the folder|
FIL-02|CWE-73|run|T|File name from outside is deleted, copied, moved or overwritten|Pass another name|A fixed list, or a check of the folder|
FIL-03|CWE-367|rely|T|Dir or FileExists first, then use; the file can change in between|Remove it between the two lines|Open it, and handle the error|
FIL-04|CWE-693|rely|T|ChDir or a path without a folder; the current folder changes with every file dialog|Open a dialog first|ThisWorkbook.Path, App.Path or a full path|
FIL-05|CWE-732|expose|I|Program, script or settings in a folder that every user can write|Inspection. Read the path and its rights|Program Files, or rights for administrators only|
FIL-06|CWE-459|rely|T|File overwritten in place; when it breaks off, both versions are gone|Stop it in the middle|Write a new file, then rename it|
FIL-07|CWE-706|rely|T|Kill or DeleteFile with * or a folder variable that can be empty|Run it on a copy with an empty variable|Full name, and check that it is not empty|
FIL-08|CWE-834|rely|T|Folder read with Dir inside of a loop that uses Dir itself|Use two folders|Collect the names first|
FIL-09|CWE-434|expose|T|Uploaded or received file is stored under its own name and type|Upload a harmless .asp or .vbs|New name, allowed types, folder without scripts|
FIL-10|CWE-1284|rely|T|File read without checking its size, end or number of fields|Read an empty, a cut off and a huge file|Check LOF, EOF and the number of fields|
NET-01|CWE-319|expose|I|Password, setpoint or data sent over HTTP, FTP or Telnet without encryption|Inspection. Read the address|HTTPS, SFTP or a VPN|
NET-02|CWE-295|expose|I|Errors of the certificate are ignored: Option 4 of ServerXMLHTTP or WinHttp, or a callback that returns True|Inspection. Read the line|Check the certificate; add your own CA to Windows|CA5359
NET-03|CWE-327|expose|I|Old TLS or SSL version is set, or an old component that knows no TLS 1.2|Inspection. Read the line and the component|Let Windows choose; TLS 1.2 or later|CA5364
NET-04|CWE-400|rely|T|Request without a time limit, or synchronous on the thread of the screen|Use a server that never answers|setTimeouts, and an answer for the user|
NET-05|CWE-252|rely|T|Status of the answer is not checked; an error page is read as data|Answer with 500 and with 302|If .Status = 200, then check the content|
NET-06|CWE-346|expose|T|Winsock or TcpListener accepts every sender|Connect from another computer|List of allowed addresses, login, and a firewall|
NET-07|CWE-1284|rely|T|Data from the network or serial line is taken as one full message|Send half of a message, and two at once|Collect until the length or end sign, with a time limit|
NET-08|CWE-918|run|T|Address of a request comes from outside|Pass an address on this computer|A fixed list|
NET-09|CWE-319|expose|I|Mail server gets the login without encryption, or takes mail without one|Inspection. Read the settings of the mail|TLS, and an account for this only|
WEB-01|CWE-79|run|T|Text from outside goes into the page without encoding|Pass <b>x</b>|Server.HTMLEncode|
WEB-02|CWE-20|expose|T|Request read without saying where from: Request("id") also takes cookies|Send the value as a cookie|Request.Form or Request.QueryString|
WEB-03|CWE-352|expose|T|Change with a GET request, or without a token against foreign pages|Send it from another page|POST with a token of the session|
WEB-04|CWE-862|expose|T|Page that changes something does not check the login|Call it without a login|One check, included first in every page|
WEB-05|CWE-601|run|T|Redirect to an address from outside|Pass another address|Fixed targets|
WEB-06|CWE-613|expose|T|Session number stays the same after the login, or there is no logout|Compare it before and after|Session.Abandon and a new session|
WEB-07|CWE-209|expose|I|Errors are shown to the browser|Inspection. Read the settings|Own error page, details in the log|
WEB-08|CWE-538|expose|I|Code or data in a file that the server gives out as text: .inc, .bak, .old, .mdb, .txt|Inspection. Ask the test server for it|.asp for includes, and data outside of the web folder|
WEB-09|CWE-614|expose|I|Cookie without Secure and HttpOnly|Inspection. Read the line|Both flags, and SameSite|
WEB-10|CWE-113|run|T|Text from outside in a header, cookie or mail address|Pass a line break|Remove line breaks|
WEB-11|CWE-434|run|T|Server.Execute, Server.Transfer or an include with a name from outside|Pass another page|A fixed list|
WEB-12|CWE-567|rely|T|Application variable changed without Application.Lock, or an object kept in Session or Application|Use two browsers|Lock and Unlock, and no objects|
WEB-13|CWE-79|run|I|HTA or VBScript in a page: runs with the rights of the user, or only in Internet Explorer|Inspection. Read who opens it|A web page without VBScript|
WEB-14|CWE-841|expose|T|Check of the login only shows a message, or Redirect goes on with False; the rest of the page still runs|Call it without a login and look at the whole answer|Response.End after it|
WEB-15|CWE-400|rely|T|Page may run very long or read any amount: ScriptTimeout, BinaryRead(Request.TotalBytes)|Send a large request|A limit|
WEB-16|CWE-942|expose|I|Every other site may read the answers: Access-Control-Allow-Origin with *|Inspection. Read the header|A list of allowed sites|
WSH-01|CWE-477|rely|I|VBScript is needed: a feature that Windows will switch off and then remove|Inspection. List who uses it|Plan the change to PowerShell or a program|
WSH-02|CWE-506|expose|I|Encoded or scrambled script: .vbe, long Chr() rows, Execute with a decoded text|Inspection. Decode it as text, never run it|Plain source, signed|
WSH-03|CWE-693|expose|I|Script is started from a place that users can write|Inspection. Read the path and its rights|A folder that only administrators can write|
WSH-04|CWE-522|expose|I|Password for net use, MapNetworkDrive or a remote WMI connection in the script|Inspection. Read the line|Account of the task, or a managed one|
WSH-05|CWE-693|expose|I|Script changes protection of Windows: firewall, Defender, UAC, macro settings, services|Inspection. Read why|Group policy, with a named approval|
WSH-06|CWE-390|rely|T|Script gives no exit code after an error; the scheduled task shows success|Make it fail and read the code|WScript.Quit with a number|
WSH-07|CWE-662|rely|T|MsgBox, InputBox or WScript.Echo in a script that runs without a person; it waits for ever|Run it as a task|A log, or //B and //T|
WSH-08|CWE-835|rely|T|WMI event loop or endless script without a way to stop it|Run it for a day|A stop file, or a service|
WSH-09|CWE-79|run|T|WMI query or path built with text from outside|Pass text with a quote|Allowed values|
WSH-10|CWE-506|expose|I|Script makes itself start again: Run key, startup folder or a scheduled task|Inspection. Read why|Set up by an administrator, with a note|
OFF-01|CWE-506|expose|I|Macro starts by itself: Workbook_Open, Auto_Open, Document_Open, AutoExec and similar|Inspection. Read what it does|A button, or a signed add-in|
OFF-02|CWE-912|expose|I|Stored code differs from the source: names in the compiled part are missing in the source|Inspection. Compare the two with this tool, never run it|Take the file out of use, and find who changed it|
OFF-03|CWE-912|expose|I|Module is hidden from the editor, or is not listed in the project|Inspection. Read the list of streams|Find out why, and use a clean copy|
OFF-04|CWE-477|expose|I|Excel 4 macro sheet (XLM)|Inspection. Read the sheet|Remove it, and switch these macros off|
OFF-05|CWE-656|expose|I|Password of the VBA project taken as protection; it only hides, and is removed in minutes|Inspection. Read the project settings|Rights on the file, and a signature|
OFF-06|CWE-347|expose|I|Macros without a signature|Inspection. Read the file|Sign them, and allow only signed macros|
OFF-07|CWE-693|expose|I|Macro security is lowered: AutomationSecurity, VBAWarnings, AccessVBOM or a trusted folder set by code|Inspection. Read the line|Leave it to group policy|
OFF-08|CWE-829|expose|I|Template, object or picture is loaded from another place when the file opens|Inspection. Read the links|Remove the link|
OFF-09|CWE-912|expose|I|Object is packed into the file, such as a program or script|Inspection. Read what it is|Remove it|
OFF-10|CWE-1188|rely|T|Range, Cells, Sheets or Rows without saying which sheet or workbook; the active one is used|Run it while another sheet or workbook is active|ThisWorkbook.Worksheets("name").Range(...)|ImplicitActiveSheetReference
OFF-11|CWE-1188|rely|T|ActiveWorkbook, ActiveSheet, Selection or Activate decides what is changed|Click another window while it runs|Variables for workbook and sheet|
OFF-12|CWE-193|rely|T|Last row found with End(xlDown), UsedRange or a fixed number; empty rows and 65536 break it|Use an empty row in the middle, and one filled row|Cells(Rows.Count, 1).End(xlUp), or a table|
OFF-13|CWE-754|rely|T|Find without LookIn, LookAt and MatchCase; it uses what a person searched last|Search by hand with other settings first|Give all three|
OFF-14|CWE-754|rely|T|VLookup, Match or WorksheetFunction without handling the error when nothing is found|Search for something that is not there|Application.Match and IsError|ApplicationWorksheetFunction
OFF-15|CWE-697|rely|T|VLookup or Match without the exact option; it gives a neighbor|Use an unsorted list|False or 0 as the last argument|
OFF-16|CWE-391|expose|T|DisplayAlerts = False: files are overwritten and sheets deleted without a question|Run it on a copy|Check first, and switch it on again at once|
OFF-17|CWE-693|rely|T|Cell holds an error, text or nothing, and the code calculates with it (error 13)|Use #N/A, text and an empty cell|IsError and IsNumeric first|
OFF-18|CWE-94|run|T|Text from outside written into a cell can become a formula|Pass text that begins with =|A leading apostrophe, or NumberFormat = "@"|
OFF-19|CWE-829|expose|I|Workbook opened by code with its links and macros on|Inspection. Read the arguments of Open|UpdateLinks:=0, ReadOnly:=True, and macros off|
OFF-20|CWE-656|expose|I|Sheet or workbook password in the code|Inspection. Read the line|Rights on the file|
OFF-21|CWE-1093|rely|I|Reference to a library that is missing on other computers, or to a fixed Office version|Inspection. Read the references|Late binding, or a check at the start|
OFF-22|CWE-829|expose|I|Mail is sent by code, or files are attached, without a person seeing it|Inspection. Read what is sent and to whom|.Display instead of .Send|
OFF-23|CWE-506|expose|I|Path or mail address of a person, server or customer in the file|Inspection. Read the text|A setting outside of the file|
OFF-24|CWE-460|rely|T|Unprotect without Protect on every path; the sheet stays open after an error|Make a line fail and look at the sheet|Protect again in the exit part|
OFF-25|CWE-662|rely|T|Copy, Paste and Select over the clipboard; a person who copies something at that moment changes the result|Copy something else while it runs|target.Value = source.Value|
OFF-26|CWE-1050|rely|T|Cells are read or written one by one in a long loop|Measure it with 100 and 50,000 rows|Read and write the whole range as an array|
OFF-27|CWE-628|rely|T|SaveAs without FileFormat; the content does not fit the ending, or macros are lost|Open the new file|FileFormat|
XLS-01|CWE-682|rely|I|Formula gives an error now: #REF!, #DIV/0!, #N/A, #NAME? or #VALUE!|Inspection. Open the cell|Correct it, or IFERROR with a clear text|
XLS-02|CWE-682|rely|I|One cell in a row or column of equal formulas is different|Inspection. Compare it with its neighbors|The same formula, or a note why|
XLS-03|CWE-682|rely|I|Number typed over a formula|Inspection. Compare it with its neighbors|The formula again, and a lock on the cell|
XLS-04|CWE-1106|rely|I|Number without a name inside of a formula, such as a factor, limit or offset|Inspection. Read the formula|A cell with name and unit|
XLS-05|CWE-829|rely|I|Formula or link to another workbook|Inspection. Read the link|The data in this file, or a checked import|
XLS-06|CWE-497|rely|I|Hidden or very hidden sheet, row or column that formulas use|Inspection. Show it|Visible, or a note on the first sheet|
XLS-07|CWE-732|expose|I|Sheet with limits, setpoints or calculations is not protected|Inspection. Read the protection|Protect it, with only input cells open|
XLS-08|CWE-20|rely|I|Input cell that others calculate with has no data validation|Inspection. Type a text and a huge number|Validation with limits, and stop as the answer|
XLS-09|CWE-682|rely|I|Automatic calculation is off, or iteration is on; values on the screen can be old or not settled|Inspection. Read the settings of the file|Automatic, and formulas without circles|
XLS-10|CWE-681|rely|I|Precision as displayed is on; the digits are cut for good|Inspection. Read the settings of the file|Switch it off|
XLS-11|CWE-697|rely|I|VLOOKUP, HLOOKUP or MATCH without the exact option|Inspection. Read the formula|FALSE or 0, or XLOOKUP|
XLS-12|CWE-704|rely|I|Number stored as text; SUM leaves it out|Inspection. Compare SUM with the cells|Turn it into a number|
XLS-13|CWE-682|rely|I|Units mixed in one column or formula without a conversion: bar and psi, °C and °F, m and ft|Inspection. Read the headings|One unit per column, and named factors|
XLS-14|CWE-94|expose|I|DDE, WEBSERVICE, HYPERLINK, RTD or CALL in a cell reaches out of the file|Inspection. Read the formula|Remove it, or a list of allowed servers|
XLS-15|CWE-522|expose|I|Data connection with a password, or one that refreshes when the file opens|Inspection. Read the connections|Login of the user, refresh by hand|
XLS-16|CWE-710|rely|I|Name points to #REF!, to another file, or is hidden|Inspection. Read the list of names|Remove or correct it|
XLS-17|CWE-193|rely|I|Range of SUM, AVERAGE or MAX leaves out the rows next to it|Inspection. Compare the range with the data|The whole range, or a table|
XLS-18|CWE-682|rely|I|IF, nested many times, or IFERROR that hides every error as 0 or empty|Inspection. Read the formula|A table to look up; show errors|
XLS-19|CWE-682|rely|I|Workbook counts dates from 1904; copied dates are 4 years off|Inspection. Read the settings of the file|1900 dates|
XLS-20|CWE-1059|rely|I|Engineering workbook without version, date, author or list of changes|Inspection. Read the first sheet|A sheet with version, changes and approval|
XLS-21|CWE-682|rely|I|Formula with NOW, TODAY, RAND, OFFSET or INDIRECT in a calculation; the result changes by itself or does not follow moved cells|Inspection. Read the formula|A typed date, or INDEX|
SCD-01|CWE-862|expose|T|Script writes a tag, setpoint or command without checking the rights of the user|Press it as a user without rights|Check the right in the script and in the controller|
SCD-02|CWE-20|rely|T|Value typed by a person or read from a file goes to a tag without a check of the range|Type 0, -1, 99999 and text|Limits in the script and in the controller|
SCD-03|CWE-252|rely|T|Write to a tag is not checked: result, error or read back|Make the write fail|Check LastError or the result, and read it back|
SCD-04|CWE-754|rely|T|Value of a tag is used without looking at its quality or time|Pull the cable of the controller|Quality first, and a clear sign for a bad value|
SCD-05|CWE-778|expose|T|Operator action leaves no record: who, what, old and new value|Do it and look for the record|A record with user, time, old and new value|
SCD-06|CWE-356|rely|T|Dangerous command without a second question|Press it once|A question that names the device and the action|
SCD-07|CWE-1322|rely|T|Long work, waiting or a dialog inside of a screen or runtime script; other scripts and screens wait|Run it and change the screen|Split it, or do it in another program|
SCD-08|CWE-778|rely|T|Alarm is switched off, hidden or acknowledged by a script|Run it and look at the alarm list|A person decides, with a record and an end time|
SCD-09|CWE-662|rely|T|Several tags that belong together are written one by one|Break off in the middle|One write, or a "new data" tag at the end|
SCD-10|CWE-404|rely|I|Database or COM object opened in a script that runs in cycles|Inspection. Count the calls per hour|One place that keeps it, or a longer cycle|
SCD-11|CWE-1106|rely|I|Tag name, station or address built or written in many places|Inspection. Count the places|One list of names|
SCD-12|CWE-754|rely|T|Tag that does not exist, or a mistyped name, gives no error under On Error Resume Next|Rename the tag|Check the object and its last error|
SCD-13|CWE-672|rely|T|Old value stays on the screen when the connection is lost|Stop the server|Show the age, and mark it|
SCD-14|CWE-94|run|T|Script of a screen runs text or a file that operators can change|Change the file with a harmless mark|Code only inside of the project|
SCD-15|CWE-1188|rely|T|Command is stored while the connection is lost, and sent later|Stop the controller, press, start it again|Drop old commands, and tell the operator|
SCD-16|CWE-912|expose|I|Simulation, test mode or a back door for service in a released screen or script|Inspection. Read who can switch it on|Remove it, or show it clearly|
SCD-17|CWE-250|expose|I|Script ends the HMI, opens the desktop, a file window or a browser|Inspection. Read who can press it|Only for service, with a login|
SCD-18|CWE-354|rely|T|Recipe or parameter file goes to a device without checking its name, version, product or completeness|Load the file of another product, and half a file|Check all four before the first write|
SCD-19|CWE-471|rely|I|Batch record, report or operator log is overwritten, or a file that everybody can change|Inspection. Read how the file is opened|Append only, with rights, or a database|
PRT-01|CWE-319|expose|I|Protocol without login or encryption is used from an office program or across zones: Modbus, S7, DDE, OPC DA|Inspection. Read the address and the zone|A protected path, or a gateway with rights|
PRT-02|CWE-284|expose|I|OPC DA over DCOM with rights for everybody|Inspection. Read the settings of DCOM|OPC UA, or rights for one account|
PRT-03|CWE-354|rely|T|Answer is not checked: CRC, length, station, function code or transaction number|Send a wrong one of each|Check all before the value is used|
PRT-04|CWE-400|rely|T|Waiting for an answer without a time limit, or without a limit on attempts|Never answer|A time limit, a count, and a safe state|
PRT-05|CWE-198|rely|T|Bytes or words of a value put together in the wrong order, or signed and unsigned mixed|Send 1.0, 32768 and -1|One tested function for each type|
PRT-06|CWE-193|rely|T|Register number and address mixed up: 40001 is address 0|Read a known register|One place that converts|
PRT-07|CWE-662|rely|T|Several parts use one port or connection at the same time; answers go to the wrong one|Run two requests at once|A queue for each port|
PRT-08|CWE-130|rely|T|Number of registers or length in a frame comes from outside without a check|Ask for 0, 126 and 65535|Limits of the protocol|
PRT-09|CWE-798|expose|I|Fixed address, rack, slot, password or community of a device in the code|Inspection. Read the line|A settings file with rights|
PRT-10|CWE-772|rely|T|Port or connection stays open after an error, or is opened for each value|Make it fail 1,000 times|Close on every path, keep one open|
PRT-11|CWE-940|expose|I|Telnet, FTP or a web page of a device is used by a script with a fixed login|Inspection. Read the line|SSH or SFTP with a key|
PRT-12|CWE-252|rely|T|Errors of each single item in an OPC read or write are not looked at|Write to an item that is not there|Check the array Errors|
PRT-13|CWE-672|rely|T|OPC value for a decision is read from the cache, or without its time|Stop the device and read|Read from the device, or check time and quality|
SAF-01|CWE-1384|rely|I|Program, workbook or script writes to a safety system, a bypass or a force|Inspection. The functional safety person decides|Read only; changes with the tool and process of the safety system|
SAF-02|CWE-691|rely|T|Interlock, trip or limit of protection is calculated in a screen, macro or script|Stop the program and see what protects|In the safety system or controller|
SAF-03|CWE-460|rely|T|Output stays on when an error, a stop or a lost connection ends the procedure|Make each line after the start fail|Off in the part that every path takes, and a watchdog in the controller|
SAF-04|CWE-390|rely|T|On Error Resume Next is on while something is written to a device|Make the write fail|Handle each error, and go to the safe state|
SAF-05|CWE-1287|rely|T|Bad, missing or old value becomes 0 and is then compared with a limit|Give a bad value|Treat it as an alarm|
SAF-06|CWE-1023|rely|T|Condition for a safe state is not complete: a value that is Null, equal or between two limits does nothing|Use each border and Null|A last Else that is the safe state|
SAF-07|CWE-662|rely|T|Two commands that exclude each other can be on together, such as open and close|Send both|One place that decides, and a check in the controller|
SAF-08|CWE-1339|rely|T|Units, scale or offset differ between the code and the device|Send a known value|Unit in the name, one place that converts|
SAF-09|CWE-835|rely|T|Heartbeat goes on from a timer although the work behind it has stopped|Stop only the work|Heartbeat at the end of the work|
SAF-10|CWE-807|expose|T|Value from an office file, mail, web page or AI goes to a plant without a person who releases it|Change the file|Release by a person, limits in the controller|
SAF-11|CWE-1188|rely|T|Start value or value after a restart is dangerous or not known|Restart in each state|A safe start value, and a question|
SAF-12|CWE-778|rely|I|Workbook decides about safety limits, trip points or proof tests without a check by a second person|Inspection. Read the release|Independent check, version and lock|
SAF-13|CWE-1188|rely|T|Something is written to a plant by an event that runs by itself: open, load, change, timer or calculation|Open the file or screen|A person starts it, after a question|
GUI-01|CWE-1322|rely|T|Long work in a click event; the window is frozen and does not show alarms|Run it and click|A timer, DoEvents with a flag, or Async|
GUI-02|CWE-754|rely|T|Text box used without a check for empty, text and range|Leave it empty, type text|Check it before use, and say what is wrong|
GUI-03|CWE-754|rely|T|Cancel of a dialog is treated like an answer|Press Cancel|Check for "", False and vbCancel|
GUI-04|CWE-356|rely|T|Default button of a dangerous question is Yes|Press Enter|vbDefaultButton2|
GUI-05|CWE-549|expose|I|Password box shows the text, or a password is asked with InputBox|Inspection. Look at the form|PasswordChar, or the login of Windows|
GUI-06|CWE-1068|rely|I|Event procedure without its control, or control without a name of its own; the code never runs|Inspection. Compare form and code|Rename or remove it|
GUI-07|CWE-404|rely|T|Window closed with the cross goes around the code that cleans up or asks|Close it with the cross|QueryUnload or FormClosing|
GUI-08|CWE-1110|rely|I|State is shown only by color|Inspection. Look at the screen without color|Text or symbol too|
GUI-09|CWE-400|rely|T|MsgBox in a timer or a loop; windows pile up, or the work stops until somebody clicks|Let it run alone|A line in the window, or a log|
GUI-10|CWE-356|rely|I|Dangerous button reacts to Enter, because it is the default button of the form|Inspection. Read the form|Cancel as the default button|
SEC-01|CWE-798|expose|I|Password, key or token in the code|Inspection. Replace it first|Login of Windows, or a store for secrets|
SEC-02|CWE-798|expose|I|Password inside of a connection text|Inspection. Replace it first|Integrated Security, or a protected setting|
SEC-03|CWE-312|expose|I|Password kept readable in the registry, an INI file, a sheet or a text file|Inspection. Read the place|Do not keep it, or DPAPI|
SEC-04|CWE-257|expose|T|Password "encrypted" with Xor, Chr, Asc, Caesar or a table of its own|Turn it back|Hash for a check, DPAPI for a store|
SEC-05|CWE-214|expose|T|Password on a command line, in an address or in SendKeys|Look at the list of processes|Another way to pass it|
ACC-01|CWE-259|expose|I|Login compared with a fixed text in the code|Inspection. Replace it first|Accounts of Windows or a directory|
ACC-02|CWE-602|expose|T|Rights checked only by hiding a button, sheet or menu|Call the procedure directly|Check inside of the procedure, and on the server|
ACC-03|CWE-290|expose|T|User found by Environ("USERNAME"), computer name or an address; everybody can change it|Set the variable and start it|GetUserName of Windows, or a real login|
ACC-04|CWE-307|expose|T|No limit on wrong logins|Try 100 times|A limit and a pause|
ACC-05|CWE-256|expose|T|Password compared as plain text with a table or sheet|Read the table|A salted hash that is slow on purpose|
ACC-06|CWE-636|expose|T|Error during the check of a login or right lets the user in|Make the check fail|Closed by default|
ACC-07|CWE-178|expose|T|Password or name compared without regard to capital letters|Use the other case|vbBinaryCompare|
CRY-01|CWE-327|expose|I|Broken cipher or hash: DES, RC2, RC4, MD5, SHA-1, CAPICOM|Inspection. Read the line|AES-GCM, SHA-256|CA5350
CRY-02|CWE-321|expose|I|Fixed key, salt or start value|Inspection. Read the line|A new random one, and a key store|
CRY-03|CWE-338|expose|T|Rnd or Random for a password, token, key or session number|Start it twice|RNGCryptoServiceProvider, or BCryptGenRandom|CA5394
CRY-04|CWE-353|expose|T|Checksum or CRC used against changes on purpose|Change data and checksum|HMAC or a signature|
CRY-05|CWE-327|expose|I|Cipher in ECB mode, or without a check against changes|Inspection. Read the line|AES-GCM, or CBC with an HMAC|CA5358
CRY-06|CWE-916|expose|I|Password kept as a simple hash, without salt or with few rounds|Inspection. Read the line|PBKDF2 with a salt and many rounds|CA5379
LOG-01|CWE-532|expose|I|Password, token or personal data written to a log, Debug.Print or MsgBox|Inspection. Read the line|Leave it out|
LOG-02|CWE-117|expose|T|Text from outside goes into a log with its line breaks|Pass a line break|Remove line breaks|
LOG-03|CWE-778|rely|T|Log that can stop the work: no error handling, no limit on its size|Fill the disk, lock the file|Handle the error, limit the size|
LOG-04|CWE-359|expose|I|Personal data (health, birth date, address) without need or protection|Inspection. Read what is kept|Leave it out, or limit who sees it|
DOT-01|CWE-704|rely|I|Option Strict Off in .NET: hidden conversions and calls that are checked only when they run|Inspection. Read the file and the project|Option Strict On|BC42016
DOT-02|CWE-190|rely|I|RemoveIntegerChecks: overflow gives a wrong number without an error|Inspection. Read the project|Switch it off|
DOT-03|CWE-697|rely|T|= Nothing on a value: 0, False and "" count as Nothing|Pass 0 and ""|Is Nothing, HasValue, or a comparison with 0|
DOT-04|CWE-697|rely|T|Nullable compared with =; when it has no value, the answer is Nothing and If takes the other way|Pass Nothing|HasValue first|
DOT-05|CWE-502|run|T|Stored data made into objects with BinaryFormatter, SoapFormatter, LosFormatter or NetDataContractSerializer|Read a type that is harmless and not expected|JSON or XML with fixed types|CA2300
DOT-06|CWE-502|run|T|JSON.NET with TypeNameHandling, or JavaScriptSerializer with a type resolver|Pass a harmless other type|TypeNameHandling.None|CA2326
DOT-07|CWE-611|run|T|XML from outside read with DTD and outside entities|Pass a file with an entity|DtdProcessing.Prohibit, XmlResolver = Nothing|CA3075
DOT-08|CWE-1339|rely|T|ToString, Parse or CDbl with the culture of this computer in a file, message or setting|Run it with de-DE|CultureInfo.InvariantCulture|CA1305
DOT-09|CWE-563|rely|T|Text method whose result is not used: s.Replace(...) changes nothing|Print s|s = s.Replace(...)|CA1806
DOT-10|CWE-582|rely|I|My.Settings, My.Computer or Application settings hold a password or path of the plant|Inspection. Read the settings|A protected setting|
DOT-11|CWE-691|rely|I|On Error in .NET code; it is mixed with Try, or hides errors line by line|Inspection. Read the line|Try ... Catch|
DOT-12|CWE-1188|rely|T|Default instance of a form (Form2.Show) from another thread makes a second, invisible one|Call it from a thread|New Form2|
DOT-13|CWE-834|rely|T|LINQ query runs again with each use, or is changed while it runs|Count how often the source is read|ToList once|CA1851
DOT-14|CWE-1024|rely|T|Structure changed through a copy: list(i).X = 1, or property that returns a structure|Read it again|Take it out, change it, put it back|
DOT-15|CWE-478|rely|T|CType or DirectCast of a value from outside without a check|Pass another type|TryCast, or TypeOf ... Is|
DOT-16|CWE-693|expose|I|ValidateRequest off, EnableViewStateMac off, or debug on in a Web Forms page|Inspection. Read the page|Leave them on; debug off|
DOT-17|CWE-1061|rely|I|Public field, module or Shared variable holds the state of one user in a web application|Inspection. Use two browsers|Session, or a parameter|
DOT-18|CWE-306|expose|I|WCF or Remoting service that is open to everyone|Inspection. Read the binding|Transport security and a login|
DOT-19|CWE-400|rely|T|New HttpClient for each call; the ports run out|Call it 20,000 times|One for the whole program|
DOT-20|CWE-628|rely|T|DllImport without CharSet or SetLastError where it is needed, or Structure without StructLayout|Compare with the documentation of the DLL|Say both|CA1838
DOT-21|CWE-335|rely|T|New Random for each call or in a loop; the same numbers come again|Call it twice at once|One for the whole program|
DOT-22|CWE-667|rely|T|SyncLock on Me, GetType or a text; other code can hold the same lock|Take the lock from outside|A private object only for this|CA2002
DOT-23|CWE-366|rely|T|Shared or module-level list or dictionary changed by several threads|Add from many threads|SyncLock, or a Concurrent collection|
DOT-24|CWE-705|rely|T|Thread.Abort, Suspend or Resume; work stops anywhere, and new .NET does not support it|Stop it in the middle of its work|CancellationToken|SYSLIB0006
DOT-25|CWE-22|run|T|Archive unpacked with the names inside of it; ..\ leads out of the folder|Use an archive with ..\ and a harmless file|Check the full path of each entry|CA5389
DOT-26|CWE-404|rely|T|Windows service with long work in OnStart, or without OnStop|Start and stop it|Start the work in its own thread, and end it in OnStop|
DOT-27|CWE-732|expose|I|Registry key, file, pipe or Mutex with rights for Everyone|Inspection. Read the rights|Only the account that needs it|
DOT-28|CWE-404|rely|T|Class holds something disposable and has no Dispose itself|Create it 10,000 times|IDisposable|CA1001
DOT-29|CWE-476|rely|T|Function gives back Nothing for an array or list|Take that path and loop over it|An empty one|
DOT-30|CWE-581|rely|T|Equals without GetHashCode; the object is not found again in a Dictionary|Use it as a key|Both|CA2218
DOT-31|CWE-665|rely|T|Sub New calls an Overridable method; the class below is not ready yet|Override it and read a field|Call it later|CA2214
DOT-32|CWE-682|rely|T|Lambda or query uses the variable of a For loop; all of them see its last value|Run them after the loop|A copy inside of the loop|BC42324
DOT-33|CWE-862|expose|T|Web method or page method that changes something, without a check of the login|Call it without a login|Authorize, or a check at the start|
OLD-01|CWE-1104|expose|I|Visual Basic 6 or older: the tool has had no support since April 8, 2008|Inspection. Read the project|A plan for the change, and no new functions|
OLD-02|CWE-1104|expose|I|Control or library without support: MSCOMCTL before its last update, MSWINSCK, MSCOMM32, MSFLXGRD, COMCTL32, DAO 3.x, Jet 4.0, Crystal Reports 8|Inspection. Read the version|A supported one, or none|
OLD-03|CWE-477|rely|I|Old function with a better one: GoSub, Call by line number, DefInt, While ... Wend, Rem, type signs|Inspection. Read the line|The modern form|ObsoleteTypeHint
OLD-04|CWE-477|rely|I|Function that new Windows or Office does not know: Application.FileSearch, SendKeys tricks, Assistant, CommandBars, DDE|Inspection. Read the line|A supported way|
OLD-05|CWE-477|rely|I|Component that exists only as 32 bit: Jet, MSScriptControl, VB6 controls, old OPC wrapper|Inspection. Read the component|One for 64 bit, or a separate 32-bit process|
OLD-06|CWE-1104|expose|I|Old Windows, Office or .NET is needed or checked for: Windows XP, Office 97 to 2016, .NET before 4.6.2|Inspection. Read the check|A supported version|
OLD-07|CWE-477|rely|I|Code that was converted from VB6 and still uses the compatibility library, or marks such as UPGRADE_ISSUE|Inspection. Read the marks|Finish the change|
OLD-08|CWE-477|expose|I|Classic ASP, Internet Explorer automation, or a page that needs ActiveX|Inspection. Read who uses it|A supported web technology|
OLD-09|CWE-477|expose|I|MSXML 3 to 5, WinHttp 5.0, XMLHTTP without version, or ADO components of an old time|Inspection. Read the name|MSXML2.XMLHTTP.6.0, ServerXMLHTTP.6.0|
BLD-01|CWE-119|expose|I|VB6 project removes the checks for array borders, overflow or floating point|Inspection. Read the .vbp file|Keep all checks on|
BLD-02|CWE-1093|rely|I|Reference or control is missing, without version, or on a private path|Inspection. Read the .vbp file|Files with version in the installer|
BLD-03|CWE-540|expose|I|Project or log file with user names, private paths or passwords|Inspection. Read the file|Remove them|
BLD-04|CWE-353|expose|I|Setup, program or OCX without a signature, or registered with regsvr32 from an open folder|Inspection. Read the file|Sign it, and install as administrator|
BLD-05|CWE-1051|rely|I|Binary compatibility is off for a COM DLL or OCX; every build breaks the programs that use it|Inspection. Read the .vbp file|Binary compatibility with a kept version|
BLD-06|CWE-1059|rely|I|Program without version number, or number that never goes up|Inspection. Read the project|Raise it with each release|
BLD-07|CWE-489|expose|I|Debug build, symbols or source files are delivered with the program|Inspection. Read the folder|Release build, only what is needed|
BIN-01|CWE-1104|expose|I|Compiled Visual Basic program without its source|Inspection. Read the file|Find the source, or plan a replacement|
BIN-02|CWE-693|expose|I|Program is built without the protection of Windows: ASLR, DEP or high addresses|Inspection. Read the file|Set them, or limit where it runs|
BIN-03|CWE-798|expose|I|Password, connection text or address inside of a compiled file|Inspection. Replace it first|Take it out of the program|
BIN-04|CWE-477|rely|I|Compiled program needs old parts: MSVBVM50, MSVBVM60, VB40032 or old OCX files|Inspection. Read the list of imports|A plan for the change|
QLT-01|CWE-1121|rely|I|Procedure with too many ways through it|Inspection. Count the branches|Split it|
QLT-02|CWE-1080|rely|I|Module or procedure is very long|Inspection. Count the lines|Split it|
QLT-03|CWE-561|rely|I|Code that never runs, or a private procedure that nobody calls|Inspection. Search for the name|Remove it|ProcedureNotUsed
QLT-04|CWE-563|rely|I|Variable is set and never used|Inspection. Search for the name|Remove it, or use it|VariableNotUsed
QLT-05|CWE-1041|rely|I|The same code in several places|Inspection. Compare the places|One procedure|
QLT-06|CWE-1071|rely|I|Empty If, loop, Case or event procedure|Inspection. Read the line|Remove it, or say why it is empty|EmptyIfBlock
QLT-07|CWE-546|rely|I|TODO, FIXME or HACK about security, safety or data in released code|Inspection. Read the note|Do it, or make an entry in the list of open points|
QLT-08|CWE-571|rely|T|Condition is always true or always false|Run both cases|Correct it, or remove it|
QLT-09|CWE-835|rely|T|Loop without an end|Run it with a time limit|A condition that ends it|
QLT-10|CWE-674|rely|T|Procedure that calls itself without an end, or a property that sets itself|Run it|A condition that ends it|
QLT-11|CWE-1164|rely|T|Both branches do the same, or the same condition or Case is asked twice|Run both cases|Correct the second one|
QLT-12|CWE-1109|rely|I|One variable or name used for different things, or the name of a function of the language|Inspection. Read its uses|Names of their own|
QLT-13|CWE-1106|rely|I|Number without a name that decides about a limit, time, column or address|Inspection. Read the line|A constant with its unit|
QLT-14|CWE-1085|rely|I|Large blocks of code that are commented out|Inspection. Read them|Remove them; the version control keeps them|
ANA-01|CWE-710|rely|I|Finding of another analyzer|See its rule|See its rule|
"""
RULES, KIND, PROOF, REPAIR, NEAREST, INSPECTION = {}, {}, {}, {}, {}, set()
for _row in TABLE.strip().split("\n"):
    _p = [x.replace("\0", "|") for x in _row.replace("\\|", "\0").split("|")]
    if len(_p) != 8:
        raise ValueError(f"row with {len(_p)} parts: {_row[:80]}")
    _rid = "VB-" + _p[0]
    if _rid in RULES:
        raise ValueError(f"{_rid} twice")
    RULES[_rid] = (_p[1], _p[4])
    KIND[_rid], PROOF[_rid], REPAIR[_rid] = _p[2], _p[5], _p[6]
    if _p[7]:
        NEAREST[_rid] = _p[7]
    if _p[3] == "I":
        INSPECTION.add(_rid)


def standards():
    out = ["# Checks and other analyzers", "", "Which inspection of Rubberduck (for VBA and Visual Basic 6), rule of the .NET analyzers (`CA`) or warning of the Visual Basic compiler (`BC`) covers the same topic as each check. Use it to plan a review, to turn on the matching rule, or to explain a finding to a team that uses these tools.", "",
           "It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule, and the rule finds cases that the check does not.", "",
           "| Check | Defect | Nearest rule |", "|---|---|---|"]
    out += [f"| {k} | {RULES[k][1].replace('|', '&#124;').replace('<', '&lt;')} | {v} |" for k, v in NEAREST.items()]
    out += ["", f"{len(NEAREST)} of {len(RULES)} checks have a close match. The others are about plants, protocols, workbooks, scripts, projects, compiled files or age, or have no match that we know of. Names can differ between versions of a tool.", "",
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
