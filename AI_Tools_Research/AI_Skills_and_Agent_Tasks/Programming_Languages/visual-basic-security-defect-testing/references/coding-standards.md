# Checks and other analyzers

Which inspection of Rubberduck (for VBA and Visual Basic 6), rule of the .NET analyzers (`CA`) or warning of the Visual Basic compiler (`BC`) covers the same topic as each check. Use it to plan a review, to turn on the matching rule, or to explain a finding to a team that uses these tools.

It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule, and the rule finds cases that the check does not.

| Check | Defect | Nearest rule |
|---|---|---|
| VB-VAL-01 | Module without Option Explicit; a mistyped name becomes a new, empty variable | OptionExplicit |
| VB-VAL-02 | Name that is declared nowhere; it is Empty, counts as 0 and as "" | UndeclaredVariable |
| VB-VAL-03 | Object variable is used while it is Nothing on this path (error 91) | ObjectVariableNotSet |
| VB-VAL-04 | Result that can be Nothing is used without a check: Find, SelectSingleNode, TryCast and similar | ExcelMemberMayReturnNothing |
| VB-VAL-08 | Object assigned without Set; the default value is copied, or error 91 or 450 comes | ObjectVariableNotSet |
| VB-VAL-10 | Function has a path that never sets its result; the caller gets 0, "" or Nothing | NonReturningFunction |
| VB-VAL-11 | As on the last name only: Dim a, b As Long makes a a Variant | MultipleDeclarations |
| VB-VAL-16 | IsMissing on an Optional with a type; it is always False | IsMissingOnInappropriateArgument |
| VB-VAL-17 | Argument passed ByRef without saying so, and the procedure changes it; the variable of the caller changes too | ImplicitByRefModifier |
| VB-NUM-01 | Integer calculation goes above 32767 (error 6), also with constants such as 24 * 3600 | IntegerDataType |
| VB-NUM-02 | Row number, file size, counter or time in ms kept in an Integer; it ends at 32767 | IntegerDataType |
| VB-ERR-01 | On Error Resume Next stays on for the rest of the procedure; every later error is lost | UnhandledOnErrorResumeNext |
| VB-ERR-02 | Error is ignored: Err is never read after On Error Resume Next | UnhandledOnErrorResumeNext |
| VB-ERR-12 | Catch without a type, or Catch ex As Exception, with nothing done | CA1031 |
| VB-ERR-14 | Return, Exit Sub or Throw loses the first error: Throw ex, or an error raised in Finally | CA2200 |
| VB-ERR-15 | End, or Stop left in released code; End stops everything at once, without closing files or outputs | StopKeyword |
| VB-OBJ-04 | As New: the object comes back by itself, and Is Nothing is never True | SelfAssignedDeclaration |
| VB-OBJ-06 | Default member used without its name; changes of the object change the result | ImplicitDefaultMemberAccess |
| VB-RES-07 | IDisposable of .NET without Using or Dispose | CA2000 |
| VB-SQL-01 | SQL built with text from outside | CA2100 |
| VB-SQL-02 | SQL built with & and a variable; one quote in the text breaks it | CA2100 |
| VB-NET-02 | Errors of the certificate are ignored: Option 4 of ServerXMLHTTP or WinHttp, or a callback that returns True | CA5359 |
| VB-NET-03 | Old TLS or SSL version is set, or an old component that knows no TLS 1.2 | CA5364 |
| VB-OFF-10 | Range, Cells, Sheets or Rows without saying which sheet or workbook; the active one is used | ImplicitActiveSheetReference |
| VB-OFF-14 | VLookup, Match or WorksheetFunction without handling the error when nothing is found | ApplicationWorksheetFunction |
| VB-CRY-01 | Broken cipher or hash: DES, RC2, RC4, MD5, SHA-1, CAPICOM | CA5350 |
| VB-CRY-03 | Rnd or Random for a password, token, key or session number | CA5394 |
| VB-CRY-05 | Cipher in ECB mode, or without a check against changes | CA5358 |
| VB-CRY-06 | Password kept as a simple hash, without salt or with few rounds | CA5379 |
| VB-DOT-01 | Option Strict Off in .NET: hidden conversions and calls that are checked only when they run | BC42016 |
| VB-DOT-05 | Stored data made into objects with BinaryFormatter, SoapFormatter, LosFormatter or NetDataContractSerializer | CA2300 |
| VB-DOT-06 | JSON.NET with TypeNameHandling, or JavaScriptSerializer with a type resolver | CA2326 |
| VB-DOT-07 | XML from outside read with DTD and outside entities | CA3075 |
| VB-DOT-08 | ToString, Parse or CDbl with the culture of this computer in a file, message or setting | CA1305 |
| VB-DOT-09 | Text method whose result is not used: s.Replace(...) changes nothing | CA1806 |
| VB-DOT-13 | LINQ query runs again with each use, or is changed while it runs | CA1851 |
| VB-DOT-20 | DllImport without CharSet or SetLastError where it is needed, or Structure without StructLayout | CA1838 |
| VB-DOT-22 | SyncLock on Me, GetType or a text; other code can hold the same lock | CA2002 |
| VB-DOT-24 | Thread.Abort, Suspend or Resume; work stops anywhere, and new .NET does not support it | SYSLIB0006 |
| VB-DOT-25 | Archive unpacked with the names inside of it; ..\ leads out of the folder | CA5389 |
| VB-DOT-28 | Class holds something disposable and has no Dispose itself | CA1001 |
| VB-DOT-30 | Equals without GetHashCode; the object is not found again in a Dictionary | CA2218 |
| VB-DOT-31 | Sub New calls an Overridable method; the class below is not ready yet | CA2214 |
| VB-DOT-32 | Lambda or query uses the variable of a For loop; all of them see its last value | BC42324 |
| VB-OLD-03 | Old function with a better one: GoSub, Call by line number, DefInt, While ... Wend, Rem, type signs | ObsoleteTypeHint |
| VB-QLT-03 | Code that never runs, or a private procedure that nobody calls | ProcedureNotUsed |
| VB-QLT-04 | Variable is set and never used | VariableNotUsed |
| VB-QLT-06 | Empty If, loop, Case or event procedure | EmptyIfBlock |

48 of 401 checks have a close match. The others are about plants, protocols, workbooks, scripts, projects, compiled files or age, or have no match that we know of. Names can differ between versions of a tool.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.
