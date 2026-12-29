# The language surface of Visual Basic

Every keyword, function, object and file type that Visual Basic 1 to 6, VBA, VBScript, Visual Basic .NET and the Basic dialects of HMI and SCADA products bring with them, with the risk and what to test. `surface.py TARGET` lists which of them a project uses. `surface.py --self-check` compares this page with the words the reader knows and with the runtime library of Visual Basic .NET on this computer.

## Keywords and statements

| Element | Risk | What to test |
|---|---|---|
| `Dim` `Public` `Private` `Friend` `Global` `Static` `Const` `WithEvents` `As` `Optional` `ByVal` `ByRef` `ParamArray` | Type is missing or only on the last name; ByRef without a word; Static and module values stay from an earlier call | VB-VAL-01, 02, 10, 11, 16, 17, 21, VB-EVT-11 |
| `Option` `Explicit` `Base` `Compare` `Module` `Strict` `Infer` `Text` `Binary` | Changes the meaning of the whole file: undeclared names, array start, capital letters, hidden conversion | VB-VAL-01, VB-TXT-02, VB-COL-02, VB-DOT-01 |
| `DefBool` `DefByte` `DefInt` `DefLng` `DefLngLng` `DefLngPtr` `DefCur` `DefSng` `DefDbl` `DefDec` `DefDate` `DefStr` `DefObj` `DefVar` | The first letter of a name decides its type | VB-OLD-06 |
| `Integer` `Long` `LongLong` `LongPtr` `Byte` `Single` `Double` `Currency` `Decimal` `Boolean` `Date` `String` `Object` `Variant` `Any` | Integer ends at 32767; Date is a Double; Boolean True is -1; Object and Variant are checked only when they run; Any accepts everything in a Declare | VB-NUM-01 to 18, VB-VAL-03 to 25, VB-NAT-06 |
| `Short` `SByte` `UShort` `UInteger` `ULong` `Char` `Nullable` | Integer of VB.NET has 32 bits and Short has 16; old code copied over means something else | VB-NUM-12, VB-DOT-04, VB-NAT-06 |
| `Type` `Enum` `Structure` `Class` `Module` `Interface` `Namespace` `Inherits` `Implements` `MustInherit` `NotInheritable` `MustOverride` `Overridable` `NotOverridable` `Overrides` `Overloads` `Shadows` `Partial` `Delegate` | A copy of a Type or Structure is changed instead of the original; Shadows hides a member; Sub New runs overridable code | VB-DOT-14, 28, 30, 31, VB-RES-09 |
| `Sub` `Function` `Property` `Get` `Let` `Set` `End` `Exit` `Return` `Call` `Operator` `Declare` `Event` `RaiseEvent` `AddHandler` `RemoveHandler` `Handles` `AddressOf` `Lib` `Alias` `PtrSafe` `New` `Finalize` | Result that is never set; End stops everything; handler that stays; Declare that does not fit the DLL | VB-VAL-10, VB-ERR-15, VB-EVT-10, VB-NAT-01 to 07 |
| `If` `Then` `Else` `ElseIf` `EndIf` `Select` `Case` `Is` `To` `Until` `While` `Wend` `Do` `Loop` `For` `Each` `In` `Next` `Step` `Continue` `With` `GoTo` `GoSub` | Path without an answer, loop without an end, decimal steps, one round too many, jump into a loop | VB-VAL-22, VB-NUM-06, 17, 18, VB-COL-02, 05, 08, 10, VB-ERR-16, VB-QLT-09 |
| `And` `Or` `Not` `Xor` `Eqv` `Imp` `Like` `Mod` `AndAlso` `OrElse` `IsNot` `TypeOf` | Both sides always run; Not on a number; Like with a pattern from outside; Mod rounds first | VB-VAL-05, 14, VB-NUM-07, 13, VB-TXT-03 |
| `On` `Error` `Resume` `Err` `Erl` `Try` `Catch` `Finally` `Throw` `When` `Stop` | Errors that disappear, handler without an end, Finally that hides the first error | VB-ERR-01 to 18, VB-DOT-11 |
| `ReDim` `Preserve` `Erase` `LBound` `UBound` `Array` | Index and size, content that is lost | VB-COL-01 to 09 |
| `Open` `Close` `Input` `Output` `Append` `Random` `Access` `Lock` `Unlock` `Put` `Print` `Write` `Line` `Seek` `Reset` `Width` `Shared` `Read` `Name` `Kill` `FileCopy` `MkDir` `RmDir` `ChDir` `ChDrive` `SetAttr` `Len` | Path from outside, file left open, fixed number, wrong record length, several users at once | VB-FIL-01 to 10, VB-RES-01, 02, 03, 08, 09, 10 |
| `LSet` `RSet` `Mid` `MidB` `Let` `Nothing` `Null` `Empty` `True` `False` `Me` `MyBase` `MyClass` | LSet copies the memory of one Type over another; Null spreads through a calculation; Nothing is used | VB-VAL-03 to 09, 24, VB-RES-09 |
| `Beep` `Randomize` `Load` `Unload` `SavePicture` `Date` `Time` `AppActivate` `SendKeys` | Fixed series of random numbers, forms that stay loaded, clock set by a program, keys that go to another window | VB-NUM-15, VB-RES-05, VB-TIM-08, VB-EVT-12 |
| `Imports` `Using` `SyncLock` `Async` `Await` `Iterator` `Yield` `From` `Where` `Order` `Group` `Join` `Aggregate` `Distinct` `Skip` `Take` `Into` `Narrowing` `Widening` `Custom` `ReadOnly` `WriteOnly` `Default` `Global` `NameOf` `GetType` `GetXmlNamespace` `Of` `Out` `By` `Ascending` `Descending` | Locks in another order, Async Sub, query that runs twice, conversion that loses digits | VB-DOT-13, 22, 23, 32, VB-EVT-07, 08, VB-RES-07 |
| `CType` `DirectCast` `TryCast` `CObj` `CChar` `CSByte` `CShort` `CUShort` `CUInt` `CULng` | A value from outside is taken for another type | VB-DOT-15, VB-NUM-12 |
| `#If` `#Const` `#Region` `#ExternalSource` `#Disable` `#Enable` | One branch is never compiled or tested; both are read by the scan | Build and test each value of the constants; VB-ANA-01 with `--analyze` |
| `Rem` `Attribute` `VERSION` `BEGIN` | Hidden attributes: VB_PredeclaredId makes a class global, VB_UserMemId sets a default member | VB-OBJ-06, VB-DOT-12 |

## Functions of the language

| Element | Risk | What to test |
|---|---|---|
| `CBool` `CByte` `CCur` `CDate` `CVDate` `CDbl` `CDec` `CInt` `CLng` `CLngLng` `CLngPtr` `CSng` `CStr` `CVar` `CVErr` | Error 6 and 13; rounds halves to the even number; follows the settings of the computer | VB-NUM-04, 09, 12, VB-TXT-01, VB-TIM-02 |
| `Val` `Str` `Int` `Fix` `Hex` `Oct` `Abs` `Sgn` `Sqr` `Exp` `Log` `Sin` `Cos` `Tan` `Atn` `Round` `Partition` `ErrorToString` `CTypeDynamic` | Val stops at the first strange sign; Int and Fix differ below 0; Sqr and Log of a wrong value stop the program | VB-NUM-03, 04, 08, 10 |
| `Asc` `AscB` `AscW` `Chr` `ChrB` `ChrW` `InStr` `InStrB` `InStrRev` `Join` `LCase` `UCase` `Left` `LeftB` `Right` `RightB` `LTrim` `RTrim` `Trim` `LenB` `Replace` `Space` `Split` `StrComp` `StrConv` `StrReverse` `StrDup` `String` `Filter` `GetChar` | Length below 0 gives error 5; Split of an empty text gives an empty array; character set of the computer | VB-TXT-02, 04, 05, 06, 07, 08, VB-COL-07 |
| `Format` `FormatCurrency` `FormatDateTime` `FormatNumber` `FormatPercent` `MonthName` `WeekdayName` `Spc` `Tab` `TAB` `SPC` | Result follows the country of the computer; m and n mixed up | VB-TIM-03, 06, VB-TXT-01 |
| `Now` `Timer` `DateAdd` `DateDiff` `DatePart` `DateSerial` `DateValue` `TimeSerial` `TimeValue` `Year` `Month` `Day` `Hour` `Minute` `Second` `Weekday` `Today` `TimeOfDay` `TimeString` `DateString` | Midnight, summer time, order of day and month, borders instead of full units | VB-TIM-01 to 11 |
| `Rnd` | The same series after each start, and never for secrets | VB-NUM-15, VB-CRY-03 |
| `IsArray` `IsDate` `IsEmpty` `IsError` `IsMissing` `IsNull` `IsNumeric` `IsObject` `IsDBNull` `IsNothing` `IsReference` `TypeName` `VarType` `SystemTypeName` `VbTypeName` | The answer does not mean what the name says: IsNumeric takes 1e5 and &H10 | VB-NUM-11, VB-VAL-16, 24 |
| `IIf` `Choose` `Switch` `CallByName` `If` | All parts run; name of the member can come from outside | VB-VAL-20, VB-CMD-07 |
| `Shell` `Command` `Environ` `CreateObject` `GetObject` `GetSetting` `SaveSetting` `DeleteSetting` `GetAllSettings` `InputBox` `MsgBox` `DoEvents` `LoadPicture` `LoadResString` `LoadResPicture` `LoadResData` `LoadLibrary` | Other programs, registry, typed text, events that run in between | VB-CMD-01 to 12, VB-SEC-03, VB-GUI-03, 04, 09, VB-EVT-01, VB-ACC-03 |
| `Dir` `CurDir` `EOF` `FileAttr` `FileDateTime` `FileLen` `FreeFile` `GetAttr` `Loc` `LOF` `InputB` `InputString` `LineInput` `PrintLine` `WriteLine` `FileOpen` `FileClose` `FileGet` `FilePut` `FileGetObject` `FilePutObject` `FileWidth` `Rename` | File changes between look and use; Dir is one state for the whole program | VB-FIL-03, 04, 08, 10, VB-NUM-02 |
| `DDB` `FV` `IPmt` `IRR` `MIRR` `NPer` `NPV` `Pmt` `PPmt` `PV` `Rate` `SLN` `SYD` `QBColor` `RGB` `NPV` | Money as Double, and no answer for some input | VB-NUM-05, 14 |
| `VarPtr` `StrPtr` `ObjPtr` `VarPtrArray` | Direct memory; a wrong number ends the program | VB-NAT-05 |
| `Macro` `MacID` `MacScript` `AppleScriptTask` `HiByte` `IMEStatus` | Only on a Mac or with Asian input; a part of the code is never tested | Run on that system, or remove; VB-CMD-02 for the script text |
| `Execute` `ExecuteGlobal` `Eval` `GetRef` `ScriptEngine` `ScriptEngineBuildVersion` `ScriptEngineMajorVersion` `ScriptEngineMinorVersion` `GetLocale` `SetLocale` `Escape` `Unescape` `RegExp` `CVErr` | VBScript: text becomes code; the language and with it the numbers change for the whole script | VB-CMD-06, VB-WSH-02, VB-TXT-01, 09, VB-WSH-01 |

## Objects of the language and of .NET

| Element | Risk | What to test |
|---|---|---|
| `Collection` | Missing key gives error 5; counts from 1 | VB-COL-05, 06, 08 |
| `ErrObject` `Debug` `Forms` `Controls` `UserForm` `Printer` `Printers` `Screen` `App` `Clipboard` `VBProject` `VBE` | Debug.Print writes secrets; VBProject lets code write code; Clipboard is open to every program | VB-LOG-01, VB-CMD-11, VB-OFF-25 |
| `My` `My.Settings` `My.Computer` `My.Application` `My.User` `My.Resources` `My.Forms` `My.WebServices` `My.Log` | Settings with passwords in a readable file; default forms from another thread | VB-DOT-10, 12, VB-ACC-03 |
| `Constants` `ControlChars` `Conversion` `DateAndTime` `FileSystem` `Financial` `Information` `Interaction` `Strings` `VBMath` `SpecialDirectories` `TextFieldParser` `MalformedLineException` `ComClassAttribute` `VBFixedStringAttribute` `VBFixedArrayAttribute` `HideModuleNameAttribute` `MyGroupCollectionAttribute` | The runtime library of Visual Basic .NET; keeps the old rules of VB6 | As the functions above; `TextFieldParser` for lines with quotes |
| `CombinePath` `DirectoryExists` `FileExists` `FindInFiles` `GetDirectories` `GetDirectoryInfo` `GetDriveInfo` `GetFileInfo` `GetFiles` `GetName` `GetParentPath` `GetTempFileName` `OpenTextFieldParser` `OpenTextFileReader` `OpenTextFileWriter` `ReadAllBytes` `ReadAllText` `WriteAllBytes` `WriteAllText` `CopyDirectory` `CopyFile` `CreateDirectory` `DeleteDirectory` `DeleteFile` `MoveDirectory` `MoveFile` `RenameDirectory` `RenameFile` `Drives` `CurrentDirectory` | Paths, whole folders deleted, files of any size read at once | VB-FIL-01, 02, 03, 07, 10, VB-RES-08 |
| `Thread` `Task` `BackgroundWorker` `Monitor` `Mutex` `Interlocked` `ThreadPool` `CancellationTokenSource` `SemaphoreSlim` | Several threads change one value; locks that wait for each other | VB-DOT-22, 23, 24, VB-EVT-03, 06, 07, 09 |
| `Process` `ProcessStartInfo` `Registry` `RegistryKey` `EventLog` `ServiceBase` `PerformanceCounter` | Other programs, settings of Windows, service without a stop | VB-CMD-01 to 05, VB-DOT-26, 27 |
| `BinaryFormatter` `SoapFormatter` `LosFormatter` `ObjectStateFormatter` `NetDataContractSerializer` `JavaScriptSerializer` `JsonConvert` `JsonSerializer` `XmlSerializer` | Stored data becomes objects and can start code | VB-DOT-05, 06 |
| `XmlDocument` `XmlTextReader` `XmlReader` `XDocument` `XslCompiledTransform` `XPathNavigator` | Entities from outside, scripts in a style sheet | VB-DOT-07, VB-CMD-13 |
| `HttpClient` `WebClient` `HttpWebRequest` `WebRequest` `TcpClient` `TcpListener` `UdpClient` `Socket` `SslStream` `ServicePointManager` `SmtpClient` `FtpWebRequest` `SerialPort` `Ping` | No time limit, no check of the certificate, parts of a message | VB-NET-01 to 09, VB-PRT-01 to 10, VB-DOT-19 |
| `SqlConnection` `SqlCommand` `SqlDataAdapter` `OleDbConnection` `OleDbCommand` `OdbcConnection` `OdbcCommand` `OracleConnection` `DataTable` `DataSet` `DataView` `SqlTransaction` | Text becomes a query; connection stays open | VB-SQL-01 to 17, VB-RES-07 |
| `MD5` `SHA1` `DES` `TripleDES` `RC2` `RijndaelManaged` `Aes` `RSA` `RandomNumberGenerator` `Rfc2898DeriveBytes` `HMACSHA256` `ProtectedData` `X509Certificate2` | Broken or badly used cipher | VB-CRY-01 to 06 |
| `Form` `DataGridView` `TextBox` `ErrorProvider` `Application` `NotifyIcon` `WebBrowser` `Window` `Dispatcher` `UserControl` | Screens of WinForms and WPF | VB-GUI-01 to 10, VB-EVT-06, 07 |
| `Page` `HttpContext` `ViewState` `Session` `HttpCookie` `WebMethod` `WebService` `ServiceHost` `RemotingConfiguration` `Web.config` | Old web pages and services of .NET | VB-WEB-01 to 16, VB-DOT-16, 18, 33 |
| `Marshal` `DllImport` `GCHandle` `IntPtr` `NativeLibrary` `StructLayout` | Memory outside of .NET | VB-NAT-01 to 07, VB-DOT-20 |

## Office and COM

| Element | Risk | What to test |
|---|---|---|
| `Workbook` `Workbooks` `Worksheet` `Worksheets` `Sheets` `Range` `Cells` `ActiveSheet` `ActiveWorkbook` `ThisWorkbook` `ActiveCell` `Selection` `UsedRange` `ListObject` `PivotTable` `Chart` `Names` `QueryTables` `Connections` `WorksheetFunction` `AutoFilter` | Which workbook and sheet is meant; last row; errors in cells; text that becomes a formula | VB-OFF-10 to 18, 24 to 27, VB-XLS-01 to 21 |
| `Application` `EnableEvents` `Calculation` `DisplayAlerts` `ScreenUpdating` `AutomationSecurity` `OnTime` `OnKey` `Run` `Evaluate` `ExecuteExcel4Macro` `RegisterXLL` `Wait` `Quit` `Intersect` `Union` `GetOpenFilename` `GetSaveAsFilename` `FileDialog` | Settings stay changed after an error; other macros and XLM code start | VB-ERR-11, VB-EVT-02, 05, VB-CMD-06, VB-OFF-04, 07, 16, 19 |
| `Document` `Documents` `Bookmarks` `ContentControls` `MailMerge` `AttachedTemplate` `Normal.dot` `Paragraphs` `Tables` `Find` | Template from another place, macro in the template of the person | VB-OFF-01, 08, VB-CMD-11 |
| `Presentation` `Presentations` `Slide` `Slides` `Shape` `Shapes` `OLEObjects` `AddOLEObject` | Object or link that starts a program with a click | VB-OFF-08, 09 |
| `MailItem` `CreateItem` `Attachments` `Namespace` `Inbox` `Recipients` `Send` | Mail and files leave without a person looking | VB-OFF-22, VB-SAF-10 |
| `DoCmd` `CurrentDb` `RunSQL` `OpenForm` `OpenReport` `SetWarnings` `DLookup` `DCount` `DSum` `DMax` `DMin` `DAvg` `DFirst` `Nz` `RecordSource` `RowSource` `OpenArgs` `TransferSpreadsheet` `TransferText` | Access: criteria built from text, questions and errors switched off | VB-SQL-05, 07, 12, 15 |
| `ADODB` `ADOX` `Recordset` `Connection` `Fields` `Parameters` `CreateParameter` `CommandText` `ConnectionString` `BeginTrans` `CommitTrans` `RollbackTrans` `CursorLocation` `CursorType` `LockType` `Stream` | Text becomes a query, connection stays open, record is not there | VB-SQL-01 to 17, VB-SEC-02, VB-OBJ-02 |
| `DAO` `DBEngine` `Database` `QueryDef` `TableDef` `OpenRecordset` `FindFirst` `Seek` `Edit` `Update` `AddNew` `RDO` `rdoConnection` `rdoResultset` | Old data access; changes of others are overwritten | VB-SQL-07, 08, 16, VB-OLD-02 |
| `Scripting.FileSystemObject` `FileSystemObject` `TextStream` `OpenTextFile` `CreateTextFile` `GetFolder` `GetFile` `GetSpecialFolder` `BuildPath` `Scripting.Dictionary` `Dictionary` | Paths, files left open, new empty entry when a key is only read | VB-FIL-01 to 10, VB-RES-01, VB-COL-06 |
| `WScript` `WScript.Shell` `WScript.Network` `WshShell` `Exec` `Popup` `RegRead` `RegWrite` `RegDelete` `CreateShortcut` `ExpandEnvironmentStrings` `SpecialFolders` `MapNetworkDrive` `Arguments` `Echo` `Sleep` `Quit` `WSHController` | Programs, registry, drives with a password, script without an exit code | VB-WSH-01 to 10, VB-CMD-01 to 10 |
| `Shell.Application` `ShellExecute` `NameSpace` `InvokeVerb` `runas` | Program with the rights of an administrator | VB-CMD-12, VB-DOT-25 |
| `winmgmts` `ExecQuery` `ExecNotificationQuery` `Win32_Process` `SWbemLocator` `ConnectServer` | Query from text, process on another computer, loop without an end | VB-WSH-04, 08, 09 |
| `ADSI` `WinNT` `LDAP` `ADODB.Command` `IADsUser` `SetPassword` | Filter from text, password in the script | VB-CMD-13, VB-SEC-05 |
| `MSXML2.XMLHTTP` `MSXML2.ServerXMLHTTP` `WinHttp.WinHttpRequest` `Microsoft.XMLHTTP` `MSXML2.DOMDocument` `responseText` `setOption` `selectNodes` `selectSingleNode` `InternetExplorer.Application` `Inet` | Certificate errors ignored, no time limit, answer not checked, old parts of Windows | VB-NET-01 to 08, VB-DOT-07, VB-OLD-02 |
| `CDO.Message` `CDONTS` `MAPI` `Outlook.Application` | Password of the mail server in the code, sender and address from text | VB-NET-09, VB-WEB-10 |
| `VBScript.RegExp` `MSScriptControl.ScriptControl` `CAPICOM` | Pattern without an end, text becomes code, cipher that is no longer kept up | VB-TXT-09, VB-CMD-06, VB-CRY-01 |

## Controls and events

| Element | Risk | What to test |
|---|---|---|
| `TextBox` `ComboBox` `ListBox` `CommandButton` `CheckBox` `OptionButton` `Label` `Frame` `PictureBox` `Image` `HScrollBar` `VScrollBar` `Data` `OLE` `DriveListBox` `DirListBox` `FileListBox` `MaskEdBox` | Typed text without a check, default button, password that can be read | VB-GUI-02 to 08, 10 |
| `Timer` `Interval` | Starts again before it is ready; 65535 ms is the end | VB-EVT-03, 04, VB-SAF-09 |
| `MSComm` `CommPort` `OnComm` `CommEvent` `RThreshold` `InputLen` `InBufferCount` `Handshaking` | Part of a message is taken as all of it; waits without an end | VB-NET-07, VB-PRT-03, 04, 07, 10 |
| `Winsock` `ConnectionRequest` `DataArrival` `GetData` `SendData` `RemoteHost` `LocalPort` `WinsockAX` | Takes every sender; data comes in parts | VB-NET-06, 07 |
| `MSFlexGrid` `MSHFlexGrid` `DataGrid` `DBGrid` `MSChart` `TreeView` `ListView` `Toolbar` `StatusBar` `CommonDialog` `RichTextBox` `ImageList` `ProgressBar` `Slider` `TabStrip` `SSTab` `CrystalReport` `WebBrowser` `MMControl` `Inet` | ActiveX parts that nobody repairs; some are blocked by Windows | VB-OLD-02, 08, VB-NAT-10, VB-BLD-02 |
| `Form_Load` `Form_Unload` `QueryUnload` `Initialize` `Terminate` `Activate` `Deactivate` `Class_Initialize` `Class_Terminate` `UserControl_ReadProperties` `Workbook_Open` `Auto_Open` `Document_Open` `Workbook_BeforeClose` `Worksheet_Change` `Worksheet_Calculate` `Workbook_SheetChange` `AutoExec` | Code that starts by itself; close button goes around the clean end | VB-OFF-01, VB-EVT-02, VB-GUI-07, VB-SAF-11, 13 |

## Web pages with Visual Basic

| Element | Risk | What to test |
|---|---|---|
| `Request` `QueryString` `ServerVariables` `BinaryRead` `TotalBytes` `Cookies` `ClientCertificate` | Everything the visitor sends | VB-WEB-01, 02, 04, 10, 15 |
| `Response` `Response.Write` `Redirect` `AddHeader` `BinaryWrite` `Response.End` `Expires` `CacheControl` `ContentType` | Text becomes part of the page or of a header | VB-WEB-01, 05, 07, 09, 10, 16 |
| `Server` `Server.CreateObject` `MapPath` `HTMLEncode` `URLEncode` `Server.Execute` `Server.Transfer` `ScriptTimeout` `GetLastError` `Session.Abandon` `Session.Timeout` `Application.Lock` `Application.Unlock` `global.asa` `Session_OnStart` `Application_OnStart` | File names from outside, page without an end, values shared by all visitors | VB-WEB-06, 11, 12, 15, VB-FIL-01 |
| `HTA:APPLICATION` `window` `document` `innerHTML` `ActiveXObject` `navigate` | A page with all rights of the user | VB-WEB-13, VB-WEB-01 |

## HMI, SCADA and control products

| Element | Risk | What to test |
|---|---|---|
| `HMIRuntime` `HMIRuntime.Tags` `SmartTags` `ScreenItems` `HMIRuntime.Trace` `HMIRuntime.Stop` `DataSet` `QualityCode` `Item` `ShowSystemAlarm` `ActivateScreen` `SetValue` | WinCC, WinCC flexible and WinCC in the TIA Portal: VBScript in screens and actions | VB-SCD-01 to 19 |
| `ReadValue` `WriteValue` `OpenDigitalPoint` `CloseDigitalPoint` `ToggleDigitalPoint` `RampValue` `SetAuto` `SetManual` `ToggleManual` `OnScan` `OffScan` `ToggleScan` `DisableAlarm` `EnableAlarm` `AcknowledgeAllAlarms` `AcknowledgeAnAlarm` `SendOperatorMessage` `FixGetUserInfo` `FixLogin` `FixLogout` `FixCheckAreaAccessQuiet` `FixCheckSecurityEnabled` `LocateObject` `FindLocalObject` `OpenPicture` `ClosePicture` `ReplacePicture` `HandleError` `Fix32` | Proficy iFIX: VBA in pictures and schedules | VB-SCD-01 to 19, VB-SAF-01 to 13 |
| `TagGroup` `CreateTagGroup` `GetTag` `GetTagData` `ThisDisplay` `CurrentUserName` `CurrentUserHasCode` `CurrentUserHasGroup` `LogDiagnosticsMessage` `ExecuteCommand` `LoadDisplay` `LastErrorNumber` `LastErrorString` `DownloadInputFields` `Invoke` | FactoryTalk View SE: VBA in displays | VB-SCD-01 to 19, VB-ACC-02 |
| `PointSet` `PointGet` `PointGetNext` `PointGetMultiple` `Point` `AlarmGenerate` `AlarmGenerateEx` `AlarmUpdate` `AlarmUpdateEx` `Acquire` `Release` `Trace` | CIMPLICITY: Basic scripts for events and screens | VB-SCD-01 to 19 |
| `TagRead` `TagWrite` | CitectVBA beside Cicode | VB-SCD-01 to 19; Cicode itself needs a reader of its own |
| `Variable` `Variables` | zenon, Movicon and similar products with VBA or a Basic of their own | VB-SCD-01 to 19; check the words of the product by hand |
| `InTouch` `WWExecute` `WWPoke` `WWRequest` `IOSetItem` `DDEInitiate` `DDEPoke` `DDERequest` `DDEExecute` `DDETerminate` `LinkTopic` `LinkItem` `LinkMode` `LinkPoke` `LinkExecute` | Values over DDE: no login, no quality, no time | VB-PRT-01, 13, VB-XLS-14, VB-OLD-02 |
| `OPCServer` `OPCGroup` `OPCGroups` `OPCItem` `OPCItems` `SyncRead` `SyncWrite` `AsyncRead` `AsyncWrite` `DataChange` `AsyncReadComplete` `AsyncWriteComplete` `OPCBrowser` `OPCDataSource` | Quality, time and the error of each item | VB-PRT-02, 12, 13, VB-SCD-03, 04 |
| `ActUtlType` `ActProgType` `ReadDeviceBlock` `WriteDeviceBlock` `GetDevice` `SetDevice` `libnodave` `Prodave` `S7Client` `RSLinx` `RSLogix5000` `TagBuilder` `AdsOcx` `Sysmac` `FinsGateway` `ModbusTCP` `Mbaxp` `Wsmbt` `Wsmbs` | Libraries and controls of vendors for controllers | VB-PRT-01 to 13, VB-SAF-01 |
| `Studio5000` `TIA Openness` `EPLAN` `AutoCAD` `ThisDrawing` `ModelSpace` `SldWorks` `ThisDocument` `Visio` | Macros of engineering and drawing programs change what is built | VB-CMD-06, 11, VB-FIL-01, VB-QLT-01 |

## Windows calls

| Element | Risk | What to test |
|---|---|---|
| `kernel32` `user32` `gdi32` `advapi32` `shell32` `ole32` `oleaut32` `comdlg32` `winmm` `ws2_32` `wsock32` `wininet` `urlmon` `version` `psapi` `ntdll` `netapi32` `mpr` `crypt32` `bcrypt` `winspool.drv` `msvbvm60` | Fixed interface without any check: types, pointers, buffer, 32 and 64 bit | VB-NAT-01 to 12 |
| `GetTickCount` `GetTickCount64` `timeGetTime` `QueryPerformanceCounter` `SetTimer` `KillTimer` `GetSystemTime` `GetLocalTime` | Starts again after 49.7 days; callback into code that is gone | VB-TIM-10, VB-NAT-07 |
| `CopyMemory` `RtlMoveMemory` `VirtualAlloc` `WriteProcessMemory` `CreateRemoteThread` `CallWindowProc` `EnumWindows` `SetWindowsHookEx` `SetWindowLong` | Writes anywhere, starts code in memory, listens to keys | VB-NAT-05, 07, 09 |
| `FindWindow` `SendMessage` `PostMessage` `keybd_event` `SetForegroundWindow` `GetWindowText` `ShellExecuteA` `URLDownloadToFile` `InternetOpen` `InternetReadFile` | Steers other programs, loads files | VB-EVT-12, VB-CMD-08, VB-NET-04 |
| `GetPrivateProfileString` `WritePrivateProfileString` `RegOpenKeyEx` `RegQueryValueEx` `RegSetValueEx` `RegCloseKey` `GetUserName` `GetComputerName` `LogonUser` `GetTempPath` `GetModuleFileName` `GetVolumeInformation` | Buffer and its length, password in an INI file, name as a proof of identity | VB-NAT-02, 03, VB-SEC-03, VB-ACC-03 |
| `CreateFile` `ReadFile` `WriteFile` `CloseHandle` `SetCommState` `SetCommTimeouts` `GetDC` `ReleaseDC` `CreateCompatibleDC` `DeleteObject` `CreateMutex` `WaitForSingleObject` `Beep_` | Handles that are never given back; waits without an end | VB-RES-06, VB-EVT-11, VB-PRT-04 |

## Files and versions

| File | Risk | What to test |
|---|---|---|
| `.bas` `.cls` `.frm` `.ctl` `.pag` `.dob` `.dsr` `.vbp` `.vbg` `.frx` `.res` | Visual Basic 4 to 6; the editor has had no support since April 8, 2008 | VB-OLD-01 to 08, VB-BLD-01 to 07 |
| `.vb` `.vbproj` `.resx` `.settings` `.myapp` | Visual Basic .NET, from .NET Framework 1.0 to today | VB-DOT-01 to 33; packages and runtime with `defect-testing:dotnet` |
| `.vbs` `.vbe` `.wsf` `.wsc` `.wsh` `.hta` | VBScript; Windows switches it off in steps | VB-WSH-01 to 10 |
| `.asp` `.asa` `.inc` `.aspx` `.ascx` `.master` `.asmx` `.ashx` | Pages with VBScript or Visual Basic .NET | VB-WEB-01 to 16 |
| `.xls` `.xlsm` `.xlsb` `.xlam` `.xla` `.xltm` `.xlsx` | Macros, formulas, connections, hidden sheets | VB-OFF, VB-XLS |
| `.doc` `.docm` `.dotm` `.ppt` `.pptm` `.ppam` `.otm` `.vsdm` `.mpp` `.mdb` `.accdb` `.ade` `.mde` | Macros in other Office files. Access databases are not read here; export their modules as text | VB-OFF-01 to 09; test_kit step `access` |
| `.pdl` `.grf` `.gfx` `.bcl` `.bmo` `.bac` `.mcl` `.svb` `.xba` `.dvb` `.swp` `.rvb` | Pictures and scripts of HMI, drawing and other programs | As the code inside; what cannot be opened is listed as not read |
| `.exe` `.dll` `.ocx` | Compiled programs, native or P-code | VB-BIN-01 to 04; the source is needed for more |
