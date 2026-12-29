"""Small programs in each dialect with many kinds of defect, and a proof for each. Used by run_evals.py to test the prover."""

STATION = '''Imports System.Diagnostics
Imports System.IO
Imports System.Net.Sockets
Imports System.Text.RegularExpressions
Imports System.Threading
Imports System.Threading.Tasks

Public Class Station
    Inherits Machine
    Private ReadOnly units As New Dictionary(Of String, String)
    Private ReadOnly a As New Object()
    Private ReadOnly b As New Object()
    Private count As Integer
    Private pump As Boolean
    Private running As Boolean = True

    Public Sub New()
        MyBase.New("P101")
        count = 0
    End Sub

    Friend Function UnitLength(tag As String) As Integer
        Dim unit As String = Nothing
        units.TryGetValue(tag, unit)
        Return unit.Length
    End Function

    Friend Function Recipe(folder As String, name As String) As Byte()
        Return File.ReadAllBytes(Path.Combine(folder, name))
    End Function

    Friend Function Ping(host As String) As Process
        Return Process.Start(New ProcessStartInfo("/bin/sh", "-c ""echo " & host & """") With {.UseShellExecute = False})
    End Function

    Friend Sub Both(turn As Boolean)
        SyncLock If(turn, a, b)
            Thread.Sleep(50)
            SyncLock If(turn, b, a)
                count += 1
            End SyncLock
        End SyncLock
    End Sub

    Friend Sub Hit()
        count += 1
    End Sub

    Friend Function Speed(value As Integer) As Short
        Return CShort(value)
    End Function

    Friend Function Seconds(hours As Integer) As Integer
        Return hours * 3600
    End Function

    Friend Function Tag(text As String) As Boolean
        Return Regex.IsMatch(text, "^(a+)+b$")
    End Function

    Friend Sub Take(length As Integer)
        room = New Byte(length) {}
    End Sub
    Private room As Byte() = {}

    Friend Sub Dose(measure As Action)
        pump = True
        measure()
        pump = False
    End Sub

    Friend Function Level(text As String) As Integer
        On Error Resume Next
        Level = 50
        Level = CInt(text)
    End Function

    Friend Sub Halt(word As String)
        If word = "quit" Then End
    End Sub

    Friend Function Depth(n As Integer) As Integer
        If n = 0 Then Return 0
        Return 1 + Depth(n - 1)
    End Function

    Friend Async Sub Loaded(text As String)
        Await Task.Delay(10)
        If text.Length > 5 Then
            Throw New InvalidOperationException("sensor")
        End If
    End Sub

    Friend Sub Link(host As String, port As Integer)
        Using s As New TcpClient()
            s.Connect(host, port)
        End Using
    End Sub

    Friend Function Rounded(value As Double) As Integer
        Return CInt(value)
    End Function

    Friend Function Same(name As String) As Boolean
        Return name = Nothing
    End Function

    Friend Function Wrong(x As Integer) As Integer
        Return x * 2
    End Function
End Class
'''
MACHINE = '''Public MustInherit Class Machine
    Protected ReadOnly Name As String

    Protected Sub New(name As String)
        Me.Name = name
    End Sub
End Class
'''
PROJECT = '''<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <RootNamespace>Plant</RootNamespace>
    <OptionStrict>Off</OptionStrict>
    <RemoveIntegerChecks>{unchecked}</RemoveIntegerChecks>
  </PropertyGroup>
</Project>
'''
NET = '''Imports System.IO
Imports System.Threading

Module Proof
    Private ReadOnly work As String = Check.Work
    Private ReadOnly s As New Station()
{extra}
    Function NormalUse() As Boolean
        {normal}
    End Function

    Function Control() As Boolean
        {control}
    End Function

    Function Attack() As Boolean
        {attack}
    End Function
End Module
'''

PUMP = '''Attribute VB_Name = "Pump"
Option Explicit
Private Declare PtrSafe Function GetTickCount Lib "kernel32" () As Long
Private Declare PtrSafe Sub Sleep Lib "kernel32" (ByVal ms As Long)
Public Limit As Integer
Private Const SCALE_ = 0.1

Public Function Seconds(ByVal hours As Integer) As Long
    Seconds = hours * 3600
End Function

Public Function PlainSeconds(ByVal hours As Integer) As Long
    PlainSeconds = CLng(hours) * 3600
End Function

Public Function Speed(ByVal raw As String) As Integer
    Speed = CInt(raw)
End Function

Public Function FirstName(ByVal list As Collection) As String
    FirstName = list(1)
End Function

Public Function Level(ByVal text As String) As Integer
    On Error Resume Next
    Level = 50
    Level = CInt(text)
End Function

Public Sub Ping(ByVal host As String)
    Shell "cmd /c ping " & host, vbHide
End Sub

Public Sub WaitFor(ByVal value As Integer)
    Do While value > 10
        Sleep 10
        DoEvents
    Loop
End Sub

Public Sub Halt(ByVal word As String)
    If word = "quit" Then
        End
    End If
End Sub

Public Function Setpoint() As Double
    Setpoint = CDbl(InputBox("Pressure", "Boiler"))
    Worksheets("Data").Range("B7").Value = Setpoint
End Function

Public Function Find_(ByVal cn As ADODB.Connection, ByVal name As String) As Boolean
    Dim rs As ADODB.Recordset
    Set rs = cn.Execute("SELECT id FROM pumps WHERE name = '" & name & "'")
    Find_ = Not rs.EOF
End Function

Public Function Late(ByVal start As Long) As Boolean
    Late = GetTickCount() - start > 1000
End Function

Public Function Halves(ByVal x As Double) As Integer
    Halves = CInt(x)
End Function

Public Sub Dose(ByVal seconds_ As Integer)
    Dim comm As New Tank
    comm.Valve = True
    comm.Run seconds_
    comm.Valve = False
    Debug.Print "dosed "; seconds_
End Sub

Public Function Depth(ByVal n As Long) As Long
    If n > 0 Then Depth = 1 + Depth(n - 1)
End Function

#If VBA7 Then
Public Function Handle_(ByVal h As LongPtr) As LongPtr
#Else
Public Function Handle_(ByVal h As Long) As Long
#End If
10  Handle_ = h \\ 2
20  If h = 7 Then GoTo Done
    Exit Function
Done: Handle_ = 1 / (h - 7)
End Function
'''
TANK = '''VERSION 1.0 CLASS
BEGIN
  MultiUse = -1  'True
END
Attribute VB_Name = "Tank"
Option Explicit
Public Valve As Boolean
Private hours As Integer

Private Sub Class_Initialize()
    hours = 1
End Sub

Public Property Get Age() As Integer
    Age = hours
End Property

Public Property Let Age(ByVal n As Integer)
    hours = n
End Property

Public Sub Run(ByVal n As Integer)
    TankOpen = Valve
    If n > 100 Then Err.Raise vbObjectError + 513, "Tank", "too long"
    TankOpen = False
End Sub
'''
SHARED = '''Attribute VB_Name = "Shared_"
Public TankOpen As Boolean
'''
PANEL = '''VERSION 5.00
Begin VB.Form Panel
   Caption         =   "Panel"
   Begin VB.TextBox Text1
      Height          =   300
   End
   Begin VB.CommandButton Command1
      Caption         =   "Start"
   End
End
Attribute VB_Name = "Panel"
Option Explicit
Private Running As Boolean

Private Sub Command1_Click()
    Dim speed As Integer
    speed = Me.Text1.Text
    Running = speed > 0
    MsgBox "running"
End Sub
'''
VBA = '''Option Explicit
{extra}
Public Function NormalUse() As Boolean
    {normal}
End Function

Public Function Control() As Boolean
    {control}
End Function

Public Function Attack() As Boolean
    {attack}
End Function
'''
SHEET = '''
Private cells_ As New Collection
Public Function Stand_Worksheets(ByVal name As String) As Stand_Sheet
    Set Stand_Worksheets = New Stand_Sheet
End Function
'''
STAND_SHEET = '''Public Value As Variant
Public Function Range(ByVal address As String) As Object
    Set Range = Me
End Function
'''
STAND_CONNECTION = '''Public Sql As String
Public Function Execute(ByVal text As String) As Object
    Sql = text
    Set Execute = Me
End Function
Public Property Get EOF() As Boolean
    EOF = True
End Property
'''
STAND_BOX = '''Public Text As String
'''

NIGHT = '''Option Explicit
Dim fso, count
Const LIMIT = 10
Set fso = CreateObject("Scripting.FileSystemObject")
count = 0
If fso.FileExists("day.csv") Then
    count = Lines("day.csv")
    fso.DeleteFile "day.csv"
End If

Function Lines(name)
    Dim f, n
    Set f = fso.OpenTextFile(name, 1)
    n = CByte(0)
    Do Until f.AtEndOfStream
        f.ReadLine
        n = CByte(n + 1)
    Loop
    f.Close
    Lines = n
End Function

Function Level(text)
    On Error Resume Next
    Level = 50
    Level = CInt(text)
End Function

Sub Copy_(name)
    Dim ws
    Set ws = CreateObject("WScript.Shell")
    ws.Run "cmd /c copy " & name & " E:\\Backup", 0, True
    MsgBox "copied"
End Sub

Sub Follow(n)
    Do While n > 5
        count = count + 1
    Loop
End Sub

Sub Leave_(n)
    If n > 5 Then WScript.Quit 3
End Sub

Function Mail(text)
    Dim m
    Set m = CreateObject("CDO.Message")
    m.TextBody = text
    m.Send
End Function

Function Double_(n)
    Double_ = n * 2
End Function
'''
PAGE = '''<%@ Language="VBScript" %>
<%
Option Explicit
Dim cn, rs, name
name = Request("name")
Set cn = Server.CreateObject("ADODB.Connection")
Set rs = cn.Execute("SELECT id FROM users WHERE name = '" & name & "'")
%>
<html><body>
<h1>Hello <%= name %></h1>
<% If Session("user") = "" Then
    Response.Write "Please log in"
    Response.End
End If %>
</body></html>
'''
VBS = '''
{extra}
Function NormalUse()
    {normal}
End Function

Function Control()
    {control}
End Function

Function Attack()
    {attack}
End Function
'''
FAKE_DB = '''
Class FakeDb
    Function Execute(sql)
        ProofKeep "Sql", sql
        Set Execute = Me
    End Function
End Class
Function Stand_CreateObject(name)
    Set Stand_CreateObject = New FakeDb
End Function
'''
FILE = '''
Sub Make(n)
    Dim f, i
    Set f = ProofFiles.CreateTextFile("day.csv", True)
    For i = 1 To n
        f.WriteLine "a;1"
    Next
    f.Close
End Sub
'''


def lines(text):
    return text


# name: (file, rule, text of the flagged line, normal use, control, attack, extra, build, result, words in the report)
CASES = {
    # Visual Basic .NET
    "net: a missing value that is used": ("Station.vb", "VAL-03", "Return unit.Length", 'Check.Set(s, "units", New Dictionary(Of String, String) From {{"a", "bar"}}) : Return s.UnitLength("a") = 3', 'Check.Set(s, "units", New Dictionary(Of String, String) From {{"a", "bar"}}) : Return s.UnitLength("a") <> 3', 'Return s.UnitLength("b") = 9', "", {}, "confirmed", "NullReferenceException"),
    "net: a path that leaves its folder": ("Station.vb", "FIL-01", "ReadAllBytes", 'Return s.Recipe(Make(), "one").Length = 3', 'Return s.Recipe(Make(), "one").Length = 6', 'Return s.Recipe(Make(), "../marker").Length = 6', '''
    Private Function Make() As String
        Dim f = Path.Combine(work, "recipes")
        Directory.CreateDirectory(f)
        File.WriteAllBytes(Path.Combine(f, "one"), New Byte(2) {})
        File.WriteAllText(Path.Combine(work, "marker"), "marker")
        Return f
    End Function
''', {}, "confirmed", ""),
    "net: text that becomes a command": ("Station.vb", "CMD-01", "Process.Start(", 'Dim p = s.Ping("a") : p.WaitForExit() : Return p.ExitCode = 0', 's.Ping("plant").WaitForExit() : Return File.Exists(Path.Combine(work, "marker"))', 's.Ping("a; touch marker").WaitForExit() : Return File.Exists(Path.Combine(work, "marker"))', "", {}, "confirmed", ""),
    "net: two threads that wait for each other": ("Station.vb", "DOT-23", "SyncLock If(turn, b, a)", "s.Both(True) : s.Both(False) : Return True", "s.Both(True) : s.Both(True) : Return False", "Dim t As New Thread(Sub() s.Both(False)) With {.IsBackground = True} : t.Start() : s.Both(True) : t.Join() : Return False", "", {"seconds": 3}, "confirmed", "no answer in time"),
    "net: an update that gets lost": ("Station.vb", "DOT-23", "count += 1\n    End Sub", 's.Hit() : Return CInt(Check.Get(s, "count")) = 1', 'Run() : Return CInt(Check.Get(s, "count")) <> 1000000', 'Check.Race(1, AddressOf Run, AddressOf Run, AddressOf Run, AddressOf Run) : Return CInt(Check.Get(s, "count")) <> 4000000', '''
    Private Sub Run()
        For i = 1 To 1000000
            s.Hit()
        Next
    End Sub
''', {}, "confirmed", ""),
    "net: a number that does not fit": ("Station.vb", "NUM-12", "CShort(value)", "Return s.Speed(1500) = 1500", "Return s.Speed(-1500) <> -1500", "Return s.Speed(70000) = 1", "", {}, "confirmed", "OverflowException"),
    "net: a pattern that never ends": ("Station.vb", "TXT-08", "Regex.IsMatch", 'Return s.Tag("aaaaaaaaaaaab")', 'Return Not s.Tag("aaaaaaaaaaaaaaaaaaaaaaaaaab")', 'Return s.Tag(New String("a"c, 60) & "c")', "", {"seconds": 3}, "confirmed", "no answer in time"),
    "net: a length that takes all memory": ("Station.vb", "PRT-07", "New Byte(length)", "s.Take(10) : Return True", "s.Take(1000) : Return False", "s.Take(2000000000) : Return False", "", {}, "confirmed", "OutOfMemoryException"),
    "net: a pump that keeps running after an exception": ("Station.vb", "SAF-02", "measure()", 's.Dose(Sub() Thread.Sleep(0)) : Return Not CBool(Check.Get(s, "pump"))', 's.Dose(Sub() Thread.Sleep(0)) : Return CBool(Check.Get(s, "pump"))', 'Try : s.Dose(Sub() Throw New TimeoutException("sensor")) : Catch e As TimeoutException : Return CBool(Check.Get(s, "pump")) : End Try : Return False', "", {}, "confirmed", ""),
    "net: a fault that nobody hears": ("Station.vb", "DOT-11", "Level = CInt(text)", 'Return s.Level("80") = 80', 'Return s.Level("80") = 50', 'Return s.Level("bad sensor") = 50', "", {}, "confirmed", ""),
    "net: a word that ends the whole program": ("Station.vb", "ERR-14", "Then End", 's.Halt("go") : Return True', 's.Halt("stop") : Return False', 's.Halt("quit") : Return False', "", {}, "confirmed", "ended the whole program"),
    "net: a call that goes too deep": ("Station.vb", "QLT-13", "Depth(n - 1)", "Return s.Depth(5) = 5", "Return s.Depth(50) <> 50", "s.Depth(100000000) : Return False", "", {}, "confirmed", "report"),
    "net: an error in Async Sub that ends the program": ("Station.vb", "DOT-12", "Throw New InvalidOperationException", 's.Loaded("ok") : Thread.Sleep(100) : Return True', 's.Loaded("five5") : Thread.Sleep(100) : Return False', 's.Loaded("too long") : Thread.Sleep(1000) : Return False', "", {}, "confirmed", "a thread was ended by System.InvalidOperationException"),
    "net: rounding to the even number": ("Station.vb", "NUM-04", "Return CInt(value)", "Return s.Rounded(2.4) = 2", "Return s.Rounded(3.5) <> 4", "Return s.Rounded(2.5) = 2", "", {}, "confirmed", ""),
    "net: empty text is the same as nothing": ("Station.vb", "DOT-03", "name = Nothing", 'Return Not s.Same("a") AndAlso s.Same(Nothing)', 'Return s.Same("b")', 'Return s.Same("")', "", {}, "confirmed", ""),
    "net: correct code": ("Station.vb", "NUM-01", "x * 2", "Return s.Wrong(2) = 4", "Return s.Wrong(3) <> 6", "Return s.Wrong(5) = 11", "", {}, "not_reproduced", ""),
    "net: a server on this machine may be used": ("Station.vb", "NET-02", "s.Connect(", 's.Link("127.0.0.1", Check.Server(New Byte(0) {})) : Return True', 's.Link("127.0.0.1", Check.Server(New Byte(0) {}, True)) : Return False', "Return False", "", {}, "not_reproduced", ""),
    "net: a connection that leaves this machine": ("Station.vb", "NET-02", "s.Connect(", 's.Link("127.0.0.1", Check.Server(New Byte(0) {})) : Return True', "Return False", 's.Link("192.0.2.1", 80) : Return True', "", {}, "inconclusive", "leave this machine"),
    "net: a proof that never runs the flagged line": ("Station.vb", "NUM-01", "x * 2", "Return True", "Return False", "Return True", "", {}, "inconclusive", "never ran"),
    "net: a proof that calls harmless input an attack": ("Station.vb", "NUM-01", "x * 2", "Return s.Wrong(2) = 4", "Return s.Wrong(3) = 6", "Return True", "", {}, "inconclusive", "harmless input"),
    "net: a proof that fails by itself": ("Station.vb", "NUM-01", "x * 2", "Return s.Wrong(2) = 4", "Return s.Wrong(3) <> 6", 's.Wrong(1) : Throw New InvalidOperationException("mine")', "", {}, "inconclusive", "outside the flagged method"),
    "net: a proof that does not compile": ("Station.vb", "NUM-01", "x * 2", "Return Nope", "Return False", "Return True", "", {}, "inconclusive", "does not compile"),
    # VBA and Visual Basic 6
    "vba: a calculation that this engine does differently": ("Pump.bas", "NUM-01", "hours * 3600", "NormalUse = Seconds(2) = 7200", "Control = Seconds(9) <> 32400", "Attack = Seconds(24) = 1", "", {}, "inconclusive", "not the engine of Microsoft"),
    "vba: a number that does not fit": ("Pump.bas", "NUM-12", "Speed = CInt(raw)", 'NormalUse = Speed("1500") = 1500', 'Control = Speed("-1500") <> -1500', 'Attack = Speed("40000") = 1', "", {}, "confirmed", "error 6"),
    "vba: the corrected line": ("Pump.bas", "NUM-02", "CLng(hours) * 3600", "NormalUse = PlainSeconds(2) = 7200", "Control = PlainSeconds(9) <> 32400", "Attack = PlainSeconds(24) <> 86400", "", {}, "not_reproduced", ""),
    "vba: an object that is not there": ("Pump.bas", "VAL-03", "list(1)", 'Dim c As New Collection: c.Add "a": NormalUse = FirstName(c) = "a"', 'Dim c As New Collection: c.Add "b": Control = FirstName(c) <> "b"', 'Attack = FirstName(Nothing) = "x"', "", {}, "confirmed", "error 91"),
    "vba: a fault that nobody hears": ("Pump.bas", "ERR-01", "Level = CInt(text)", 'NormalUse = Level("80") = 80', 'Control = Level("80") = 50', 'Attack = Level("40000") = 50', "", {}, "confirmed", ""),
    "vba: text that becomes a command": ("Pump.bas", "CMD-01", "Shell", 'Ping "plc1": NormalUse = ProofSaid("Shell") = "cmd /c ping plc1" & vbLf', 'Ping "plc2": Control = InStr(ProofSaid("Shell"), "&") > 0', 'Ping "plc1 & echo marker": Attack = InStr(ProofSaid("Shell"), "& echo marker") > 0', "", {}, "confirmed", ""),
    "vba: a loop that never ends": ("Pump.bas", "TIM-04", "Do While value > 10", "WaitFor 5: NormalUse = True", "WaitFor 10: Control = False", "WaitFor 11: Attack = False", "", {"seconds": 3}, "confirmed", "no answer in time"),
    "vba: a word that ends the whole program": ("Pump.bas", "ERR-14", "End\n    End If", 'Halt "go": NormalUse = True', 'Halt "stop": Control = False', 'Halt "quit": Attack = False', "", {}, "confirmed", "ended the whole program"),
    "vba: typed text without a check": ("Pump.bas", "NUM-09", "CDbl(InputBox", 'ProofAnswer = "5": NormalUse = Setpoint() = 5 And ProofSaid("InputBox") = "Pressure" & vbLf', 'ProofAnswer = "6": Control = Setpoint() <> 6', 'ProofAnswer = "five": Attack = Setpoint() = 0', SHEET, {"stubs": ["Stand_Sheet.cls"]}, "confirmed", "error 13"),
    "vba: text that becomes a query": ("Pump.bas", "SQL-01", "cn.Execute(", 'Find_ cn, "P1": NormalUse = Right(cn.Sql, 4) = "\'P1\'"', 'Find_ cn, "P2": Control = InStr(cn.Sql, " OR ") > 0', 'Find_ cn, "x\' OR \'1\'=\'1": Attack = Right(cn.Sql, 10) = "OR \'1\'=\'1\'"', "Private cn As New Stand_ADODB_Connection", {"stubs": ["Stand_ADODB_Connection.cls"]}, "confirmed", ""),
    "vba: a stand-in for a counter of Windows": ("Pump.bas", "TIM-10", "GetTickCount() -", "ticks = 5000: NormalUse = Late(1000)", "ticks = 5000: Control = Late(4500)", "ticks = -2147483000: Attack = Late(2147483000)", "Private ticks As Long\nPublic Function Stand_GetTickCount() As Long\n    Stand_GetTickCount = ticks\nEnd Function", {}, "inconclusive", "not the engine of Microsoft"),
    "vba: a Windows call that the proof does not answer": ("Pump.bas", "TIM-10", "GetTickCount() -", "NormalUse = Late(1)", "Control = False", "Attack = False", "", {}, "inconclusive", "Stand_GetTickCount"),
    "vba: rounding to the even number": ("Pump.bas", "NUM-04", "Halves = CInt(x)", "NormalUse = Halves(2.4) = 2", "Control = Halves(3.5) <> 4", "Attack = Halves(2.5) = 2", "", {}, "confirmed", ""),
    "vba: a valve that stays open after an error": ("Pump.bas", "SAF-02", "comm.Run seconds_", "Dose 5: NormalUse = Not TankOpen", "Dose 6: Control = TankOpen", "On Error Resume Next: Dose 101: Attack = TankOpen", "", {}, "confirmed", ""),
    "vba: a class module": ("Tank.cls", "NUM-01", "hours = n", "Dim t As New Tank: NormalUse = t.Age = 1", "Dim t As New Tank: t.Age = 5: Control = t.Age <> 5", "Dim t As New Tank: t.Age = 40000: Attack = False", "", {}, "inconclusive", "outside the flagged method"),
    "vba: a call that goes too deep": ("Pump.bas", "QLT-13", "Depth(n - 1)", "NormalUse = Depth(5) = 5", "Control = Depth(50) <> 50", "Attack = Depth(100000000) = 1", "", {}, "confirmed", "ended"),
    "vba: line numbers, labels and #If": ("Pump.bas", "NUM-03", "1 / (h - 7)", "NormalUse = Handle_(8) = 4", "Control = Handle_(10) <> 5", "Attack = Handle_(7) = 9", "", {}, "confirmed", "error 11"),
    "vba: a form with a text box": ("Panel.frm", "NUM-09", "speed = Me.Text1.Text", 'Stand_Text1.Text = "5": Command1_Click: NormalUse = ProofSaid("MsgBox") = "running" & vbLf', 'Stand_Text1.Text = "6": Command1_Click: Control = False', 'Stand_Text1.Text = "fast": Command1_Click: Attack = False', "Public Stand_Text1 As New Stand_Box", {"stubs": ["Stand_Box.cls"]}, "inconclusive", "not the engine of Microsoft"),
    "vba: a proof that never runs the flagged line": ("Pump.bas", "NUM-01", "hours * 3600", "NormalUse = True", "Control = False", "Attack = True", "", {}, "inconclusive", "never ran"),
    "vba: a proof that fails by itself": ("Pump.bas", "NUM-01", "hours * 3600", "NormalUse = Seconds(2) = 7200", "Control = Seconds(9) <> 32400", "Dim i As Integer: Attack = Seconds(1) = 1\n    i = 40000", "", {}, "inconclusive", "outside the flagged method"),
    "vba: a proof that cannot be read": ("Pump.bas", "NUM-01", "hours * 3600", "NormalUse = Nope.Thing(1)", "Control = False", "Attack = False", "", {}, "inconclusive", "normalUse failed"),
    # VBScript and pages
    "vbs: a number that does not fit": ("Night.vbs", "NUM-12", "n = CByte(n + 1)", 'Set fso = ProofFiles: Make 3: NormalUse = Lines("day.csv") = 3', 'Set fso = ProofFiles: Make 200: Control = Lines("day.csv") <> 200', 'Set fso = ProofFiles: Make 300: Attack = Lines("day.csv") = 44', FILE, {}, "confirmed", "error 6"),
    "vbs: the part outside of procedures": ("Night.vbs", "FIL-02", 'fso.DeleteFile "day.csv"', "Script_Main: NormalUse = count = 0", "Script_Main: Control = count <> 0", 'Make 2: Script_Main: Attack = count = 2 And Not ProofFiles.FileExists("day.csv")', FILE, {}, "confirmed", ""),
    "vbs: a fault that nobody hears": ("Night.vbs", "ERR-01", "Level = CInt(text)", 'NormalUse = Level("80") = 80', 'Control = Level("80") = 50', 'Attack = Level("bad") = 50', "", {}, "confirmed", ""),
    "vbs: text that becomes a command": ("Night.vbs", "CMD-01", "ws.Run", 'Copy_ "a.csv": NormalUse = InStr(ProofSaid("Shell"), "copy a.csv") > 0 And ProofSaid("MsgBox") = "copied" & vbLf', 'Copy_ "b.csv": Control = InStr(ProofSaid("Shell"), "&") > 0', 'Copy_ "a & echo marker": Attack = InStr(ProofSaid("Shell"), "& echo marker") > 0', "", {}, "confirmed", ""),
    "vbs: a loop that never ends": ("Night.vbs", "WSH-08", "Do While n > 5", "Follow 1: NormalUse = True", "Follow 5: Control = False", "Follow 6: Attack = False", "", {"seconds": 2}, "confirmed", "no answer in time"),
    "vbs: a script that ends too early": ("Night.vbs", "ERR-14", "WScript.Quit 3", "Leave_ 1: NormalUse = True", "Leave_ 5: Control = False", "Leave_ 6: Attack = False", "", {}, "confirmed", "ended the whole program"),
    "vbs: a part that the proof does not answer": ("Night.vbs", "WSH-04", "CDO.Message", 'Mail "a": NormalUse = True', "Control = False", "Attack = False", "", {}, "inconclusive", "CDO.Message"),
    "vbs: correct code": ("Night.vbs", "NUM-01", "n * 2", "NormalUse = Double_(2) = 4", "Control = Double_(3) <> 6", "Attack = Double_(5) = 11", "", {}, "not_reproduced", ""),
    "vbs: a proof that fails by itself": ("Night.vbs", "NUM-01", "n * 2", "NormalUse = Double_(2) = 4", "Control = Double_(3) <> 6", "Dim x: Attack = Double_(5) = 11\n    x = CByte(300)", "", {}, "inconclusive", "outside the flagged method"),
    "asp: text that becomes a query": ("Login.asp", "SQL-01", "cn.Execute(", 'ProofSession.Put "user", "a": ProofRequest.Put "name", "Eva": Script_Main: NormalUse = InStr(ProofSaid("Sql"), "\'Eva\'") > 0', 'ProofSession.Put "user", "a": ProofRequest.Put "name", "Ada": Script_Main: Control = InStr(ProofSaid("Sql"), " OR ") > 0', 'ProofSession.Put "user", "a": ProofRequest.Put "name", "x\' OR \'1\'=\'1": Script_Main: Attack = InStr(ProofSaid("Sql"), "OR \'1\'=\'1\'") > 0', FAKE_DB, {}, "confirmed", ""),
    "asp: text that becomes part of the page": ("Login.asp", "WEB-01", "<%= name %>", 'ProofSession.Put "user", "a": ProofRequest.Put "name", "Eva": Script_Main: NormalUse = InStr(ProofSaid("Page"), "Eva") > 0', 'ProofSession.Put "user", "a": ProofRequest.Put "name", "Ada": Script_Main: Control = InStr(ProofSaid("Page"), "<") > 0', 'ProofSession.Put "user", "a": ProofRequest.Put "name", "<b>marker</b>": Script_Main: Attack = InStr(ProofSaid("Page"), "<b>marker</b>") > 0', FAKE_DB, {}, "confirmed", ""),
}
LINUX = {"net: text that becomes a command"}
STUBS = {"Stand_Sheet.cls": STAND_SHEET, "Stand_ADODB_Connection.cls": STAND_CONNECTION, "Stand_Box.cls": STAND_BOX}
EVERYWHERE = {"net: a missing value that is used", "net: two threads that wait for each other", "net: a fault that nobody hears", "net: a word that ends the whole program", "net: a call that goes too deep", "net: a connection that leaves this machine", "net: rounding to the even number", "net: a number that does not fit"}      # tried with every version found


def files():
    return {"net/Station.vb": STATION, "net/Machine.vb": MACHINE, "net/Plant.vbproj": PROJECT.format(unchecked="false"), "vba/Pump.bas": PUMP, "vba/Tank.cls": TANK, "vba/Shared_.bas": SHARED, "vba/Panel.frm": PANEL, "vbs/Night.vbs": NIGHT, "web/Login.asp": PAGE}


def place(name):
    return next(p for p in files() if p.endswith("/" + name))


def proof(name):
    """(file name, text) of the proof of a case."""
    file, _, _, normal, control, attack, extra, *_ = CASES[name]
    kind, form = (".vb", NET) if file.endswith(".vb") else (".vbs", VBS) if file.endswith((".vbs", ".asp")) else (".bas", VBA)
    return "Proof" + kind, form.replace("{extra}", extra).replace("{normal}", normal).replace("{control}", control).replace("{attack}", attack)
