VERSION 5.00
Object = "{831FDD16-0C5C-11D2-A9FC-0000F8754DA1}#2.0#0"; "MSCOMCTL.OCX"                         ' EXPECT VB-OLD-02
Begin VB.Form Errors 
   Caption         =   "Pump"
   ClientHeight    =   3000
   Begin VB.Timer Timer1 
      Interval        =   1000
   End
   Begin VB.CommandButton cmdRead 
      Caption         =   "Read"
   End
   Begin VB.TextBox txtName 
      Height          =   300
   End
   Begin VB.ListBox lstLog 
      Height          =   900
   End
End
Attribute VB_Name = "Errors"
Option Explicit
' Planted defects: errors, COM objects, files, events and timers.

Private Declare Function CreatePen Lib "gdi32" (ByVal style As Long, ByVal width As Long, ByVal color As Long) As Long
Private Type Record_
    id As Long
    name As String
End Type
Private cn As ADODB.Connection

Public Sub KeepsGoing(ByVal path As String)
    On Error Resume Next                                                   ' EXPECT VB-ERR-01
    MkDir path
    If Err.Number <> 0 Then lstLog.Tag = "no folder"
    FileCopy path & "\a.txt", path & "\b.txt"
    SetAttr path & "\b.txt", vbReadOnly
    ChangeAll path
End Sub

Private Sub ChangeAll(ByVal path As String)
    On Error Resume Next                                                   ' EXPECT VB-ERR-02
    FileCopy path & "\c.txt", path & "\d.txt"
    SetAttr path & "\d.txt", vbHidden
End Sub

Public Sub Silent(ByVal path As String)
    On Error GoTo Oops
    FileCopy path, path & ".new"
    Exit Sub
Oops:                                                                      ' EXPECT VB-ERR-03
    Resume Next
End Sub

Public Sub RunsInto(ByVal path As String)
    On Error GoTo Oops
    FileCopy path, path & ".new"
Oops:                                                                      ' EXPECT VB-ERR-04
    MsgBox "Failed: " & Err.Description
End Sub

Public Sub Again(ByVal path As String)
    On Error GoTo Oops
    FileCopy path, path & ".new"
    Exit Sub
Oops:
    Debug.Print "again"
    Resume                                                                 ' EXPECT VB-ERR-05
End Sub

Public Sub HandlerFails(ByVal path As String)
    On Error GoTo Oops
    FileCopy path, path & ".new"
    Exit Sub
Oops:
    cn.Execute "INSERT INTO errors (n) VALUES (1)"                         ' EXPECT VB-ERR-06
End Sub

Private Sub cmdRead_Click()
    cn.Open                                                                ' EXPECT VB-ERR-07
    lstLog.Tag = "open"
End Sub

Public Sub WrongWay(ByVal text As String)
    On Error Resume Next
    If CLng(text) > 5 Then                                                 ' EXPECT VB-ERR-08
        lstLog.Tag = "more than five"
    End If
    If Err.Number <> 0 Then lstLog.Tag = "no number"
    On Error GoTo 0
End Sub

Public Sub Cleared(ByVal path As String)
    On Error Resume Next
    MkDir path
    On Error GoTo 0
    If Err.Number <> 0 Then lstLog.Tag = "no folder"                       ' EXPECT VB-ERR-09
End Sub

Public Sub ShowsSql(ByVal strSQL As String)
    MsgBox "Error in " & strSQL                                            ' EXPECT VB-ERR-10
End Sub

Public Sub Hourglass(ByVal path As String)
    Screen.MousePointer = vbHourglass                                      ' EXPECT VB-ERR-11
    FileCopy path, path & ".new"
    Screen.MousePointer = vbDefault
End Sub

Public Sub Raises()
    Err.Raise 5, "Pump", "Pressure is missing"                             ' EXPECT VB-ERR-13
End Sub

Public Sub Quits()
    End                                                                    ' EXPECT VB-ERR-15
End Sub

Public Sub Sub_()
    GoSub Part                                                             ' EXPECT VB-ERR-16 VB-OLD-03
    Exit Sub
Part:
    Debug.Print "part"
End Sub

Public Function OneNumber(ByVal path As String) As Boolean
    On Error Resume Next
    FileCopy path, path & ".new"
    If Err.Number = 53 Then MsgBox "File not found"                        ' EXPECT VB-ERR-17
    On Error GoTo 0
    OneNumber = True
End Function

Public Sub LeavesWithGoto(ByVal path As String)
Start:
    On Error GoTo Oops
    FileCopy path, path & ".new"
    Exit Sub
Oops:
    path = path & "1"
    GoTo Start                                                             ' EXPECT VB-ERR-18
End Sub

' COM objects
Public Sub Report()
    Dim xl As Object
    Set xl = CreateObject("Excel.Application")                             ' EXPECT VB-OBJ-01
    xl.Workbooks.Add
End Sub

Public Function Count_() As Long
    Dim rs As ADODB.Recordset
    Set rs = cn.Execute("SELECT COUNT(id) FROM pumps")                     ' EXPECT VB-OBJ-02
    If Not rs.EOF Then Count_ = CLng(rs.Fields(0).Value)
End Function

Public Sub AsNew()
    Dim list As New Collection
    Set list = Nothing
    If list Is Nothing Then Debug.Print "gone"                             ' EXPECT VB-OBJ-04
End Sub

Public Sub NoSuchMember()
    Dim fso As Object
    Set fso = CreateObject("Scripting.FileSystemObject")
    Debug.Print fso.FileExist("a.txt")                                     ' EXPECT VB-OBJ-05
End Sub

Public Sub WholeField(ByVal rs As ADODB.Recordset)
    Dim d As New Dictionary
    d.Add "name", rs("name")                                               ' EXPECT VB-OBJ-06
End Sub

Public Sub AfterClose(ByVal path As String)
    Dim fso As Object, ts As Object
    Set fso = CreateObject("Scripting.FileSystemObject")
    Set ts = fso.OpenTextFile(path)
    ts.Close
    Debug.Print ts.ReadLine                                                ' EXPECT VB-OBJ-08
End Sub

' files, handles, memory
Public Sub NotClosed(ByVal path As String)
    Dim n As Integer
    n = FreeFile
    Open path For Append As #n                                             ' EXPECT VB-RES-01
    Print #n, "started"
End Sub

Public Sub Fixed_(ByVal path As String)
    Open path For Append As #1                                             ' EXPECT VB-RES-02
    Print #1, "started"
    Close                                                                  ' EXPECT VB-RES-03
End Sub

Private Sub Timer1_Timer()
    lstLog.AddItem "alive"                                                 ' EXPECT VB-RES-04
End Sub

Public Sub ManyForms()
    Dim i As Long, f As Form
    For i = 1 To 10
        Set f = New frmTrend                                               ' EXPECT VB-RES-05
        f.Show
    Next i
End Sub

Public Sub Draw()
    Dim pen As Long
    pen = CreatePen(0, 1, 255)                                             ' EXPECT VB-RES-06
    If pen = 0 Then MsgBox "no pen"
End Sub

Public Sub Temporary()
    Dim n As Integer
    n = FreeFile
    Open "C:\Temp\result.txt" For Output As #n                             ' EXPECT VB-RES-08
    Print #n, "x"
    Close #n
End Sub

Public Sub Records(ByVal path As String)
    Dim n As Integer, one As Record_
    n = FreeFile
    Open path For Random As #n                                             ' EXPECT VB-RES-09
    Put #n, 1, one                                                         ' EXPECT VB-RES-09
    Close #n
End Sub

Public Sub Shared_()
    Dim n As Integer
    n = FreeFile
    Open "\\server\log\pump.txt" For Append As #n                          ' EXPECT VB-RES-10
    Print #n, "x"
    Close #n
End Sub

' events and timers
Private Sub cmdStart_Click()                                               ' EXPECT VB-GUI-06
    Dim i As Long
    For i = 1 To 100000
        DoEvents                                                           ' EXPECT VB-EVT-01
    Next i
End Sub

Private Sub txtName_Change()
    txtName.Text = UCase$(txtName.Text)                                    ' EXPECT VB-EVT-02
End Sub

Private Sub Timer2_Timer()                                                 ' EXPECT VB-GUI-06
    On Error GoTo Oops
    cn.Execute "UPDATE state SET alive = 1 WHERE id = 1"                   ' EXPECT VB-EVT-03
    Exit Sub
Oops:
    lstLog.Tag = "database"
End Sub

Public Sub TooLong()
    Timer1.Interval = 100000                                               ' EXPECT VB-EVT-04
End Sub

Public Sub Keys()
    SendKeys "{ENTER}"                                                     ' EXPECT VB-EVT-12 VB-OLD-04
End Sub
