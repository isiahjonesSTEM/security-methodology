Attribute VB_Name = "Clean"
' Correct code that looks like the planted defects. Nothing here may be reported.
Option Explicit

Private Declare PtrSafe Function GetComputerNameA Lib "kernel32" (ByVal buffer As String, ByRef size As Long) As Long
Private Declare PtrSafe Function GetTickCount64 Lib "kernel32" () As LongLong
Private Const FIRST_ROW As Long = 2
Private mBusy As Boolean

Public Function ComputerOf() As String
    Dim buffer As String, size As Long
    size = 256
    buffer = String$(256, vbNullChar)
    If GetComputerNameA(buffer, size) <> 0 Then ComputerOf = Left$(buffer, size)
End Function

Public Function ReadLimit(ByVal cn As ADODB.Connection, ByVal tag As String) As Variant
    Dim cmd As ADODB.Command, rs As ADODB.Recordset
    ReadLimit = Null
    On Error GoTo CleanUp
    Set cmd = New ADODB.Command
    Set cmd.ActiveConnection = cn
    cmd.CommandText = "SELECT high FROM limits WHERE tag = ?"
    cmd.Parameters.Append cmd.CreateParameter("tag", adVarChar, adParamInput, 40, tag)
    Set rs = cmd.Execute
    If Not rs.EOF Then
        If Not IsNull(rs.Fields("high").Value) Then ReadLimit = CDbl(rs.Fields("high").Value)
    End If
CleanUp:
    If Not rs Is Nothing Then
        If rs.State <> 0 Then rs.Close
    End If
    If Err.Number <> 0 Then Err.Raise Err.Number, "ReadLimit", Err.Description
End Function

Public Function LastRow(ByVal ws As Worksheet) As Long
    LastRow = ws.Cells(ws.Rows.Count, 1).End(xlUp).Row
End Function

Public Function Total(ByVal ws As Worksheet) As Double
    Dim data As Variant, r As Long
    data = ws.Range("A1:B500").Value
    For r = LBound(data, 1) To UBound(data, 1)
        If Not IsError(data(r, 2)) Then
            If IsNumeric(data(r, 2)) Then Total = Total + CDbl(data(r, 2))
        End If
    Next r
End Function

Public Sub WriteTable(ByVal path As String, ByVal lines As Collection)
    Dim n As Integer, line As Variant
    On Error GoTo Failed
    n = FreeFile
    Open path For Append Lock Write As #n
    For Each line In lines
        Print #n, line
    Next line
    Close #n
    Exit Sub
Failed:
    Close #n
    Err.Raise vbObjectError + 513, "WriteTable", "The table was not written: " & Err.Description
End Sub

Public Sub ReadSpeed()
    Dim text As String, speed As Double
    text = InputBox("Speed, 0 to 1500")
    If Len(text) = 0 Then Exit Sub
    If Not IsNumeric(text) Then
        MsgBox "Please type a number"
        Exit Sub
    End If
    speed = CDbl(text)
    If speed < 0 Or speed > 1500 Then
        MsgBox "Please stay between 0 and 1500"
        Exit Sub
    End If
    ThisWorkbook.Worksheets("Setup").Range("B2").Value = speed
End Sub

Public Function Part(ByVal text As String, ByVal separator As String, ByVal index As Long) As String
    Dim parts() As String
    parts = Split(text, separator)
    If index >= LBound(parts) And index <= UBound(parts) Then Part = parts(index)
End Function

Public Function Before(ByVal text As String, ByVal separator As String) As String
    Dim at As Long
    at = InStr(text, separator)
    If at > 0 Then
        Before = Left$(text, at - 1)
    Else
        Before = text
    End If
End Function

Public Sub RemoveEmpty(ByVal list As Collection)
    Dim i As Long
    For i = list.Count To 1 Step -1
        If list(i) = "" Then list.Remove i
    Next i
End Sub

Public Function Mean(ByVal list As Collection) As Double
    Dim item As Variant, sum As Double
    If list.Count = 0 Then Exit Function
    For Each item In list
        sum = sum + item
    Next item
    Mean = sum / list.Count
End Function

Public Function Near(ByVal a As Double, ByVal b As Double) As Boolean
    Near = Abs(a - b) < 0.0001
End Function

Public Function LowBits(ByVal n As Long) As Long
    LowBits = n And &HFFFF&
End Function

Public Function SecondsOfDay() As Long
    SecondsOfDay = 24& * 3600
End Function

Public Sub WithoutEvents(ByVal ws As Worksheet, ByVal value As Double)
    On Error GoTo Done
    Application.EnableEvents = False
    ws.Range("B2").Value = value
Done:
    Application.EnableEvents = True
    If Err.Number <> 0 Then MsgBox "The value was not written: " & Err.Description
End Sub

Public Function SheetExists(ByVal book As Workbook, ByVal name As String) As Boolean
    Dim ws As Worksheet
    On Error Resume Next
    Set ws = book.Worksheets(name)
    On Error GoTo 0
    SheetExists = Not ws Is Nothing
End Function

Public Sub Once()
    If mBusy Then Exit Sub
    mBusy = True
    DoEvents
    mBusy = False
End Sub

Public Function Elapsed(ByVal start As LongLong) As LongLong
    Elapsed = GetTickCount64() - start
End Function

Public Function FileStamp() As String
    FileStamp = "report_" & Format$(Now, "yyyy-mm-dd_hhnnss") & ".csv"
End Function

Public Sub Headings(ByVal ws As Worksheet)
    ws.Cells(FIRST_ROW - 1, 1).Value = "Tag"
    ws.Cells(FIRST_ROW - 1, 2).Value = "Limit"
End Sub

Public Function Mode(ByVal code As String) As String
    Select Case LCase$(code)
        Case "a": Mode = "auto"
        Case "h": Mode = "hand"
        Case Else: Mode = "unknown"
    End Select
End Function

Public Function MatchRow(ByVal ws As Worksheet, ByVal tag As String) As Long
    Dim at As Variant
    at = Application.Match(tag, ws.Columns(1), 0)
    If Not IsError(at) Then MatchRow = CLng(at)
End Function

Public Function FindTag(ByVal ws As Worksheet, ByVal tag As String) As String
    Dim hit As Range
    Set hit = ws.Columns(1).Find(What:=tag, LookIn:=xlValues, LookAt:=xlWhole, MatchCase:=True)
    If Not hit Is Nothing Then FindTag = hit.Address
End Function
