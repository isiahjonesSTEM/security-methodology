Attribute VB_Name = "Times"
' Planted defects: time, text, arrays and collections.
Option Explicit

Private Declare PtrSafe Function GetTickCount Lib "kernel32" () As Long
Private Declare PtrSafe Function GetUserNameA Lib "advapi32" (ByVal buffer As String, ByRef size As Long) As Long

Public Sub Pause(ByVal seconds As Single)
    Dim start As Single
    start = Timer
    Do While Timer < start + seconds                                       ' EXPECT VB-TIM-01
        DoEvents
    Loop
End Sub

Public Sub Imported()
    Dim d As Date
    d = CDate(InputBox("Date of the test"))                                ' EXPECT VB-TIM-02
    Debug.Print d
End Sub

Public Sub Since(ByVal cn As ADODB.Connection, ByVal from_ As Date)
    cn.Execute "DELETE FROM history WHERE t < '" & from_ & "'"             ' EXPECT VB-TIM-03
End Sub

Public Sub WaitForBrowser(ByVal page As Object)
    Do While page.Busy                                                     ' EXPECT VB-TIM-04
    Loop
End Sub

Public Function Stamp() As String
    Stamp = CStr(Date) & " " & CStr(Time)                                  ' EXPECT VB-TIM-05
End Function

Public Function Short_(ByVal t As Date) As String
    Short_ = Format(t, "mm:ss")                                            ' EXPECT VB-TIM-06
End Function

Public Function Age(ByVal installed As Date) As Long
    Age = DateDiff("yyyy", installed, Date)                                ' EXPECT VB-TIM-07
End Function

Public Function Runtime(ByVal start As Date) As Double
    Runtime = Now - start                                                  ' EXPECT VB-TIM-08
End Function

Public Function ShortYear(ByVal d As Date) As String
    ShortYear = Format(d, "dd.mm.yy")                                      ' EXPECT VB-TIM-09
End Function

Public Sub Ticks(ByVal limit As Long)
    Dim start As Long
    start = GetTickCount()
    Do
        DoEvents
        If GetTickCount() > start + limit Then Exit Do                     ' EXPECT VB-TIM-10
    Loop
End Sub

Public Sub Waits()
    Application.Wait Now + TimeSerial(0, 0, 5)                             ' EXPECT VB-TIM-11
End Sub

' text
Public Sub Comma(ByVal cn As ADODB.Connection, ByVal level As Double)
    cn.Execute "UPDATE tank SET level = " & level & " WHERE id = 1"        ' EXPECT VB-TXT-01
End Sub

Public Sub Capital()
    Dim answer As String
    answer = InputBox("yes or no")
    If answer = "yes" Then Debug.Print "go"                                ' EXPECT VB-TXT-02
End Sub

Public Function Matches(ByVal name As String) As Boolean
    Matches = name Like InputBox("Search for") & "*"                       ' EXPECT VB-TXT-03
End Function

Public Function FirstWord(ByVal line As String) As String
    FirstWord = Left$(line, InStr(line, " ") - 1)                          ' EXPECT VB-TXT-04
End Function

Public Function Degree() As String
    Degree = Chr(176) & "C"                                                ' EXPECT VB-TXT-05
End Function

Public Function UserOf() As String
    Dim buffer As String, size As Long
    size = 255
    buffer = Space$(255)
    If GetUserNameA(buffer, size) = 0 Then Exit Function
    UserOf = "User " & buffer                                              ' EXPECT VB-TXT-06
End Function

Public Sub ReadCsv(ByVal path As String)
    Dim n As Integer, line As String, parts() As String
    n = FreeFile
    Open path For Input As #n
    Line Input #n, line
    Close #n
    parts = Split(line, ";")                                               ' EXPECT VB-TXT-07
    Debug.Print parts(2)                                                   ' EXPECT VB-COL-07
End Sub

Public Function AllNames(ByVal rs As ADODB.Recordset) As String
    Do While Not rs.EOF
        AllNames = AllNames & rs.Fields("name").Value & vbCrLf             ' EXPECT VB-TXT-08
        rs.MoveNext
    Loop
End Function

Public Function Tag_(ByVal text As String) As Boolean
    Dim re As Object
    Set re = CreateObject("VBScript.RegExp")                               ' EXPECT VB-WSH-01
    re.Pattern = "^(\w+)+$"                                                ' EXPECT VB-TXT-09
    Tag_ = re.Test(text)
End Function

' arrays and collections
Public Sub Pick(ByRef names() As String)
    Dim n As Long, fixed_(1 To 5) As Long
    On Error GoTo Failed
    n = CLng(InputBox("Which one?"))
    Debug.Print names(n)                                                   ' EXPECT VB-COL-01
    Debug.Print fixed_(6)                                                  ' EXPECT VB-COL-01
    Exit Sub
Failed:
    MsgBox "Please type a number that is in the list"
End Sub

Public Sub FromOne(ByVal line As String)
    Dim parts() As String, i As Long
    parts = Split(line, ",")
    For i = 1 To UBound(parts)                                             ' EXPECT VB-COL-02
        Debug.Print parts(i)
    Next i
End Sub

Public Sub NotSized()
    Dim values() As Double
    values(0) = 1.5                                                        ' EXPECT VB-COL-03 VB-QLT-04
End Sub

Public Sub Loses(ByVal cells_ As Collection)
    Dim got() As String, i As Long
    For i = 1 To cells_.Count
        ReDim got(1 To i)                                                  ' EXPECT VB-COL-04
        got(i) = cells_(i)
    Next i
End Sub

Public Sub Removes(ByVal list As Collection)
    Dim i As Long
    For i = 1 To list.Count
        If list(i) = "" Then list.Remove i                                 ' EXPECT VB-COL-05
    Next i
End Sub

Public Function Price(ByVal prices As Dictionary, ByVal part As String) As Double
    Price = prices.Item(part)                                              ' EXPECT VB-COL-06
End Function

Public Sub ZeroSheet()
    Dim i As Long
    For i = 0 To ThisWorkbook.Worksheets.Count - 1                         ' EXPECT VB-COL-08
        Debug.Print ThisWorkbook.Worksheets(i).Name
    Next i
End Sub

Public Sub AnySize()
    Dim n As Long, a() As Double
    On Error GoTo Failed
    n = CLng(InputBox("How many?"))
    ReDim a(1 To n)                                                        ' EXPECT VB-COL-09
    Exit Sub
Failed:
    MsgBox "This is not possible"
End Sub

Public Sub Grows(ByVal list As Collection)
    Dim x As Variant
    For Each x In list
        If x = "A" Then list.Add "B"                                       ' EXPECT VB-COL-10
    Next x
End Sub
