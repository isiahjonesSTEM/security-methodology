Attribute VB_Name = "Values"
' Planted defects: values, Variant and numbers.
' EXPECT-NEXT VB-VAL-01
Public Total, Limit As Double                                              ' EXPECT VB-VAL-11
Private Book_ As Object

Public Sub Names()                                                         ' EXPECT-NEXT VB-VAL-11
    Dim pumpSpeed, rate As Double
    rate = 1.5
    pumpSpeed = 10                                                         ' EXPECT VB-QLT-04
    Debug.Print pumpSped * rate                                            ' EXPECT VB-VAL-02
End Sub

Public Sub Missing_()
    Dim target As Range
    target.Value = 5                                                       ' EXPECT VB-VAL-03
End Sub

Public Sub Search(ByVal key As String)
    Dim hit As Range
    Set hit = Worksheets("Data").Cells.Find(key, LookIn:=xlValues, LookAt:=xlWhole, MatchCase:=False)
    hit.Value = "found"                                                    ' EXPECT VB-VAL-04
End Sub

Public Sub BothSides(ByVal list As Collection)
    If Not list Is Nothing And list.Count > 0 Then Debug.Print "full"      ' EXPECT VB-VAL-05
End Sub

Public Function ReadName(ByVal cn As ADODB.Connection) As String
    Dim rs As ADODB.Recordset
    Set rs = cn.Execute("SELECT name FROM pumps")
    If Not rs.EOF Then ReadName = rs("name")                               ' EXPECT VB-VAL-06
    rs.Close
End Function

Public Function IsUnknown(ByVal v As Variant) As Boolean
    If v = Null Then IsUnknown = True                                      ' EXPECT VB-VAL-07
End Function

Public Sub NoSet()
    Dim d As Object
    d = CreateObject("Scripting.Dictionary")                               ' EXPECT VB-VAL-08 VB-QLT-04
End Sub

Public Sub TooMuchSet()
    Dim n As Variant
    Set n = 5                                                              ' EXPECT VB-VAL-09
    Debug.Print n
End Sub

Public Function Level(ByVal raw As Long) As Double                         ' EXPECT VB-VAL-10
    Dim scaled As Double
    scaled = raw * 0.1
    Debug.Print scaled
End Function

Public Function Reader(ByVal ready As Boolean) As Collection               ' EXPECT VB-VAL-10
    If ready Then Set Reader = New Collection
End Function

Public Sub TextOrder()
    Dim typed As String
    typed = InputBox("Speed")
    If typed > "100" Then MsgBox "too fast"                                ' EXPECT VB-VAL-12
End Sub

Public Sub PlusSign(ByVal count As Long)
    Dim s As String
    s = "Total: " + count                                                  ' EXPECT VB-VAL-13
    Debug.Print s
End Sub

Public Sub NotNumber(ByVal line As String)
    If Not InStr(line, "OK") Then MsgBox "bad"                             ' EXPECT VB-VAL-14
End Sub

Public Sub TrueIsMinusOne(ByVal running As Boolean)
    If running = 1 Then MsgBox "runs"                                      ' EXPECT VB-VAL-15
End Sub

Public Sub Optional_(Optional ByVal speed As Long)
    If IsMissing(speed) Then speed = 50                                    ' EXPECT VB-VAL-16
    Debug.Print speed
End Sub

Public Sub Caller()
    Dim tag As String
    tag = " P101 "
    Lookup tag
    Debug.Print tag
End Sub

Private Sub Lookup(name As String)
    name = Trim$(name)                                                     ' EXPECT VB-VAL-17
    Debug.Print name
End Sub

Public Sub Between(ByVal x As Double)
    If 0 < x < 10 Then MsgBox "in range"                                   ' EXPECT VB-VAL-18
End Sub

Public Sub HiddenDate(ByVal sheet As Worksheet)
    Dim day_ As Date, typed As String
    typed = InputBox("Date")
    day_ = typed                                                           ' EXPECT VB-VAL-19
    Debug.Print day_
End Sub

Public Function Rate_(ByVal n As Double, ByVal all As Double) As Double
    Rate_ = IIf(all = 0, 0, n / all)                                       ' EXPECT VB-VAL-20
End Function

Public Sub KeepsValue(ByVal rowsToRead As Long)
    Dim i As Long, k As Long
    For i = 1 To rowsToRead
        Dim sum As Double                                                  ' EXPECT VB-VAL-21
        For k = 1 To 3
            sum = sum + i
        Next k
        Debug.Print sum
    Next i
End Sub

Public Sub Choose_()
    Select Case InputBox("Mode")                                           ' EXPECT VB-VAL-22
        Case "1": Debug.Print "auto"
        Case "2": Debug.Print "hand"
    End Select
End Sub

Public Sub SameObject(ByVal a As Collection, ByVal b As Collection)
    If a = b Then Debug.Print "same"                                       ' EXPECT VB-VAL-23
End Sub

Public Sub NeverEmpty()
    Dim s As String
    s = Worksheets("Data").Range("A1").Value
    If IsEmpty(s) Then MsgBox "nothing there"                              ' EXPECT VB-VAL-24
End Sub

Public Sub Brackets()
    Dim cell As Range
    Set cell = Worksheets("Data").Range("A1")
    ShowIt (cell)                                                          ' EXPECT VB-VAL-25
End Sub

Private Sub ShowIt(ByVal what As Variant)
    Debug.Print TypeName(what)
End Sub

' numbers
Public Sub Seconds()
    Dim s As Long
    s = 24 * 3600                                                          ' EXPECT VB-NUM-01
    Debug.Print s
End Sub

Public Sub LastRow()
    Dim r As Integer
    r = Worksheets("Data").Cells(Rows.Count, 1).End(xlUp).Row              ' EXPECT VB-NUM-02
    Debug.Print r
End Sub

Public Sub Average(ByVal cn As ADODB.Connection)
    Dim n As Long, sum As Double, rs As ADODB.Recordset
    Set rs = cn.Execute("SELECT v FROM t")
    Do While Not rs.EOF
        n = n + 1
        rs.MoveNext
    Loop
    rs.Close
    Debug.Print sum / n                                                    ' EXPECT VB-NUM-03
End Sub

Public Function HalfUp(ByVal a As Long, ByVal b As Long) As Long
    If b <> 0 Then HalfUp = CLng(a / b)                                    ' EXPECT VB-NUM-04
End Function

Public Function Reached(ByVal actual As Double, ByVal wanted As Double) As Boolean
    Reached = (actual = wanted)                                            ' EXPECT VB-NUM-05
End Function

Public Sub Steps()
    Dim x As Double
    For x = 0 To 1 Step 0.1                                                ' EXPECT VB-NUM-06
        Debug.Print x
    Next x
End Sub

Public Function Boxes(ByVal weight As Double) As Long
    Boxes = weight \ 2.5                                                   ' EXPECT VB-NUM-07
End Function

Public Function LowWord(ByVal n As Long) As Long
    LowWord = n And &HFFFF                                                 ' EXPECT VB-NUM-08
End Function

Public Sub Typed()
    Dim n As Long, s As String
    s = InputBox("How many?")
    n = CLng(s)                                                            ' EXPECT VB-NUM-09
    Debug.Print n
End Sub

Public Sub WithVal()
    Dim x As Double
    x = Val(InputBox("Pressure"))                                          ' EXPECT VB-NUM-10
    Debug.Print x
End Sub

Public Sub OnlyNumeric()
    Dim s As String, n As Double
    s = InputBox("Setpoint")
    If IsNumeric(s) Then                                                   ' EXPECT VB-NUM-11
        n = CDbl(s)
        Debug.Print n
    End If
End Sub

Public Function OneByte(ByVal value As Long) As Byte
    OneByte = CByte(value)                                                 ' EXPECT VB-NUM-12
End Function

Public Function Square(ByVal x As Double) As Double
    Square = -x ^ 2                                                        ' EXPECT VB-NUM-13
End Function

Public Sub Flags(ByVal state As Long)
    If state And 4 = 4 Then Debug.Print "alarm"                            ' EXPECT VB-NUM-13
End Sub

Public Function Money(ByVal price As Currency, ByVal factor As Single) As Currency
    Money = price * factor                                                 ' EXPECT VB-NUM-14
End Function

Public Function Lot() As Long
    Lot = Int(Rnd * 1000)                                                  ' EXPECT VB-NUM-15
End Function

Public Function Middle(ByVal a As Long, ByVal b As Long) As Long
    Middle = (a + b) / 2                                                   ' EXPECT VB-NUM-16
End Function

Public Sub Position(ByRef names() As String, ByVal wanted As String)
    Dim i As Long
    For i = LBound(names) To UBound(names)
        If names(i) = wanted Then Exit For
    Next i
    Debug.Print names(i)                                                   ' EXPECT VB-NUM-17
End Sub

Public Sub AllBytes()
    Dim b As Byte
    For b = 0 To 255                                                       ' EXPECT VB-NUM-18
        Debug.Print b
    Next b
End Sub
