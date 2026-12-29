Attribute VB_Name = "Field"
' Mistakes and look-alikes of the kind that real projects have. The names and the code are made up.
Option Explicit

Private Const FIRST_PORT As Long = &HC000 - 16   ' EXPECT VB-NUM-08
Private Const FIRST_PORT_OK As Long = &HC000& - 16&
Private Const NO_HANDLE As LongLong = 0^
Private mNames() As String

Public Sub Collect(ByVal name As String)
Attribute Collect.VB_Description = "Adds a name to the list"
    ReDim mNames(0 To UBound(mNames) + 1)   ' EXPECT VB-COL-04
    mNames(UBound(mNames)) = name
End Sub

Public Sub CollectOk(ByVal name As String)
    If (Not Not mNames) = 0 Then ReDim mNames(0 To 0) Else ReDim Preserve mNames(0 To UBound(mNames) + 1)
    mNames(UBound(mNames)) = name
End Sub

Public Function PumpsBySheet(ByVal sheet As Worksheet) As Object
    Dim found As Object, r As Long
    Set found = CreateObject("Scripting.Dictionary")
    For r = 2 To 40
        found.Add CStr(sheet.Cells(r, 1).Value), r   ' EXPECT VB-COL-06
    Next r
    Set PumpsBySheet = found
End Function

Public Function PumpsBySheetOk(ByVal sheet As Worksheet) As Object
    Dim found As Object, r As Long, tag As String
    Set found = CreateObject("Scripting.Dictionary")
    For r = 2 To 40
        tag = CStr(sheet.Cells(r, 1).Value)
        If Not found.Exists(tag) Then found.Add tag, r
    Next r
    Set PumpsBySheetOk = found
End Function

Public Function ColorOf(ByVal sheet As Worksheet) As Long
    ColorOf = sheet.Range("B2:B40").Interior.Color   ' EXPECT VB-VAL-06
End Function

Public Function ColorOfOk(ByVal sheet As Worksheet) As Long
    Dim mixed As Variant
    mixed = sheet.Range("B2:B40").Interior.Color
    If Not IsNull(mixed) Then ColorOfOk = mixed
End Function

Public Function StateOf(ByVal code As Long) As String
    If code = 0& Then
        StateOf = "idle"
    ElseIf code = &H8001& Or code = &H8002& Then
        StateOf = "running"
    Else
        StateOf = "unknown"
    End If
End Function

Public Function HalfSpeed(ByVal speed As Byte) As Byte
    HalfSpeed = speed \ 2
End Function

Public Sub Place(ByVal host As Object)
    Dim activeSheet As String
    activeSheet = "Pumps"
    host.Top = Application.Top + 110
    host.Left = Application.Left + 25
    host.Caption = activeSheet
End Sub

Public Function Mean(ByRef samples() As Double, ByVal n As Long) As Double
    Dim i As Long, total As Double
    For i = 0 To n - 1
        total = total + samples(i) / n
    Next i
    Mean = total
End Function

Public Function HasSlicers() As Boolean
    HasSlicers = Application.Version >= 14#   ' EXPECT VB-VAL-12 VB-OLD-06
End Function

Public Function HasSlicersOk() As Boolean
    HasSlicersOk = Val(Application.Version) >= 14#   ' EXPECT VB-OLD-06
End Function
