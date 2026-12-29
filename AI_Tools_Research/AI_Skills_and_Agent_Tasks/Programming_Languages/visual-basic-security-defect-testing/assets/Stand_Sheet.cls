VERSION 1.0 CLASS
BEGIN
  MultiUse = -1  'True
END
Attribute VB_Name = "Stand_Sheet"
' A small sheet for proofs, together with Stand_Cell.cls. Give it back from Stand_Worksheets, and set cells before the call: sheet.Range("B7").Value = 5
Option Explicit
Private all_ As String

Public Function Range(ByVal address As String) As Object
    Dim one As New Stand_Cell
    Set one.Sheet = Me
    one.Name = UCase$(address)
    Set Range = one
End Function

Public Function Cells(ByVal row As Long, ByVal column As Long) As Object
    Set Cells = Me.Range(Chr$(64 + column) & row)
End Function

Public Function Take(ByVal name As String) As Variant
    Dim start As Long
    Dim text As String
    start = InStr(all_, vbLf & name & "=")
    If start = 0 Then Exit Function
    text = Mid$(all_, start + Len(name) + 2)
    text = Left$(text, InStr(text, vbLf) - 1)
    If IsNumeric(text) Then
        Take = CDbl(text)
    Else
        Take = text
    End If
End Function

Public Sub Keep(ByVal name As String, ByVal new_ As Variant)
    all_ = vbLf & name & "=" & new_ & vbLf & all_
End Sub
