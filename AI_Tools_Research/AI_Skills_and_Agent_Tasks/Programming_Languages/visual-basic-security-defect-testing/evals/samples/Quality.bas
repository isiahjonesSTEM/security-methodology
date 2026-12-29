Attribute VB_Name = "Quality"
' Planted defects: quality.
Option Explicit

Private Sub Forgotten()                                                    ' EXPECT VB-QLT-03
    Debug.Print "never called"
End Sub

Public Function Unused(ByVal a As Long) As Long
    Dim b As Long
    b = a * 2                                                              ' EXPECT VB-QLT-04
    Unused = a
End Function

Public Sub First(ByVal n As Integer, ByVal path As String)
    Print #n, "Report"
    Print #n, "Path: " & path
    Print #n, "Name: plant"
    Print #n, "State: ok"
    Print #n, "Pump: 1"
    Print #n, "End"
End Sub

Public Sub Second(ByVal n As Integer, ByVal path As String)
    Print #n, "Report"                                                     ' EXPECT VB-QLT-05
    Print #n, "Path: " & path
    Print #n, "Name: plant"
    Print #n, "State: ok"
    Print #n, "Pump: 1"
    Print #n, "End"
End Sub

Public Sub Empty_(ByVal ready As Boolean)
    If ready Then                                                          ' EXPECT VB-QLT-06
    End If
End Sub

Public Sub Open_()
    ' TODO: check the limit before release                                 ' EXPECT VB-QLT-07
    Debug.Print "open"
End Sub

Public Sub Always()
    Dim n As Long
    n = 5
    If n > 3 Then Debug.Print "yes"                                        ' EXPECT VB-QLT-08
End Sub

Public Sub Endless()
    Dim i As Long
    i = 1
    Do While i < 10                                                        ' EXPECT VB-QLT-09
        Debug.Print i
    Loop
End Sub

Public Sub Both(ByVal ready As Boolean)
    If ready Then                                                          ' EXPECT VB-QLT-11
        Debug.Print "same"
    Else
        Debug.Print "same"
    End If
End Sub

Public Sub Names_()
    Dim Date As String                                                     ' EXPECT VB-QLT-12
    Date = "today"
    Debug.Print Date
End Sub

Public Sub Columns_(ByVal ws As Worksheet, ByVal r As Long)
    Debug.Print ws.Cells(r, 3).Value, ws.Cells(r, 7).Value                 ' EXPECT VB-QLT-13
    Debug.Print ws.Cells(r, 11).Value, ws.Cells(r, 14).Value
End Sub

' EXPECT-NEXT VB-QLT-14
'    Dim i As Long
'    i = 1
'    Set ws = Nothing
'    ws.Close
'    If i > 5 Then
'        i = 7
'    End If
'    Exit Sub
Public Function Ways(ByVal n As Long) As Long                              ' EXPECT VB-QLT-01
    Ways = 1
    If n > 1 Then Ways = 2
    If n > 2 Then Ways = 3
    If n > 3 Then Ways = 4
    If n > 4 Then Ways = 5
    If n > 5 Then Ways = 6
    If n > 6 Then Ways = 7
    If n > 7 Then Ways = 8
    If n > 8 Then Ways = 9
    If n > 9 Then Ways = 10
    If n > 10 Then Ways = 11
    If n > 11 Then Ways = 12
    If n > 12 Then Ways = 13
    If n > 13 Then Ways = 14
    If n > 14 Then Ways = 15
    If n > 15 Then Ways = 16
    If n > 16 Then Ways = 17
    If n > 17 Then Ways = 18
    If n > 18 Then Ways = 19
    If n > 19 Then Ways = 20
    If n > 20 Then Ways = 21
    If n > 21 Then Ways = 22
    If n > 22 Then Ways = 23
    If n > 23 Then Ways = 24
    If n > 24 Then Ways = 25
    If n > 25 Then Ways = 26
End Function
