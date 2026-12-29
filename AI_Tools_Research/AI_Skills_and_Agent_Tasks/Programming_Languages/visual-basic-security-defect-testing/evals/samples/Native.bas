Attribute VB_Name = "Native"
' Planted defects: functions of Windows, commands and code made from text.
Option Explicit

Private Declare Function MessageBeep Lib "user32" (ByVal kind As Long) As Long    ' EXPECT VB-NAT-01
Private Declare PtrSafe Function GetTempPathA Lib "kernel32" (ByVal size As Long, ByVal buffer As String) As Long
Private Declare PtrSafe Function GetComputerNameA Lib "kernel32" (ByVal buffer As String, ByRef size As Long) As Long
Private Declare PtrSafe Function RegSetValueExA Lib "advapi32" (ByVal hKey As LongPtr, ByVal name As String, ByVal zero As Long, ByVal kind As Long, ByRef value As Long, ByVal size As Long) As Long
Private Declare PtrSafe Function GetLastError Lib "kernel32" () As Long           ' EXPECT VB-NAT-04
Private Declare PtrSafe Sub CopyMemory Lib "kernel32" Alias "RtlMoveMemory" (ByRef dest As Any, ByRef source As Any, ByVal length As LongPtr)
Private Declare PtrSafe Function SetWindowTextW Lib "user32" (ByVal hWnd As LongPtr, ByVal text As String) As Long    ' EXPECT VB-NAT-06
Private Declare PtrSafe Function SetTimer Lib "user32" (ByVal hWnd As LongPtr, ByVal id As LongPtr, ByVal ms As Long, ByVal proc As LongPtr) As LongPtr
Private Declare PtrSafe Function plcWrite Lib "plcdrv.dll" (ByVal address As Long, ByVal value As Long) As Long    ' EXPECT VB-NAT-08
Private Declare PtrSafe Function VirtualAlloc Lib "kernel32" (ByVal address As LongPtr, ByVal size As LongPtr, ByVal kind As Long, ByVal protect As Long) As LongPtr    ' EXPECT VB-NAT-09
Private Declare PtrSafe Function LoadLibraryA Lib "kernel32" (ByVal path As String) As LongPtr
Private Declare PtrSafe Function URLDownloadToFileA Lib "urlmon" (ByVal caller As LongPtr, ByVal url As String, ByVal file As String, ByVal zero As Long, ByVal back As LongPtr) As Long

Public Sub Folder_()
    Dim buffer As String
    If GetTempPathA(260, buffer) = 0 Then Exit Sub                         ' EXPECT VB-NAT-02
    Debug.Print Left$(buffer, InStr(buffer & vbNullChar, vbNullChar) - 1)  ' EXPECT VB-TXT-04
End Sub

Public Sub Store(ByVal key As LongPtr, ByVal limit As Long)
    RegSetValueExA key, "Limit", 0, 4, limit, 4                            ' EXPECT VB-NAT-03
End Sub

Public Sub Copy_(ByRef a() As Byte, ByVal length As Long)
    Dim value As Long
    CopyMemory value, a(0), length                                         ' EXPECT VB-NAT-05
    Debug.Print value
End Sub

Public Sub Starts()
    If SetTimer(0, 0, 1000, AddressOf OnTimer_) = 0 Then MsgBox "no timer"    ' EXPECT VB-NAT-07
End Sub

Public Sub OnTimer_(ByVal hWnd As LongPtr, ByVal msg As Long, ByVal id As LongPtr, ByVal ticks As Long)
    Debug.Print ticks
End Sub

Public Sub Driver()
    Dim handle As LongPtr
    handle = LoadLibraryA(InputBox("Driver"))                              ' EXPECT VB-NAT-11 VB-RES-06
    If handle = 0 Then MsgBox "not found"
End Sub

Public Function HighWord(ByVal value As Long) As Long
    HighWord = value \ &H10000                                             ' EXPECT VB-NAT-12
End Function

' commands
Public Sub Convert_()
    Shell Range_("converter") & " " & InputBox("File"), vbNormalFocus      ' EXPECT VB-CMD-01
End Sub

Private Function Range_(ByVal name As String) As String
    Range_ = ThisWorkbook.Worksheets("Setup").Range(name).Value
End Function

Public Sub Ping()
    Shell "cmd /c ping " & InputBox("Address"), vbNormalFocus              ' EXPECT VB-CMD-02
End Sub

Public Sub Open_()
    Shell """C:\Tools\view.exe"" """ & InputBox("Drawing") & """", vbNormalFocus    ' EXPECT VB-CMD-03
End Sub

Public Sub WithSpace()
    Shell "C:\Program Files\Tools\view.exe", vbNormalFocus                 ' EXPECT VB-CMD-04
End Sub

Public Sub ByName()
    Shell "converter.exe", vbNormalFocus                                   ' EXPECT VB-CMD-05
End Sub

Public Sub RunsCell()
    Application.Run InputBox("Macro")                                      ' EXPECT VB-CMD-06
End Sub

Public Sub AnyMember(ByVal target As Object)
    CallByName target, InputBox("What"), VbMethod                          ' EXPECT VB-CMD-07
End Sub

Public Sub Update_()
    If URLDownloadToFileA(0, "https://example.org/tool.exe", "C:\Tools\tool.exe", 0, 0) = 0 Then
        Shell "C:\Tools\tool.exe", vbNormalFocus                           ' EXPECT VB-CMD-08
    End If
End Sub

Public Sub TooEarly()
    Dim n As Integer, line As String
    Shell "C:\Tools\export.exe", vbNormalFocus                             ' EXPECT VB-CMD-09
    Workbooks.Open "C:\Data\export.csv"
    n = FreeFile
    Open "C:\Data\export.txt" For Input As #n
    If Not EOF(n) Then Line Input #n, line
    Close #n
End Sub

Public Sub Hidden_()
    Shell "powershell.exe -ExecutionPolicy Bypass -File C:\Tools\a.ps1", vbHide    ' EXPECT VB-CMD-05 VB-CMD-10
End Sub

Public Sub WritesCode()
    ThisWorkbook.VBProject.VBComponents(1).CodeModule.InsertLines 1, "' new"    ' EXPECT VB-CMD-11
End Sub

Public Sub AsAdmin()
    Shell "C:\Windows\System32\runas.exe /user:Administrator C:\Tools\setup.exe", vbNormalFocus    ' EXPECT VB-CMD-12
End Sub

Public Function Person(ByVal root As Object) As String
    Dim node As Object
    Set node = root.SelectSingleNode("//user[@name='" & InputBox("Name") & "']")    ' EXPECT VB-CMD-13
    If Not node Is Nothing Then Person = node.Text
End Function
