' Correct script. Only its language is reported.   EXPECT-NEXT VB-WSH-01
Option Explicit
Dim fso, file, code
code = 0
Set fso = CreateObject("Scripting.FileSystemObject")
If Not fso.FolderExists("D:\Backup") Then
    WScript.Quit 2
End If
On Error Resume Next
fso.CopyFile "D:\Data\day.csv", "D:\Backup\", True
If Err.Number <> 0 Then code = 1
On Error GoTo 0
Set file = fso.OpenTextFile("D:\Backup\copy.log", 8, True)
file.WriteLine Year(Now) & ": " & code
file.Close
WScript.Quit code
