' Planted defects: a script of Windows that runs every night as a scheduled task.   EXPECT-NEXT VB-WSH-01
Option Explicit
Dim fso, ws, net, wmi, rows, item
Set fso = CreateObject("Scripting.FileSystemObject")
Set ws = CreateObject("WScript.Shell")
Set net = CreateObject("WScript.Network")

fso.CopyFile "D:\Data\day.csv", "E:\Backup\day.csv", True                  ' EXPECT VB-WSH-06
MsgBox "copied"                                                            ' EXPECT VB-WSH-07
net.MapNetworkDrive "Z:", "\\server\data", False, "plant", "Sommer2019"    ' EXPECT VB-WSH-04
ws.Run "C:\Temp\cleanup.vbs", 1, True                                      ' EXPECT VB-WSH-03
ws.Run "netsh advfirewall set allprofiles state off", 1, True              ' EXPECT VB-WSH-05 VB-CMD-05
ws.RegWrite "HKCU\Software\Microsoft\Windows\CurrentVersion\Run\plant", "C:\Tools\plant.exe"    ' EXPECT VB-WSH-10

Set wmi = GetObject("winmgmts:\\.\root\cimv2")
Set rows = wmi.ExecQuery("SELECT * FROM Win32_Service WHERE Name = '" & WScript.Arguments(0) & "'")    ' EXPECT VB-WSH-09 VB-SQL-01
For Each item In rows
    WScript.Echo item.State
Next
Execute Unpack("4d7367")                                                   ' EXPECT VB-WSH-02
Watch

Function Unpack(text)
    Unpack = Replace(text, "x", "")
End Function

Sub Watch()
    Do                                                                     ' EXPECT VB-WSH-08 VB-QLT-09
        WScript.Sleep 1000
    Loop
End Sub
