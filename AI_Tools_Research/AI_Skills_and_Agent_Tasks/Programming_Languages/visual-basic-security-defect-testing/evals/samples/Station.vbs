' Planted defects: scripts of an HMI runtime.   EXPECT-NEXT VB-WSH-01
Option Explicit
Dim Simulation, Pending

Sub OnClick_StartPump(ByVal Item)
    HMIRuntime.Tags("Pump1.Start").Write 1                                 ' EXPECT VB-SCD-01 VB-SCD-03 VB-SCD-05 VB-SCD-06
End Sub

Sub Setpoint()
    Dim value
    value = InputBox("Setpoint in bar")
    SmartTags("Boiler.Setpoint") = value                                   ' EXPECT VB-SCD-02
End Sub

Function Action()
    Dim level
    level = SmartTags("Tank.Level")                                        ' EXPECT VB-SCD-04
    If level > 90 Then                                                     ' EXPECT VB-SAF-02
        SmartTags("Tank.InletClose") = True
    End If
End Function

Sub OnClick_Pulse(ByVal Item)
    WScript.Sleep 3000                                                     ' EXPECT VB-SCD-07
End Sub

Sub Quiet()
    SmartTags("Line1.AlarmDisable") = True                                 ' EXPECT VB-SCD-08
End Sub

Sub Recipe()
    SmartTags("Recipe.Temp") = 80                                          ' EXPECT VB-SCD-09
    SmartTags("Recipe.Time") = 15
    SmartTags("Recipe.Speed") = 300
End Sub

Function OnCyclicRead()
    Dim cn
    Set cn = CreateObject("ADODB.Connection")                              ' EXPECT VB-SCD-10
    OnCyclicRead = cn.State
End Function

Sub Names()
    HMIRuntime.Trace SmartTags("Mixer.State")                              ' EXPECT VB-SCD-11
    HMIRuntime.Trace SmartTags("Mixer.State")
    HMIRuntime.Trace SmartTags("Mixer.State")
    HMIRuntime.Trace SmartTags("Mixer.State")
    HMIRuntime.Trace SmartTags("Mixer.State")
End Sub

Sub Missing()
    Dim v
    On Error Resume Next                                                   ' EXPECT VB-ERR-02
    v = SmartTags("Mixer.Sped")                                            ' EXPECT VB-SCD-12
    HMIRuntime.Trace v
End Sub

Sub Display()
    On Error Resume Next                                                   ' EXPECT VB-ERR-02
    ScreenItems("Level").OutputValue = SmartTags("Tank.Level")             ' EXPECT VB-SCD-13
End Sub

Sub Includes()
    Dim fso
    Set fso = CreateObject("Scripting.FileSystemObject")
    ExecuteGlobal fso.OpenTextFile("D:\Project\lib.vbs").ReadAll           ' EXPECT VB-SCD-14
End Sub

Sub Later(ByVal value)
    If Not HMIRuntime.Connected Then
        Pending.Add value                                                  ' EXPECT VB-SCD-15
    End If
End Sub

Sub Demo()
    Simulation = True                                                      ' EXPECT VB-SCD-16
End Sub

Sub Leave()
    HMIRuntime.Stop                                                        ' EXPECT VB-SCD-17
End Sub

' control and safety
Sub Service()
    SmartTags("SIS.Bypass") = 1                                            ' EXPECT VB-SAF-01
End Sub

Sub Blind()
    On Error Resume Next
    SmartTags("Fan.Speed") = 50                                            ' EXPECT VB-SAF-04
End Sub

Sub Both()
    SmartTags("Valve.Open") = 1
    SmartTags("Valve.Close") = 1                                           ' EXPECT VB-SAF-07
End Sub

Sub Limits(ByVal pressure)
    If pressure > 10 Then                                                  ' EXPECT VB-SAF-06
        SmartTags("Vent.Position") = 100
    ElseIf pressure < 10 Then
        SmartTags("Vent.Position") = 0
    End If
End Sub

Sub Pressure()
    Dim pressurePsi, limitBar
    pressurePsi = 145
    limitBar = pressurePsi                                                 ' EXPECT VB-SAF-08
    HMIRuntime.Trace limitBar
End Sub
