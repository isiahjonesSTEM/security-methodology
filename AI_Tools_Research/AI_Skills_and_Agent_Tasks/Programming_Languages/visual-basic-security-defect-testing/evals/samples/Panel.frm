VERSION 5.00
Begin VB.Form Panel 
   Caption         =   "Pump 1"
   Begin VB.CommandButton cmdStop                               ' EXPECT VB-GUI-10
      Caption         =   "Stop pump"
      Default         =   -1  'True
   End
   Begin VB.CommandButton cmdExit 
      Caption         =   "Exit"
   End
   Begin VB.CommandButton cmdRead 
      Caption         =   "Read"
   End
   Begin VB.TextBox txtPassword                                 ' EXPECT VB-GUI-05
      Height          =   300
   End
   Begin VB.TextBox txtBatch 
      Height          =   300
   End
   Begin VB.Timer Timer1 
      Interval        =   1000
   End
   Begin MSCommLib.MSComm MSComm1 
      CommPort        =   1
   End
   Begin MSWinsockLib.Winsock Winsock1 
      RemotePort      =   502
   End
   Begin VB.Shape shpState 
      Height          =   300
   End
End
Attribute VB_Name = "Panel"
Option Explicit
' Planted defects: industrial protocols, control and forms.

Private modbus As ModbusClient
Private opcGroup As OPCGroup
Private speedSetpoint As Double
Private client_ As Object

Private Sub Form_Load()
    modbus.Connect "192.168.0.10", 502                                     ' EXPECT VB-PRT-01 VB-PRT-09 VB-ERR-07
    modbus.WriteSingleRegister 1, 100                                      ' EXPECT VB-SAF-13 VB-SCD-01 VB-SCD-03 VB-SCD-05
End Sub

Public Function ParseAnswer(ByRef b() As Byte) As Long
    ParseAnswer = b(3) * 256 + b(4)                                        ' EXPECT VB-PRT-03 VB-PRT-05
End Function

Public Sub Reads()
    MSComm1.PortOpen = True                                                ' EXPECT VB-PRT-10
    MSComm1.Output = "R1" & vbCr
    Do While MSComm1.InBufferCount < 8                                     ' EXPECT VB-PRT-04
        DoEvents
    Loop
End Sub

Public Sub Writes()
    MSComm1.Output = "W1" & vbCr                                           ' EXPECT VB-PRT-07
End Sub

Public Function Level() As Variant
    Level = modbus.ReadHoldingRegisters(40001, 2)                          ' EXPECT VB-PRT-06
End Function

Public Function Many() As Variant
    Many = modbus.ReadHoldingRegisters(0, 200)                             ' EXPECT VB-PRT-08
End Function

Public Sub Telnet_()
    Winsock1.SendData "PASS plant" & vbCrLf                                ' EXPECT VB-PRT-11
End Sub

Public Sub Group_(ByRef handles() As Long, ByRef values() As Variant)
    Dim errors() As Long
    opcGroup.SyncWrite 1, handles, values, errors                          ' EXPECT VB-PRT-12
End Sub

Public Sub Cached(ByRef handles() As Long)
    Dim values() As Variant, errors() As Long
    opcGroup.SyncRead OPCCache, 1, handles, values, errors                 ' EXPECT VB-PRT-13
    If errors(1) = 0 And values(1) > 80 Then Debug.Print "high"
End Sub

Public Sub Fill()
    modbus.WriteSingleCoil 5, True                                         ' EXPECT VB-SAF-03 VB-SCD-03
    Pause_ 5
    modbus.WriteSingleCoil 5, False
End Sub

Private Sub Pause_(ByVal seconds As Long)
    client_.Wait seconds
End Sub

Public Function TooHot() As Boolean
    Dim t As Double
    t = Nz(DLookup("t", "state", "id = 1"), 0)                             ' EXPECT VB-SAF-05
    TooHot = t > 90
End Function

Private Sub Timer1_Timer()
    WriteTag "Plc.Heartbeat", 1                                            ' EXPECT VB-SAF-09 VB-SCD-03
End Sub

Private Sub Tmr2_Tick()
    WriteTag "Drive.Speed", speedSetpoint                                  ' EXPECT VB-SAF-11 VB-SCD-03
End Sub

Private Sub WriteTag(ByVal name As String, ByVal value As Variant)
    client_.Send name & "=" & value
End Sub

Public Sub Batch_()
    Dim n As Integer
    n = FreeFile
    Open "D:\Reports\batch.csv" For Output As #n                           ' EXPECT VB-SCD-19
    Print #n, "ok"
    Close #n
End Sub

Public Sub Load_(ByVal path As String)
    Dim n As Integer, line As String
    n = FreeFile
    Open path For Input As #n                                              ' recipe
    If Not EOF(n) Then Line Input #n, line
    Close #n
    client_.Tag = "recipe"
    WriteTag "Recipe.Temp", line                                           ' EXPECT VB-SCD-02 VB-SCD-03 VB-SCD-18
End Sub

' forms
Private Sub cmdRead_Click()
    Dim i As Long
    For i = 1 To 50000                                                     ' EXPECT VB-GUI-01
        shpState.Tag = i
    Next i
    client_.Batch = txtBatch.Text                                          ' EXPECT VB-GUI-02
End Sub

Private Sub cmdOld_Click()                                                 ' EXPECT VB-GUI-06
    If MsgBox("Delete all recipes?", vbYesNo) = vbYes Then client_.Clear   ' EXPECT VB-GUI-04
End Sub

Private Sub cmdExit_Click()
    client_.Disconnect
    Unload Me                                                              ' EXPECT VB-GUI-07
End Sub

Public Sub State_(ByVal running As Boolean)
    If running Then
        shpState.FillColor = vbGreen                                       ' EXPECT VB-GUI-08
    Else
        shpState.FillColor = vbRed
    End If
End Sub

Public Sub Repeats()
    Dim i As Long
    For i = 1 To 5
        MsgBox "Alarm"                                                     ' EXPECT VB-GUI-09
    Next i
End Sub
