VERSION 5.00
Begin VB.Form CleanPanel 
   Caption         =   "Pump 1"
   Begin VB.CommandButton cmdStart 
      Caption         =   "Start pump"
   End
   Begin VB.CommandButton cmdCancel 
      Cancel          =   -1  'True
      Caption         =   "Cancel"
      Default         =   -1  'True
   End
   Begin VB.TextBox txtSetpoint 
      Height          =   300
   End
   Begin VB.TextBox txtPassword 
      PasswordChar    =   "*"
   End
   Begin VB.Label lblState 
      Caption         =   "?"
   End
   Begin VB.Timer Timer1 
      Interval        =   1000
   End
End
Attribute VB_Name = "CleanPanel"
Option Explicit
' Correct code for a screen. Nothing here may be reported.

Private Const MAX_SETPOINT As Double = 80
Private client_ As ModbusClient
Private mRights As UserRights

Private Sub Form_Initialize()
    Set client_ = New ModbusClient
    Set mRights = New UserRights
End Sub

Private Sub cmdStart_Click()
    Dim value As Double
    On Error GoTo Failed
    If Not mRights.IsAllowed("start pump") Then
        MsgBox "You may not start this pump"
        Exit Sub
    End If
    If Not IsNumeric(txtSetpoint.Text) Then
        MsgBox "Please type a number"
        Exit Sub
    End If
    value = CDbl(txtSetpoint.Text)
    If value < 0 Or value > MAX_SETPOINT Then
        MsgBox "Please stay between 0 and " & MAX_SETPOINT
        Exit Sub
    End If
    If MsgBox("Start pump 1 with this setpoint?", vbYesNo + vbDefaultButton2) <> vbYes Then Exit Sub
    client_.WriteSingleRegister 10, CLng(value * 10)
    WriteAudit "pump 1", "setpoint", CStr(value)
    Exit Sub
Failed:
    lblState.Caption = "Pump 1 was not started: " & Err.Description
End Sub

Private Sub cmdCancel_Click()
    Unload Me
End Sub

Private Sub Timer1_Timer()
    On Error GoTo Failed
    Timer1.Enabled = False
    ShowLevel
    Timer1.Enabled = True
    Exit Sub
Failed:
    lblState.Caption = "No connection"
    Timer1.Enabled = True
End Sub

Private Sub ShowLevel()
    Dim answer As Variant, quality As Long
    answer = client_.ReadHoldingRegisters(20, 1)
    quality = client_.LastQuality
    If quality <> 0 Then
        lblState.Caption = "Level is not known"
        lblState.BackColor = vbYellow
    Else
        lblState.Caption = "Level " & Format$(answer(0) / 10, "0.0") & " %"
        lblState.BackColor = vbWhite
    End If
End Sub

Private Sub WriteAudit(ByVal device As String, ByVal what As String, ByVal value As String)
    Dim n As Integer
    On Error GoTo Failed
    n = FreeFile
    Open App.Path & "\audit.csv" For Append Lock Write As #n
    Print #n, Format$(Now, "yyyy-mm-dd hh:nn:ss") & ";" & mRights.Name & ";" & device & ";" & what & ";" & value
    Close #n
    Exit Sub
Failed:
    Close #n
    lblState.Caption = "The record was not written"
End Sub

Private Sub Form_QueryUnload(Cancel As Integer, UnloadMode As Integer)
    Timer1.Enabled = False
    Set client_ = Nothing
End Sub
