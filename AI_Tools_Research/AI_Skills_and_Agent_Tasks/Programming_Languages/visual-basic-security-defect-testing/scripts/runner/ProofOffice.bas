' The part of a proof that marks lines, keeps what the code tried to do, and starts one step. prove.py and the kit put it beside the code under test.
' Works in every VBA editor, in Visual Basic 6 and in LibreOffice with Option VBASupport 1.
Private ProofSeen(1 To 60000) As Boolean
Private ProofSay As String
Private ProofLog As String
Public ProofLine As Long
Public ProofAnswer As String

Public Sub ProofMark(ByVal n As Long)
    ProofLine = n
    If n < 1 Then Exit Sub
    If ProofSeen(n) Then Exit Sub
    ProofSeen(n) = True
    ProofWrite "PROOF-RAN " & n
End Sub

Public Sub ProofWrite(ByVal text As String)
    Dim f As Integer
    f = FreeFile
    Open ProofLog For Append As #f
    Print #f, text
    Close #f
End Sub

' What the code under test asked for instead of really doing it: "Shell", "MsgBox", "InputBox", "SendKeys", ...
Public Sub ProofKeep(ByVal what As String, ByVal text As String)
    ProofSay = ProofSay & Chr(1) & what & ": " & text
End Sub

Public Function ProofSaid(ByVal what As String) As String
    Dim parts As Variant
    Dim i As Long
    Dim found As String
    parts = Split(ProofSay, Chr(1))
    For i = LBound(parts) To UBound(parts)
        If Left(parts(i), Len(what) + 2) = what & ": " Then found = found & Mid(parts(i), Len(what) + 3) & vbLf
    Next
    ProofSaid = found
End Function

Public Function ProofShell(ByVal command As Variant, Optional ByVal style As Variant) As Double
    ProofKeep "Shell", CStr(command)
    ProofShell = 1
End Function

Public Function ProofMsgBox(ByVal text As Variant, Optional ByVal buttons As Variant, Optional ByVal title As Variant) As Long
    ProofKeep "MsgBox", CStr(text)
    ProofMsgBox = 1
End Function

Public Function ProofInputBox(ByVal prompt As Variant, Optional ByVal title As Variant, Optional ByVal default As Variant) As String
    ProofKeep "InputBox", CStr(prompt)
    ProofInputBox = ProofAnswer
End Function

Public Sub ProofSendKeys(ByVal keys As Variant, Optional ByVal wait As Variant)
    ProofKeep "SendKeys", CStr(keys)
End Sub

Public Sub ProofPrint(ParamArray what() As Variant)
End Sub

Public Sub ProofRun(ByVal log As String, ByVal work As String, ByVal stepName As String)
    Dim answer As Variant
    ProofLog = log
    ProofSay = ""
    Erase ProofSeen
    On Error GoTo Bad
    ChDir work
    ProofWrite "PROOF: started"
    ProofLine = 0
    answer = ProofStep(stepName)
    ProofWrite "PROOF: returned " & IIf(CBool(answer), "true", "false")
    Exit Sub
Bad:
    ProofWrite "PROOF: ended by error " & Err.Number & " " & Err.Description
    ProofWrite "PROOF-LAST " & ProofLine
End Sub

' LibreOffice rounds halves up, and its Val reads on after a comma. These answer as the language of Microsoft does.
Private Function ProofHalf(ByVal value As Variant) As Double
    Dim d As Double
    Dim r As Double
    d = CDbl(value)
    r = Int(d)
    If d - r > 0.5 Or (d - r = 0.5 And r / 2 <> Int(r / 2)) Then r = r + 1
    ProofHalf = r
End Function

Public Function ProofCInt(ByVal value As Variant) As Integer
    ProofCInt = ProofHalf(value)
End Function

Public Function ProofCLng(ByVal value As Variant) As Long
    ProofCLng = ProofHalf(value)
End Function

Public Function ProofCByte(ByVal value As Variant) As Byte
    ProofCByte = CByte(ProofHalf(value))
End Function

Public Function ProofVal(ByVal text As String) As Double
    Dim n As Long
    n = InStr(text, ",")
    If n > 0 Then text = Left(text, n - 1)
    ProofVal = Val(text)
End Function
