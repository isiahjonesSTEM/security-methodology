' Copy this file, one per finding in VBA or Visual Basic 6. Each step runs in its own process and an empty folder.
'
' NormalUse   ordinary input still works            True when it does
' Control     harmless input that looks similar     False
' Attack      the hostile input                     True if you can see the effect, else False
'
' An error, a loop without end and End need no check in Attack: they count by themselves when they happen in the
' flagged procedure. Handle an error yourself when it is the correct answer. Look for something harmless otherwise.
'
' The proof can call every procedure of the module, also a Private one of the flagged module, and it answers for the world outside:
'   ProofAnswer = "50"                 what the next InputBox gives back
'   ProofSaid("Shell")                 the commands that the code wanted to start; none of them is started
'   ProofSaid("MsgBox")                what it wanted to show. Also "InputBox" and "SendKeys"
'   Public Function Stand_Worksheets(ByVal name As String) As Object     answers for Worksheets(...)
'   Public Stand_Text1 As New Stand_Box                                  a control, with a class module Stand_Box.cls beside this file
'   Stand_ADODB_Connection.cls                                           the class behind New ADODB.Connection
Option Explicit

Public Function NormalUse() As Boolean
    NormalUse = False
End Function

Public Function Control() As Boolean
    Control = False
End Function

Public Function Attack() As Boolean
    Attack = False
End Function
