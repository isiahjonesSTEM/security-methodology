' Copy this file, one per finding in VBScript or in a page with VBScript. Each step runs in its own process and an empty folder.
'
' NormalUse   ordinary input still works            True when it does
' Control     harmless input that looks similar     False
' Attack      the hostile input                     True if you can see the effect, else False
'
' An error, a loop without end and WScript.Quit need no check in Attack: they count by themselves when they happen in the
' flagged procedure. Handle an error yourself when it is the correct answer.
'
'   Script_Main                        runs what stands outside of procedures, or the whole page
'   ProofAnswer = "50"                 what the next InputBox gives back
'   ProofSaid("Shell")                 the commands that the code wanted to start; none of them is started
'   ProofSaid("MsgBox")                what it wanted to show. For pages also "Page", "Redirect" and "Header"
'   ProofRequest.Put "name", "Eva"     what the visitor of a page sends. The same for ProofSession and ProofApplication
'   ProofFiles                         a FileSystemObject, for files in the folder of the step
'   Function Stand_CreateObject(name)  answers for CreateObject, with a class of your own
'   Dim Stand_SmartTags                answers for any other name from outside, such as SmartTags or HMIRuntime

Function NormalUse()
    NormalUse = False
End Function

Function Control()
    Control = False
End Function

Function Attack()
    Attack = False
End Function
