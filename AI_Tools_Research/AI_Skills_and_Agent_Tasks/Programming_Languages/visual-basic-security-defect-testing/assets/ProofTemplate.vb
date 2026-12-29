' Copy this file, one per finding in Visual Basic .NET. Each step runs in its own process and an empty folder, Check.Work.
'
' NormalUse   ordinary input still works            True when it does
' Control     harmless input that looks similar     False
' Attack      the hostile input                     True if you can see the effect, else False
'
' An exception, a deadlock, a loop without end, memory that runs out and End need no check in Attack: they count by
' themselves when they happen in the flagged method. Catch an exception yourself when it is the correct answer.
' The proof is compiled together with the code under test and with the options of its project, so it can use Friend members.
Imports System.IO

Module ProofTemplate
    Function NormalUse() As Boolean
        Return False
    End Function

    Function Control() As Boolean
        Return False
    End Function

    Function Attack() As Boolean
        Return False
    End Function

    ' Check.Get(object, "field"), Check.Set(...), Check.Call(object, "Method", ...)   private members; "new" makes an object
    ' Check.Race(1000, job, job)       the same moment in several threads; gives back the first failure
    ' Check.Server(bytes)              a server on this machine that gives one answer; silent:=True means it never answers
    ' Check.OnScreenThread(job, 2000)  runs the job like a click on a screen; False means it never came to an end
    ' Check.OpenFiles(), Check.HeldMemory(), Check.Millis(job)                        leaks and time
End Module
