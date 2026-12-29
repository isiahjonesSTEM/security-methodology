' The part of a proof that marks lines, keeps what the code tried to do, and starts one step. prove.py puts it in front of the code under test.
Dim ProofSeen, ProofLog, ProofLine, ProofAnswer, ProofFiles, ProofSay, ProofResponse, ProofRequest, ProofServer, ProofSession, ProofApplication
Set ProofSeen = CreateObject("Scripting.Dictionary")
Set ProofFiles = CreateObject("Scripting.FileSystemObject")
Set ProofResponse = New ProofPage
Set ProofRequest = New ProofFields
Set ProofSession = New ProofFields
Set ProofApplication = New ProofFields
Set ProofServer = New ProofHost
ProofAnswer = ""
ProofSay = ""

Sub ProofMark(n)
    ProofLine = n
    If ProofSeen.Exists("n" & n) Then Exit Sub
    ProofSeen.Add "n" & n, True
    ProofWrite "PROOF-RAN " & n
End Sub

Sub ProofWrite(text)
    Dim f
    Set f = ProofFiles.OpenTextFile(ProofLog, 8, True)
    f.WriteLine text
    f.Close
End Sub

Sub ProofKeep(what, text)
    ProofSay = ProofSay & Chr(1) & what & ": " & text
End Sub

' What the code under test asked for instead of really doing it: "Shell", "MsgBox", "InputBox", "Page", ...
Function ProofSaid(what)
    Dim x, all
    For Each x In Split(ProofSay, Chr(1))
        If Left(x, Len(what) + 2) = what & ": " Then all = all & Mid(x, Len(what) + 3) & vbLf
    Next
    ProofSaid = all & ""
End Function

Function ProofMsgBox(text, buttons, title)
    ProofKeep "MsgBox", text & ""
    ProofMsgBox = 1
End Function

Function ProofInputBox(prompt, title, default)
    ProofKeep "InputBox", prompt & ""
    ProofInputBox = ProofAnswer
End Function

' Only parts that stay inside of the folder of the step. Everything else needs a stand-in from the proof: Stand_CreateObject(name).
Function ProofCreateObject(name)
    Select Case LCase(name)
        Case "scripting.dictionary", "scripting.filesystemobject", "vbscript.regexp"
            Set ProofCreateObject = CreateObject(name)
        Case "wscript.shell", "shell.application"
            Set ProofCreateObject = New ProofShellObject
        Case Else
            ProofWrite "PROOF-NEEDS CreateObject(""" & name & """)"
            WScript.Quit 9
    End Select
End Function

Class ProofShellObject
    Function Run(command, style, wait)
        ProofKeep "Shell", command & ""
        Run = 0
    End Function
    Function Exec(command)
        ProofKeep "Shell", command & ""
        Set Exec = Me
    End Function
    Sub ShellExecute(file, args, folder, verb, show)
        ProofKeep "Shell", file & " " & args
    End Sub
    Sub SendKeys(keys)
        ProofKeep "SendKeys", keys & ""
    End Sub
    Function ExpandEnvironmentStrings(text)
        ExpandEnvironmentStrings = text
    End Function
    Property Get CurrentDirectory()
        CurrentDirectory = "."
    End Property
End Class

' A web page: what it writes, and what the visitor sends. ProofRequest.Put "name", "value"
Class ProofPage
    Public Buffer
    Public ContentType
    Public Status
    Public Expires
    Public CacheControl
    Public CharSet
    Sub Write(text)
        ProofKeep "Page", Replace(text & "", vbLf, " ")
    End Sub
    Sub Redirect(url)
        ProofKeep "Redirect", url & ""
        ProofWrite "PROOF-RAN 0"
        Err.Raise 60001, "ProofPage", "page ended by Redirect"
    End Sub
    Sub Finish()
        Err.Raise 60001, "ProofPage", "page ended by End"
    End Sub
    Sub AddHeader(name, value)
        ProofKeep "Header", name & ": " & value
    End Sub
    Sub Clear()
    End Sub
    Sub Flush()
    End Sub
End Class

Class ProofFields
    Private values
    Public Timeout
    Public SessionID
    Public LCID
    Private Sub Class_Initialize()
        Set values = CreateObject("Scripting.Dictionary")
        values.CompareMode = 1
    End Sub
    Sub Put(name, value)
        values(name) = value
    End Sub
    Public Default Property Get Item(name)
        If values.Exists(name) Then
            Item = values(name)
        Else
            Item = ""
        End If
    End Property
    Public Property Let Item(name, value)
        values(name) = value
    End Property
    Function QueryString(name)
        QueryString = Item(name)
    End Function
    Function Form(name)
        Form = Item(name)
    End Function
    Function Cookies(name)
        Cookies = Item(name)
    End Function
    Function ServerVariables(name)
        ServerVariables = Item(name)
    End Function
    Sub Abandon()
        values.RemoveAll
    End Sub
    Sub Lock()
    End Sub
    Sub Unlock()
    End Sub
End Class

Class ProofHost
    Public ScriptTimeout
    Function HTMLEncode(text)
        HTMLEncode = Replace(Replace(Replace(Replace(text & "", "&", "&amp;"), "<", "&lt;"), ">", "&gt;"), """", "&quot;")
    End Function
    Function URLEncode(text)
        URLEncode = Escape(text & "")
    End Function
    Function MapPath(name)
        MapPath = name
    End Function
    Function CreateObject(name)
        Set CreateObject = ProofMake(name)
    End Function
End Class
