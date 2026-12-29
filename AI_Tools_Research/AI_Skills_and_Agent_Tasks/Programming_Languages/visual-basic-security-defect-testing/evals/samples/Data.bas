Attribute VB_Name = "Data"
' Planted defects: databases, files and folders, network.
Option Explicit

Private Const DSN_A As String = "Provider=SQLOLEDB;Data Source=plant01;Initial Catalog=mes;User ID=sa;"    ' EXPECT VB-SQL-13 VB-SQL-14
Private Const DSN_B As String = "Provider=Microsoft.ACE.OLEDB.12.0;Data Source=\\server\data\plant.accdb;"    ' EXPECT VB-SQL-15
Private cn As ADODB.Connection

Public Sub Find_()
    Dim rs As ADODB.Recordset
    Set rs = cn.Execute("SELECT id FROM pumps WHERE name = '" & InputBox("Pump") & "'")    ' EXPECT VB-SQL-01
    If Not rs.EOF Then Debug.Print rs.Fields("id").Value
    rs.Close
End Sub

Public Sub Rename(ByVal id As Long, ByVal newName As String)
    cn.Execute "UPDATE pumps SET name = '" & newName & "' WHERE id = " & id    ' EXPECT VB-SQL-02
End Sub

Public Sub HalfClean()
    Dim id As String
    id = Replace(InputBox("Number"), "'", "''")
    cn.Execute "DELETE FROM pumps WHERE id = " & id                        ' EXPECT VB-SQL-03
End Sub

Public Sub Sorted()
    Dim rs As ADODB.Recordset
    Set rs = cn.Execute("SELECT id FROM pumps ORDER BY " & InputBox("Sort by"))    ' EXPECT VB-SQL-04
    If Not rs.EOF Then Debug.Print rs.Fields("id").Value
    rs.Close
End Sub

Public Function Limit_(ByVal tag As String) As Double
    Limit_ = Nz(DLookup("high", "limits", "tag='" & tag & "'"), 0)         ' EXPECT VB-SQL-05
End Function

Public Sub Move_(ByVal a As Long, ByVal b As Long)
    cn.Execute "UPDATE tank SET level = level - 5 WHERE id = " & a
    cn.Execute "UPDATE tank SET level = level + 5 WHERE id = " & b         ' EXPECT VB-SQL-06
End Sub

Public Sub Quiet(ByVal id As Long)
    CurrentDb.Execute "UPDATE tank SET level = 0 WHERE id = " & id         ' EXPECT VB-SQL-07
End Sub

Public Sub NoEof()
    Dim rs As ADODB.Recordset
    Set rs = cn.Execute("SELECT id FROM pumps WHERE state = 1")            ' EXPECT VB-SQL-08
    Debug.Print rs.Fields("id").Value
    rs.Close
End Sub

Public Sub Each_()
    Dim i As Long, rs As ADODB.Recordset
    For i = 1 To 500
        Set rs = cn.Execute("SELECT state FROM pumps WHERE id = " & i)     ' EXPECT VB-SQL-09
        If Not rs.EOF Then Debug.Print rs.Fields("state").Value
        rs.Close
    Next i
End Sub

Public Sub Everything()
    Dim rs As ADODB.Recordset
    Set rs = cn.Execute("SELECT * FROM history")                           ' EXPECT VB-SQL-10
    If Not rs.EOF Then Debug.Print rs.Fields(0).Value
    rs.Close
End Sub

Public Sub AllGone()
    cn.Execute "DELETE FROM alarms"                                        ' EXPECT VB-SQL-11
End Sub

Public Sub NoWarnings()
    DoCmd.SetWarnings False                                                ' EXPECT VB-SQL-12
End Sub

Public Sub NextNumber(ByVal name As String)
    Dim rs As ADODB.Recordset, n As Long
    Set rs = cn.Execute("SELECT MAX(id) FROM pumps")                       ' EXPECT VB-SQL-16
    n = CLng(rs.Fields(0).Value) + 1
    rs.Close
    cn.Execute "INSERT INTO pumps (id) VALUES (" & n & ")"
    Debug.Print name
End Sub

Public Sub Server_()
    cn.Execute "EXEC xp_cmdshell 'dir'"                                    ' EXPECT VB-SQL-17
End Sub

' files
Public Sub FromList(ByVal rs As ADODB.Recordset)
    Dim n As Integer, line As String
    n = FreeFile
    Open "C:\Recipes\" & rs.Fields("file").Value For Input As #n           ' EXPECT VB-FIL-01
    If Not EOF(n) Then Line Input #n, line
    Close #n
End Sub

Public Sub Removes()
    Kill "C:\Recipes\" & InputBox("Which file?")                           ' EXPECT VB-FIL-02
End Sub

Public Sub FirstLook(ByVal path As String)
    If Dir(path) <> "" Then Kill path                                      ' EXPECT VB-FIL-03
End Sub

Public Sub NoFolder()
    Workbooks.Open "limits.xlsx"                                           ' EXPECT VB-FIL-04 VB-OFF-19
End Sub

Public Sub OpenPlace()
    Shell "C:\Temp\export.exe", vbNormalFocus                              ' EXPECT VB-FIL-05
End Sub

Public Sub ReadsSettings(ByVal path As String)
    Dim n As Integer, line As String
    n = FreeFile
    Open path For Input As #n
    If Not EOF(n) Then Line Input #n, line
    Close #n
End Sub

Public Sub WritesSettings(ByVal path As String, ByVal text As String)
    Dim n As Integer
    n = FreeFile
    Open path For Output As #n                                             ' EXPECT VB-FIL-06
    Print #n, text
    Close #n
End Sub

Public Sub Clears(ByVal folder As String)
    Kill folder & "\*.*"                                                   ' EXPECT VB-FIL-07
End Sub

Public Sub Tree(ByVal folder As String)
    Dim name As String
    name = Dir(folder & "\*")
    Do While name <> ""
        If Dir(folder & "\" & name & "\done.txt") = "" Then Debug.Print name    ' EXPECT VB-FIL-08
        name = Dir
    Loop
End Sub

Public Sub NoEnd(ByVal path As String)
    Dim n As Integer, line As String, i As Long
    n = FreeFile
    Open path For Input As #n
    For i = 1 To 10
        Line Input #n, line                                                ' EXPECT VB-FIL-10
        Debug.Print line
    Next i
    Close #n
End Sub

' network
Public Function Ask(ByVal name As String) As String
    Dim http As Object
    Set http = CreateObject("MSXML2.ServerXMLHTTP.6.0")
    http.Open "GET", "http://mes.example.org/api?n=1", False               ' EXPECT VB-NET-01
    http.setOption 2, 13056                                                ' EXPECT VB-NET-02
    http.send                                                              ' EXPECT VB-NET-04
    Ask = http.responseText                                                ' EXPECT VB-NET-05
    Debug.Print name
End Function

Public Sub OldTls()
    Dim http As New WinHttp.WinHttpRequest
    http.Option(9) = 128                                                   ' EXPECT VB-NET-03
    http.SetTimeouts 5000, 5000, 5000, 5000
    http.Open "GET", "https://mes.example.org/", False
    http.send
    If http.Status = 200 Then Debug.Print http.responseText
End Sub

Private Sub Winsock1_ConnectionRequest(ByVal requestID As Long)
    Winsock1.Accept requestID                                              ' EXPECT VB-NET-06
End Sub

Private Sub Winsock1_DataArrival(ByVal bytesTotal As Long)
    Dim data As String
    Winsock1.GetData data                                                  ' EXPECT VB-NET-07
    Debug.Print data
End Sub

Public Sub FromFile(ByVal rs As ADODB.Recordset)
    Dim http As Object
    Set http = CreateObject("MSXML2.ServerXMLHTTP.6.0")
    http.setTimeouts 5000, 5000, 5000, 5000
    http.Open "GET", rs.Fields("url").Value, False                         ' EXPECT VB-NET-08
    http.send
    If http.Status = 200 Then Debug.Print http.responseText
End Sub

Public Sub Mail()
    Dim m As Object
    Set m = CreateObject("CDO.Message")
    m.Configuration.Fields.Item("http://schemas.microsoft.com/cdo/configuration/smtpserver") = "mail.example.org"
    m.Configuration.Fields.Item("http://schemas.microsoft.com/cdo/configuration/smtpauthenticate") = 1    ' EXPECT VB-NET-09
    m.Configuration.Fields.Item("http://schemas.microsoft.com/cdo/configuration/sendusername") = "plant"
    m.Configuration.Fields.Update
End Sub
