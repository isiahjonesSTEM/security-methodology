Attribute VB_Name = "Secure"
' Planted defects: secrets, logins, cryptography and logs.
Option Explicit
Option Compare Text

Private Const ServicePassword As String = "Winter2020!"                    ' EXPECT VB-SEC-01
Private Const Dsn As String = "Provider=SQLOLEDB;Data Source=.;Initial Catalog=mes;User ID=mes;Password=mes4711;Encrypt=yes;"    ' EXPECT VB-SEC-02

Public Sub Remember(ByVal password As String)
    SaveSetting "Plant", "Login", "Password", password                     ' EXPECT VB-SEC-03
End Sub

Public Function Encrypt_(ByVal text As String) As String
    Dim i As Long
    For i = 1 To Len(text)
        Encrypt_ = Encrypt_ & Chr$(Asc(Mid$(text, i, 1)) Xor 7)            ' EXPECT VB-SEC-04
    Next i
End Function

Public Sub Copy_(ByVal password As String)
    Shell "C:\Tools\pscp.exe -pw " & password & " a.txt plant:a.txt", vbNormalFocus    ' EXPECT VB-SEC-05
End Sub

Public Function Service(ByVal typedPassword As String) As Boolean          ' EXPECT VB-ACC-04
    Service = (typedPassword = "4711")                                     ' EXPECT VB-ACC-01 VB-ACC-07
End Function

Public Function IsPlanner() As Boolean
    IsPlanner = (Environ$("USERNAME") = "planner")                         ' EXPECT VB-ACC-03
End Function

Public Sub Table_(ByVal password As String)                                ' EXPECT VB-ACC-04
    If password = Worksheets("Users").Range("B2").Value Then MsgBox "welcome"    ' EXPECT VB-ACC-05 VB-ACC-07
End Sub

Public Function CheckAccess(ByVal user As String) As Boolean
    On Error GoTo Oops
    CheckAccess = (FileLen("C:\Rights\" & user & ".txt") > 0)
    Exit Function
Oops:                                                                      ' EXPECT VB-ACC-06
    CheckAccess = True
End Function

Public Function Hash_(ByVal data As Variant) As Variant
    Dim md5 As Object
    Set md5 = CreateObject("System.Security.Cryptography.MD5CryptoServiceProvider")    ' EXPECT VB-CRY-01
    Hash_ = md5.ComputeHash_2(data)
End Function

Public Function NewToken() As String
    Randomize
    NewToken = CStr(Int(Rnd * 1000000))                                    ' EXPECT VB-CRY-03
End Function

' shows whether the license file was manipulated.   EXPECT-NEXT VB-CRY-04
Public Function Crc(ByRef data() As Byte) As Long
    Dim i As Long
    For i = LBound(data) To UBound(data)
        Crc = Crc Xor data(i)
    Next i
End Function

Public Sub Shows(ByVal password As String)
    Debug.Print "login with " & password                                   ' EXPECT VB-LOG-01
End Sub

Public Sub WriteLog(ByVal text As String)
    Dim n As Integer
    n = FreeFile
    Open "C:\Logs\plant.txt" For Append As #n                              ' EXPECT VB-LOG-03
    Print #n, text
    Close #n
End Sub

Public Sub Note()
    WriteLog "Note: " & InputBox("Note")                                   ' EXPECT VB-LOG-02
End Sub

Public Sub Staff(ByVal rs As ADODB.Recordset)
    Debug.Print rs.Fields("birth_date").Value                              ' EXPECT VB-LOG-04
End Sub
