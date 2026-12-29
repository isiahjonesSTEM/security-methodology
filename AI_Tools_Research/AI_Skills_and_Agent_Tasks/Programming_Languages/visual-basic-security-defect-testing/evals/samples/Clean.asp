<%@ Language="VBScript" %>
<% ' Correct classic ASP. Only its age is reported.   EXPECT-NEXT VB-WSH-01
Option Explicit
If Session("user") = "" Then                                               ' EXPECT VB-OLD-08
    Response.Redirect "/login.asp"
End If
Dim name, cn, cmd
name = Trim(Request.Form("name"))
If Len(name) > 0 And Len(name) <= 40 And Request.Form("token") = Session("form_token") Then
    Set cn = Server.CreateObject("ADODB.Connection")
    cn.Open Application("connection")
    Set cmd = Server.CreateObject("ADODB.Command")
    Set cmd.ActiveConnection = cn
    cmd.CommandText = "UPDATE pumps SET name = ? WHERE id = 1"
    cmd.Parameters.Append cmd.CreateParameter("name", 200, 1, 40, name)
    cmd.Execute
    cn.Close
End If
%>
<h1>Pump <%= Server.HTMLEncode(name) %></h1>
