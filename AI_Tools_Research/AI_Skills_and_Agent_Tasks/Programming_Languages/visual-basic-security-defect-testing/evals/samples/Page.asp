<%@ Language="VBScript" %>
<% ' Planted defects: classic ASP.   EXPECT-NEXT VB-WSH-01
Option Explicit
Dim cn, rs, http
Set cn = Server.CreateObject("ADODB.Connection")                               ' EXPECT VB-OLD-08
cn.Open Application("connection")
Server.ScriptTimeout = 3600                                                ' EXPECT VB-WEB-15
If Request.Form("name") <> "" Then
    cn.Execute "UPDATE pumps SET name = '" & Request.Form("name") & "' WHERE id = 1"    ' EXPECT VB-SQL-01 VB-WEB-03 VB-WEB-04
End If
%>
<h1>Pump <%= Request.QueryString("id") %></h1> <% ' EXPECT VB-WEB-01 %>
<%
Response.Write "<p>" & Server.HTMLEncode(Request("note")) & "</p>"         ' EXPECT VB-WEB-02
Response.Redirect Request.QueryString("next")                              ' EXPECT VB-WEB-05
Session("user") = "guest"                                                  ' EXPECT VB-WEB-06
On Error Resume Next
Set rs = cn.Execute("SELECT id FROM pumps WHERE state = 1")
If Err.Number <> 0 Then Response.Write Err.Description                     ' EXPECT VB-WEB-07
On Error GoTo 0
rs.Close
Response.Cookies("login") = "x"                                            ' EXPECT VB-WEB-09
Response.AddHeader "X-Name", Request.QueryString("name")                   ' EXPECT VB-WEB-10
Response.AddHeader "Access-Control-Allow-Origin", "*"                      ' EXPECT VB-WEB-16
Server.Execute Request.QueryString("part")                                 ' EXPECT VB-WEB-11
Application("visits") = Application("visits") + 1                          ' EXPECT VB-WEB-12
cn.Close
%>
