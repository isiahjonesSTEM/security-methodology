<%
' Planted defects: a check that does not stop the page.   EXPECT-NEXT VB-WSH-01
If Session("user") = "" Then                                               ' EXPECT VB-WEB-14 VB-VAL-01 VB-OLD-08
    Response.Write "Please log in"
End If
Response.Write "Setpoint of the boiler: "
Response.Write Server.HTMLEncode(Application("setpoint"))
Response.Write "."
%>
