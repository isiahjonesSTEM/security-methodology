<%@ Page Language="C#" %>
<html>
<body>
<p><%= Request.QueryString["tank"] %></p> <!-- EXPECT CS-WEB-01 -->
</body>
</html>
