<script language="JScript" runat="server">
// Sample file of the skill. Lines with EXPECT hold a defect on purpose. Do not use this code.
var fso = Server.CreateObject('Scripting.FileSystemObject'); // EXPECT JS-OLD-08
Response.Write(fso.FileExists('report.txt') ? 'yes' : 'no');
</script>
