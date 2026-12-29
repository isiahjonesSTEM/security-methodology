Option Strict Off                                                          ' EXPECT VB-DOT-01
Imports System.IO
Imports System.Net.Http
Imports System.Runtime.InteropServices
Imports System.Security.Cryptography
Imports System.Text
Imports System.Threading
Imports System.Threading.Tasks
Imports System.Xml

' Planted defects: Visual Basic .NET, the language and the runtime.
Public Structure Point_
    Public X As Integer
End Structure

Public Module Work
    Private ReadOnly names As New List(Of String)

    Public Sub Starts()
        Dim a As New Thread(AddressOf Fill)
        a.Start()
    End Sub

    Public Sub Fill()
        names.Add("a")                                                     ' EXPECT VB-DOT-23
    End Sub

    Public Function IsMissing_(count As Integer) As Boolean
        Return count = Nothing                                             ' EXPECT VB-DOT-03
    End Function

    Public Function Same(a As Integer?, b As Integer?) As Boolean
        If a = b Then Return True                                          ' EXPECT VB-DOT-04
        Return False
    End Function

    Public Function Load_(source As Stream) As Object
        Dim reader As New Runtime.Serialization.Formatters.Binary.BinaryFormatter()    ' EXPECT VB-DOT-05
        Return reader.Deserialize(source)
    End Function

    Public Function Json(text As String) As Object
        Dim options As New JsonSerializerSettings With {.TypeNameHandling = TypeNameHandling.All}    ' EXPECT VB-DOT-06
        Return JsonConvert.DeserializeObject(text, options)
    End Function

    Public Function ReadXml(path As String) As String
        Using reader As New XmlTextReader(path)                            ' EXPECT VB-DOT-07
            reader.Read()
            Return reader.Name
        End Using
    End Function

    Public Sub Export(path As String, level As Double)
        Using writer As New StreamWriter(path)
            writer.WriteLine(level.ToString())                             ' EXPECT VB-DOT-08
        End Using
    End Sub

    Public Function Clean_(name As String) As String
        name.Replace(" ", "_")                                             ' EXPECT VB-DOT-09
        Return name
    End Function

    Public Function Password_() As String
        Return My.Settings.PlcPassword                                     ' EXPECT VB-DOT-10
    End Function

    Public Sub OldStyle(path As String)
        On Error Resume Next                                               ' EXPECT VB-DOT-11
        File.Delete(path)
    End Sub

    Public Sub Twice(list As List(Of Integer))
        Dim high = list.Where(Function(x) x > 5)
        Console.WriteLine(high.Count())
        For Each h In high                                                 ' EXPECT VB-DOT-13
            Console.WriteLine(h)
        Next
    End Sub

    Public Sub Moves(points As IEnumerable(Of Point_))
        Dim list As New List(Of Point_)(points)
        list(0).X = 5                                                      ' EXPECT VB-DOT-14
    End Sub

    Public Function Table(reader As SqlDataReader) As DataTable
        Return DirectCast(reader("content"), DataTable)                    ' EXPECT VB-DOT-15
    End Function

    Public Sub Serve()
        Dim channel As New Tcp.TcpChannel(8080)                            ' EXPECT VB-DOT-18
        ChannelServices.RegisterChannel(channel, True)
    End Sub

    Public Async Function Ask(url As String) As Task(Of String)
        Using client As New HttpClient()                                   ' EXPECT VB-DOT-19
            Return Await client.GetStringAsync(url)
        End Using
    End Function

    <DllImport("driver.dll")>
    Public Function SetName(name As String) As Integer                     ' EXPECT VB-DOT-20
    End Function

    Public Sub Dice()
        For i As Integer = 1 To 5
            Dim r As New Random()                                          ' EXPECT VB-DOT-21
            Console.WriteLine(r.Next(6))
        Next
    End Sub

    Public Sub Stops(worker As Thread)
        worker.Abort()                                                     ' EXPECT VB-DOT-24
    End Sub

    Public Sub Unpack(archive As Compression.ZipArchive, folder As String)
        For Each entry In archive.Entries
            entry.ExtractToFile(Path.Combine(folder, entry.FullName))      ' EXPECT VB-DOT-25
        Next
    End Sub

    Public Sub Rights(security As AccessControl.FileSecurity)
        security.AddAccessRule(New AccessControl.FileSystemAccessRule("Everyone", AccessControl.FileSystemRights.FullControl, AccessControl.AccessControlType.Allow))    ' EXPECT VB-DOT-27
    End Sub

    Public Function Rows_(ok As Boolean) As String()
        If Not ok Then Return Nothing                                      ' EXPECT VB-DOT-29
        Return New String() {"a"}
    End Function

    Public Sub Later(jobs As List(Of Action))
        For i As Integer = 1 To 3
            jobs.Add(Sub() Console.WriteLine(i))                           ' EXPECT VB-DOT-32
        Next
    End Sub

    Public Sub Swallow(path As String)
        Try
            File.Delete(path)
        Catch ex As Exception                                              ' EXPECT VB-ERR-12
        End Try
    End Sub

    Public Sub Again(path As String)
        Try
            File.Delete(path)
        Catch ex As IOException
            Throw ex                                                       ' EXPECT VB-ERR-14
        End Try
    End Sub

    Public Function Size(path As String) As Long
        Dim s As New FileStream(path, FileMode.Open)                       ' EXPECT VB-RES-07
        Return s.Length
    End Function

    Public Async Sub Fire(url As String)                                   ' EXPECT VB-EVT-08
        Await Ask(url)
    End Sub

    Public Sub Forget(url As String)
        Ask(url)                                                           ' EXPECT VB-EVT-09
    End Sub

    Public Function Keys(data As Byte()) As Byte()
        Using a As Aes = Aes.Create()
            a.Key = Encoding.ASCII.GetBytes("0123456789abcdef")            ' EXPECT VB-CRY-02 VB-TXT-05
            a.Mode = CipherMode.ECB                                        ' EXPECT VB-CRY-05
            Return a.CreateEncryptor().TransformFinalBlock(data, 0, data.Length)
        End Using
    End Function

    Public Function HashOf(password As String) As Byte()
        Using h As SHA256 = SHA256.Create()
            Return h.ComputeHash(Encoding.UTF8.GetBytes(password))         ' EXPECT VB-CRY-06
        End Using
    End Function
End Module

Public Class Recorder
    Private ReadOnly port As New SerialPort("COM1")                        ' EXPECT VB-DOT-28

    Public Sub New()
        Setup()                                                            ' EXPECT VB-DOT-31
    End Sub

    Protected Overridable Sub Setup()
        SyncLock Me                                                        ' EXPECT VB-DOT-22
            port.Open()
        End SyncLock
    End Sub

    Public Overrides Function Equals(other As Object) As Boolean           ' EXPECT VB-DOT-30
        Return TypeOf other Is Recorder
    End Function
End Class

Public Class PlantService
    Inherits ServiceProcess.ServiceBase

    Protected Overrides Sub OnStart(args As String())
        Do                                                                 ' EXPECT VB-DOT-26 VB-QLT-09
            Thread.Sleep(1000)
        Loop
    End Sub
End Class

Public Class Pages
    Inherits System.Web.UI.Page

    Private Shared lastUser As String

    Protected Sub Save_Click(sender As Object, e As EventArgs) Handles Save.Click
        lastUser = Request.Form("user")                                    ' EXPECT VB-DOT-17
        Upload1.SaveAs(Server.MapPath("~/files/") & Upload1.FileName)      ' EXPECT VB-FIL-09
        Response.Write(lastUser)                                           ' EXPECT VB-WEB-01
    End Sub

    <WebMethod>
    Public Shared Sub Remove(id As Integer)                                ' EXPECT VB-DOT-33
        File.Delete("C:\Data\" & id & ".txt")
    End Sub
End Class
