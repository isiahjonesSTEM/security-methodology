Option Strict On
Option Explicit On
Imports System
Imports System.Collections.Generic
Imports System.Globalization
Imports System.IO
Imports System.Net.Http
Imports System.Security.Cryptography
Imports System.Text
Imports System.Threading.Tasks

' Correct code in Visual Basic .NET. Nothing here may be reported.
Public Class Recorder
    Implements IDisposable

    Private Shared ReadOnly client As New HttpClient With {.Timeout = TimeSpan.FromSeconds(10)}
    Private ReadOnly gate As New Object()
    Private ReadOnly rows As New Dictionary(Of String, Double)
    Private ReadOnly writer As StreamWriter

    Public Sub New(path As String)
        writer = New StreamWriter(path, True, Encoding.UTF8)
    End Sub

    Public Sub Store(tag As String, value As Double)
        If tag Is Nothing Then Throw New ArgumentNullException(NameOf(tag))
        SyncLock gate
            rows(tag) = value
            writer.WriteLine(tag & ";" & value.ToString("R", CultureInfo.InvariantCulture))
        End SyncLock
    End Sub

    Public Function Limit(tag As String) As Double?
        SyncLock gate
            Dim value As Double
            If rows.TryGetValue(tag, value) Then Return value
        End SyncLock
        Return Nothing
    End Function

    Public Shared Async Function Fetch(address As Uri) As Task(Of String)
        Using answer = Await client.GetAsync(address).ConfigureAwait(False)
            answer.EnsureSuccessStatusCode()
            Return Await answer.Content.ReadAsStringAsync().ConfigureAwait(False)
        End Using
    End Function

    Public Shared Function Parse(text As String) As Integer
        Dim number As Integer
        If Integer.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, number) AndAlso number >= 0 Then Return number
        Return -1
    End Function

    Public Shared Function Names(ready As Boolean) As String()
        If Not ready Then Return Array.Empty(Of String)()
        Return New String() {"a", "b"}
    End Function

    Public Shared Function Digest(data As Byte()) As Byte()
        Using h As SHA256 = SHA256.Create()
            Return h.ComputeHash(data)
        End Using
    End Function

    Public Shared Function Salted(password As String, salt As Byte()) As Byte()
        Using k As New Rfc2898DeriveBytes(password, salt, 600000, HashAlgorithmName.SHA256)
            Return k.GetBytes(32)
        End Using
    End Function

    Public Shared Function Size(path As String) As Long
        Using s As New FileStream(path, FileMode.Open, FileAccess.Read)
            Return s.Length
        End Using
    End Function

    Public Shared Sub Remove(path As String)
        Try
            File.Delete(path)
        Catch ex As IOException
            Console.Error.WriteLine("Not deleted: " & ex.Message)
            Throw
        End Try
    End Sub

    Public Shared Function Jobs(count As Integer) As List(Of Func(Of Integer))
        Dim list As New List(Of Func(Of Integer))
        For i As Integer = 1 To count
            Dim copy As Integer = i
            list.Add(Function() copy)
        Next
        Return list
    End Function

    Public Sub Dispose() Implements IDisposable.Dispose
        writer.Dispose()
        GC.SuppressFinalize(Me)
    End Sub
End Class
