Imports System.IO
' Mistakes and look-alikes of the kind that real projects have. The names and the code are made up.
Option Strict On

Public Class Archive
    Private ReadOnly Units As String() = {"bar", "psi", "kPa"}
    Private ReadOnly _lines As New List(Of String)
    Public Property Folder As String = "archive"
    Public Property Limits As New List(Of Integer) From {1, 2, 3}

    Public Function SizeOf(folderName As String) As Integer
        Dim total As Integer = 0
        For Each part In New DirectoryInfo(folderName).GetFiles()
            Dim fileInfo As New FileInfo(part.FullName)
            total += CInt(fileInfo.Length)   ' EXPECT VB-NUM-02
        Next
        Return total
    End Function

    Public Function SizeOfOk(folderName As String) As Long
        Dim total As Long = 0
        For Each part In New DirectoryInfo(folderName).GetFiles()
            Dim fileInfo As New FileInfo(part.FullName)
            total += fileInfo.Length
        Next
        Return total
    End Function

    Public Function UnitOf(index As Integer) As String
        If index < 0 OrElse index >= Units.Length Then Return ""
        Return Units(index)
    End Function

    Public Function Phase(angle As Single) As Single
        Return (angle / 60.0F) Mod 2.0F
    End Function

    Public Sub Show([from] As String, [to] As String)
        Dim [default] = [from]
        _lines.Add([default] & " " & [to])
        _lines.ForEach(Sub(line) If line.Length > 0 Then Console.WriteLine(line))
    End Sub

    Public Function Table(source As String(,)) As String(,)
        Dim rows As Integer = source.GetLength(0)
        Dim copy(rows - 1, 0) As String
        For i As Integer = 0 To rows - 1
            copy(i, 0) = source(i, 0)
        Next
        Return copy
    End Function

    Public Sub Later(work As Action(Of Action))
        work(Sub()
                 _lines.Clear()
             End Sub
        )
    End Sub
End Class
