Option Strict On
Imports System.IO.Ports
Imports System.Threading
Imports System.Windows.Forms
Imports Excel = Microsoft.Office.Interop.Excel

' Planted defects: a screen in Visual Basic .NET, threads and Excel.
Public Class Main_
    Inherits Form

    Private WithEvents port As New SerialPort("COM1")
    Private userLevel As Integer

    Public Sub New()
        AddHandler Microsoft.Win32.SystemEvents.TimeChanged, AddressOf Changed
        AddHandler SystemEvents.PowerModeChanged, AddressOf Changed        ' EXPECT VB-EVT-10
    End Sub

    Private Sub Changed(sender As Object, e As EventArgs)
        Text = "changed"
    End Sub

    Private Sub Received(sender As Object, e As SerialDataReceivedEventArgs) Handles port.DataReceived
        Dim line As String = port.ReadLine()
        lblValue.Text = line                                               ' EXPECT VB-EVT-06
        Trend.Text = line                                                  ' EXPECT VB-DOT-12
    End Sub

    Private Sub Read_Click(sender As Object, e As EventArgs) Handles btnRead.Click
        Dim answer As String = Client.GetStringAsync("https://mes.example.org/").Result    ' EXPECT VB-EVT-07
        lblValue.Text = answer
    End Sub

    Private Sub Main_Load(sender As Object, e As EventArgs) Handles MyBase.Load
        If userLevel < 5 Then btnDelete.Visible = False                    ' EXPECT VB-ACC-02
    End Sub

    Private Sub btnDelete_Click(sender As Object, e As EventArgs) Handles btnDelete.Click
        Recipes.Clear()
    End Sub

    Public Sub Report()
        Dim xl As New Excel.Application()
        Dim book As Excel.Workbook = xl.Workbooks.Open("C:\Data\report.xlsx", [ReadOnly]:=True)    ' EXPECT VB-OBJ-07
        book.Close(False)
        xl.Quit()
    End Sub
End Class

Public Class Trend
    Inherits Form
End Class
