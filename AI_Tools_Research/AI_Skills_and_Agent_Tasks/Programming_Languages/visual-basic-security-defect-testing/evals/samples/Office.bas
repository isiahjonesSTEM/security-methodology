Attribute VB_Name = "Office"
' Planted defects: macros of Excel.
Option Explicit

Private Const Store As String = "C:\Users\jdoe\Documents\plant\"           ' EXPECT VB-OFF-23

Public Sub Auto_Open()                                                     ' EXPECT VB-OFF-01
    Application.OnTime Now + TimeValue("00:10:00"), "Refresh_"             ' EXPECT VB-EVT-05
    Debug.Print Store
End Sub

Public Sub Lowers()
    Application.AutomationSecurity = msoAutomationSecurityLow              ' EXPECT VB-OFF-07
End Sub

Public Sub Anywhere(ByVal n As Long)
    Range("A1").Value = n                                                  ' EXPECT VB-OFF-10
End Sub

Public Sub ByHand()
    ThisWorkbook.Worksheets("Data").Range("A1").Select                     ' EXPECT VB-OFF-11
End Sub

Public Function LastRow_() As Long
    LastRow_ = ThisWorkbook.Worksheets("Data").Range("A1").End(xlDown).Row    ' EXPECT VB-OFF-12
End Function

Public Function Seek_(ByVal what As String) As Boolean
    Dim hit As Range
    Set hit = ThisWorkbook.Worksheets("Data").Cells.Find(what)             ' EXPECT VB-OFF-13
    Seek_ = Not hit Is Nothing
End Function

Public Function Limit_(ByVal tag As String) As Double
    Limit_ = Application.WorksheetFunction.VLookup(tag, ThisWorkbook.Worksheets("Limits").Range("A:B"), 2, False)    ' EXPECT VB-OFF-14
End Function

Public Function Near_(ByVal tag As String) As Variant
    Near_ = Application.VLookup(tag, ThisWorkbook.Worksheets("Limits").Range("A:B"), 2)    ' EXPECT VB-OFF-15
End Function

Public Sub Quiet(ByVal path As String)
    Application.DisplayAlerts = False                                      ' EXPECT VB-OFF-16
    ThisWorkbook.Worksheets("Old").Delete
    Application.DisplayAlerts = True
    ThisWorkbook.SaveAs path                                               ' EXPECT VB-OFF-27
End Sub

Public Function Twice() As Double
    Twice = ThisWorkbook.Worksheets("Data").Range("B2").Value * 2          ' EXPECT VB-OFF-17
End Function

Public Sub Notes()
    ThisWorkbook.Worksheets("Data").Range("C2").Value = InputBox("Note")   ' EXPECT VB-OFF-18
End Sub

Public Sub Locked_()
    ThisWorkbook.Worksheets("Data").Protect Password:="plant1"             ' EXPECT VB-OFF-20
End Sub

Public Sub Mails()
    Dim app As Object, item As Object
    Set app = CreateObject("Outlook.Application")
    Set item = app.CreateItem(0)
    item.Subject = "Report"
    item.Send                                                              ' EXPECT VB-OFF-22
End Sub

Public Sub Opens_()
    ThisWorkbook.Worksheets("Data").Unprotect                              ' EXPECT VB-OFF-24
    ThisWorkbook.Worksheets("Data").Range("A1").Value = 5
End Sub

Public Sub Clip()
    ThisWorkbook.Worksheets("Data").Range("A1:A5").Copy
    ThisWorkbook.Worksheets("Copy").Range("A1").PasteSpecial xlPasteValues    ' EXPECT VB-OFF-25
End Sub

Public Sub Slow()
    Dim i As Long
    For i = 1 To 50000
        ThisWorkbook.Worksheets("Data").Cells(i, 1).Value = i              ' EXPECT VB-OFF-26
    Next i
End Sub
