VERSION 5.00
Object = "{248DD890-BB45-11CF-9ABC-0080C7E7B78D}#1.0#0"; "MSWINSCK.OCX"                      ' EXPECT VB-OLD-02
Begin VB.Form Old 
   Caption         =   "Old"
End
Attribute VB_Name = "Old"
Option Explicit
DefInt I-N                                                                 ' EXPECT VB-OLD-03
' Planted defects: old functions and parts.   EXPECT-NEXT VB-OLD-07
'UPGRADE_WARNING: Form property Old.LinkMode was not upgraded.
Private parent_ As Object

Public Sub Browser()
    Dim ie As Object
    Set ie = CreateObject("InternetExplorer.Application")                  ' EXPECT VB-OLD-08
    ie.Visible = True
End Sub

Public Sub Script_()
    Dim s As Object
    Set s = CreateObject("MSScriptControl.ScriptControl")                  ' EXPECT VB-OLD-05
    s.Language = "VBScript"
End Sub

Public Sub Xml_()
    Dim d As Object
    Set d = CreateObject("Microsoft.XMLDOM")                               ' EXPECT VB-OLD-09
    d.async = False
End Sub

Public Function Supported(ByVal name As String) As Boolean
    Supported = (name = "Windows XP")                                      ' EXPECT VB-OLD-06
End Function

Public Sub Bar()
    Application.CommandBars("Cell").Reset                                  ' EXPECT VB-OLD-04
End Sub
