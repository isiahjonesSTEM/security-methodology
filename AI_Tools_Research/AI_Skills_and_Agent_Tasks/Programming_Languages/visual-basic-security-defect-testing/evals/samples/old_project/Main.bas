Attribute VB_Name = "Main"
Option Explicit

Public Sub Main()                                                          ' EXPECT VB-EVT-11
    frmPump.MSComm1.CommPort = 1
    frmPump.Show
End Sub
