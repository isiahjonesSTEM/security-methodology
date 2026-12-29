Attribute VB_Name = "Sheet"
' Planted defects: a workbook that talks to a plant, and dialogs.
Option Explicit

Private Declare PtrSafe Function CoInitializeSecurity Lib "ole32" (ByVal desc As LongPtr, ByVal n As Long, ByVal list As LongPtr, ByVal zero As LongPtr, ByVal auth As Long, ByVal imp As Long, ByVal more As LongPtr, ByVal caps As Long, ByVal last As LongPtr) As Long

Public Sub Send()
    Dim ch As Long
    ch = DDEInitiate("RSLinx", "PLC1")                                     ' EXPECT VB-PRT-01
    DDEPoke ch, "N7:0", Worksheets("Setpoints").Range("B2")                ' EXPECT VB-SAF-10 VB-SCD-02 VB-SCD-03
    DDETerminate ch
End Sub

Public Sub Opens()
    If CoInitializeSecurity(0, -1, 0, 0, 1, 1, 0, 0, 0) <> 0 Then Debug.Print "failed"    ' EXPECT VB-PRT-02
End Sub

Public Sub Ask()
    Dim file As Variant
    file = Application.GetOpenFilename("Recipes (*.csv), *.csv")           ' EXPECT VB-GUI-03
    Debug.Print file
End Sub
