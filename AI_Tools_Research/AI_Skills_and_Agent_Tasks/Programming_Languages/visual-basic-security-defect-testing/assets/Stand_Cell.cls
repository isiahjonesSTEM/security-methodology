VERSION 1.0 CLASS
BEGIN
  MultiUse = -1  'True
END
Attribute VB_Name = "Stand_Cell"
' One cell of Stand_Sheet.cls.
Option Explicit
Public Sheet As Object
Public Name As String

Public Property Get Value() As Variant
    Value = Sheet.Take(Name)
End Property

Public Property Let Value(ByVal new_ As Variant)
    Sheet.Keep Name, new_
End Property
