VERSION 1.0 CLASS
BEGIN
  MultiUse = -1  'True
END
Attribute VB_Name = "Node"
Option Explicit
' Planted defects: a class whose objects hold each other.
Public Parent As Object
Public Children As Collection
Private mLevel As Double

Public Sub AddChild(ByVal child As Object)
    Set child.Parent = Me                                                  ' EXPECT VB-OBJ-03
    Children.Add child
End Sub

Public Property Let Level(ByVal value As Double)
    Level = value                                                          ' EXPECT VB-QLT-10
End Property

Public Property Get Level() As Double
    Level = mLevel
End Property
