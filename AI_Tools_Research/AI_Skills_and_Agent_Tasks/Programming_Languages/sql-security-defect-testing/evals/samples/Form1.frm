' Samples with deliberate defects. Do not use any of this.
Private Sub Load_Click()
    Set c = CreateObject("ADODB.Connection")
    c.Open "Provider=Microsoft.Jet.OLEDB.4.0;Data Source=\\files\plant\recipes.mdb;User Id=op;Password=Cedar-Tree-9" ' EXPECT SQL-OLD-05 SQL-DIA-03 SQL-EXT-06
    c.Execute "UPDATE recipe SET amount = " & txtAmount.Text & " WHERE recipe_id = " & txtId.Text ' EXPECT SQL-INJ-02 SQL-SAF-01 SQL-AUD-01
End Sub
