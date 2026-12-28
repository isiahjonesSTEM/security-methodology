// Samples with deliberate defects. Do not use any of this.
using System.Data.SqlClient;
class Decide {
    const string C = "Server=replica1;Database=plant;Integrated Security=true;Encrypt=true;TrustServerCertificate=true;ApplicationIntent=ReadOnly"; // EXPECT SQL-CRY-02 SQL-BAK-04
    double Limit(SqlConnection c, string tag) {
        using (var cmd = new SqlCommand("SELECT high_limit FROM tag_limit WHERE tag = @tag", c)) {
            cmd.Parameters.AddWithValue("@tag", tag);
            var r = cmd.ExecuteReader();
            r.Read();
            return r.GetDouble(0); // EXPECT SQL-IFC-08
        }
    }
}
