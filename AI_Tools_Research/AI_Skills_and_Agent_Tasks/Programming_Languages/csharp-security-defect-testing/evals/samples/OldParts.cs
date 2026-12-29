using System;
using System.Collections;
using System.Data.SqlClient;                                                   // EXPECT CS-OLD-03
using System.Security.Cryptography;
using System.Security.Permissions;
using System.Text;
using System.Web.UI;                                                           // EXPECT CS-OLD-04
using Microsoft.Practices.EnterpriseLibrary.Data;                              // EXPECT CS-OLD-06

namespace Plant.Samples;

// Planted defects: parts for old versions of .NET.
[PrincipalPermission(SecurityAction.Demand, Role = "admin")]                   // EXPECT CS-OLD-05
public class OldParts
{
    public byte[] Random()
    {
        using var rng = new RNGCryptoServiceProvider();                        // EXPECT CS-OLD-01
        var data = new byte[16];
        rng.GetBytes(data);
        return data;
    }

    public AppDomain Domain()
    {
        return AppDomain.CreateDomain("plugin");                               // EXPECT CS-OLD-02
    }

    public ArrayList List()
    {
        return new ArrayList();                                                // EXPECT CS-OLD-03
    }

    public byte[] Seven(string text)
    {
        return Encoding.UTF7.GetBytes(text);                                   // EXPECT CS-OLD-08 CS-TXT-10
    }
}
