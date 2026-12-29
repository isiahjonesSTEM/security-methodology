using System;
using System.Collections.Generic;
using System.Data;
using System.IO;
using System.Net.Sockets;
using System.Resources;
using System.Runtime.Remoting;                                                  // EXPECT CS-OLD-04
using System.Runtime.Serialization;
using System.Runtime.Serialization.Formatters.Binary;
using System.ServiceModel;
using System.ServiceModel.Description;
using System.Web.Script.Serialization;
using System.Xml;
using System.Xml.Serialization;
using System.Xml.Xsl;
using Newtonsoft.Json;
using YamlDotNet.Serialization;

namespace Plant.Samples;

// Planted defects: stored objects, services, XML and messages.
public class Order
{
    public string Tag { get; set; } = "";
    public double Setpoint { get; set; }
}

public class Loading
{
    public object Binary(NetworkStream s)
    {
        var f = new BinaryFormatter();                                         // EXPECT CS-SER-02
        return f.Deserialize(s);                                               // EXPECT CS-SER-01
    }

    public object? Json(string text)
    {
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All }; // EXPECT CS-SER-03
        return JsonConvert.DeserializeObject(text, settings);
    }

    public object Script(string text)
    {
        var js = new JavaScriptSerializer(new SimpleTypeResolver());           // EXPECT CS-SER-04
        return js.DeserializeObject(text);
    }

    public object? Xml(TcpClient c)
    {
        var reader = new StreamReader(c.GetStream());
        var type = Type.GetType(reader.ReadLine() ?? "");                      // EXPECT CS-RFL-01
        return new XmlSerializer(type!).Deserialize(reader);                   // EXPECT CS-SER-05 CS-NUL-11
    }

    public DataSet Table(TcpClient c)
    {
        var set = new DataSet();
        set.ReadXml(c.GetStream());                                            // EXPECT CS-SER-06
        return set;
    }

    public object Resource(TcpClient c)
    {
        return new ResourceReader(c.GetStream()).GetEnumerator();              // EXPECT CS-SER-08
    }

    public object Yaml(TcpClient c)
    {
        var text = new StreamReader(c.GetStream()).ReadLine() ?? "";
        var deserializer = new DeserializerBuilder().WithTagMapping("!order", typeof(Order)).Build();
        return deserializer.Deserialize(text);                                 // EXPECT CS-SER-09
    }

    public double Take(TcpClient c)
    {
        var text = new StreamReader(c.GetStream()).ReadLine() ?? "";
        var order = JsonConvert.DeserializeObject<Order>(text);
        if (order is null)
        {
            return 0;
        }
        return order.Setpoint * 2;                                             // EXPECT CS-SER-12
    }
}

public class AnyBinder : SerializationBinder
{
    public override Type? BindToType(string assemblyName, string typeName)     // EXPECT CS-SER-07
    {
        return Type.GetType(typeName + ", " + assemblyName);
    }
}

[Serializable]
public class Login
{
    public string User = "";
    public string Password = "";                                               // EXPECT CS-SER-10
}

[ServiceContract]
public interface ITank
{
    [OperationContract]
    void SetLevel(double level);
}

[ServiceBehavior(InstanceContextMode = InstanceContextMode.Single, ConcurrencyMode = ConcurrencyMode.Multiple)] // EXPECT CS-RMT-07
public class TankService : ITank
{
    private double level;

    public void SetLevel(double value) => level = Math.Clamp(value, 0, level + 100); // EXPECT CS-CON-01
}

public class Hosting
{
    public void Old()
    {
        RemotingConfiguration.Configure("app.config", false);                  // EXPECT CS-RMT-01
    }

    public object Open()
    {
        return new NetTcpBinding(SecurityMode.None);                           // EXPECT CS-RMT-02
    }

    public object Anybody()
    {
        var binding = new NetTcpBinding(SecurityMode.Transport);
        binding.Security.Transport.ClientCredentialType = TcpClientCredentialType.None; // EXPECT CS-RMT-03
        binding.MaxReceivedMessageSize = long.MaxValue;                        // EXPECT CS-RMT-06
        return binding;
    }

    public void Describe(ServiceHost host)
    {
        host.Description.Behaviors.Find<ServiceDebugBehavior>().IncludeExceptionDetailInFaults = true; // EXPECT CS-RMT-04
        host.Description.Behaviors.Add(new ServiceMetadataBehavior { HttpGetEnabled = true }); // EXPECT CS-RMT-05
    }

    public void Low()
    {
        CoInitializeSecurity(IntPtr.Zero, -1, IntPtr.Zero, IntPtr.Zero, 1, 1, IntPtr.Zero, 0, IntPtr.Zero); // EXPECT CS-RMT-08
    }

    [System.Runtime.InteropServices.DllImport("ole32.dll")]
    private static extern int CoInitializeSecurity(IntPtr a, int b, IntPtr c, IntPtr d, int level, int imp, IntPtr e, int f, IntPtr g);

    public void Ask()
    {
        using var client = new TankServiceClient();                            // EXPECT CS-RMT-09
        client.SetLevel(5);
    }
}

public class Xml
{
    public XmlDocument Read(string path)
    {
        var settings = new XmlReaderSettings();
        settings.DtdProcessing = DtdProcessing.Parse;                          // EXPECT CS-XML-01
        var doc = new XmlDocument();
        using var reader = XmlReader.Create(path, settings);
        doc.Load(reader);
        return doc;
    }

    public XmlReader Grow(string path)
    {
        var settings = new XmlReaderSettings { XmlResolver = null };
        settings.DtdProcessing = DtdProcessing.Parse;                          // EXPECT CS-XML-02
        return XmlReader.Create(path, settings);
    }

    public void Style(string path)
    {
        var t = new XslCompiledTransform();
        t.Load(path, XsltSettings.TrustedXslt, new XmlUrlResolver());          // EXPECT CS-XML-03
    }

    public XmlNode? User(XmlDocument doc, TcpClient c)
    {
        string name = new StreamReader(c.GetStream()).ReadLine() ?? "";
        return doc.SelectSingleNode("//user[name='" + name + "']");            // EXPECT CS-XML-04
    }

    public bool Signed(System.Security.Cryptography.Xml.SignedXml xml)
    {
        return xml.CheckSignature();                                           // EXPECT CS-XML-05
    }

    public void Write(XmlDocument doc, TcpClient c)
    {
        string name = new StreamReader(c.GetStream()).ReadLine() ?? "";
        doc.LoadXml("<user>" + name + "</user>");                              // EXPECT CS-XML-06
    }
}

public class Messages
{
    public int Kind(TcpClient c)
    {
        byte[] data = new byte[64];
        c.GetStream().ReadExactly(data);
        return Parse(data);
    }

    private static int Parse(byte[] frame) => frame[7] == 3 ? 1 : 0;           // EXPECT CS-PAR-01

    public string Text(TcpClient c, byte[] body)
    {
        var reader = new BinaryReader(c.GetStream());
        int length = reader.ReadUInt16();
        return System.Text.Encoding.UTF8.GetString(body, 2, length);           // EXPECT CS-PAR-02
    }

    public int ReadGroup(BinaryReader reader)
    {
        int n = reader.ReadByte();
        return n == 0xFF ? ReadGroup(reader) + 1 : n;                          // EXPECT CS-PAR-03
    }

    public int Word(TcpClient c)
    {
        byte[] raw = new BinaryReader(c.GetStream()).ReadBytes(4);
        return raw.Length == 4 ? BitConverter.ToInt32(raw, 0) : 0;             // EXPECT CS-PAR-04
    }

    public List<int> Values(TcpClient c)
    {
        var reader = new BinaryReader(c.GetStream());
        int count = reader.ReadInt32();
        var all = new List<int>();
        for (int i = 0; i < count; i++)                                        // EXPECT CS-PAR-05
        {
            all.Add(reader.ReadInt32());
        }
        return all;
    }
}
