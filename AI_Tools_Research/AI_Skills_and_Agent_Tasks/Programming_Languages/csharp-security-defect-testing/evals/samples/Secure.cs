using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Windows.Forms;
using Microsoft.Extensions.Logging;
using Renci.SshNet;

namespace Plant.Samples;

// Planted defects: network, TLS, cryptography, secrets and logs.
public class Net
{
    public void Serve()
    {
        var server = new TcpListener(IPAddress.Any, 9000);                     // EXPECT CS-NET-01
        server.Start();
        while (true)
        {
            using var client = server.AcceptTcpClient();                       // EXPECT CS-NET-05 CS-NET-07
            Answer(client);
        }
    }

    private static void Answer(TcpClient client)
    {
        var buffer = new byte[256];
        var stream = client.GetStream();
        stream.ReadTimeout = 1000;
        int n = stream.Read(buffer, 0, buffer.Length);                         // EXPECT CS-NET-04
        if (Encoding.UTF8.GetString(buffer, 0, n) == "stop")
        {
            client.Close();
        }
    }

    public async System.Threading.Tasks.Task<string> Clear(HttpClient http)
    {
        return await http.GetStringAsync("http://historian/api/values");       // EXPECT CS-NET-02
    }

    public object Pipe()
    {
        return new NamedPipeServerStream("plant");                             // EXPECT CS-NET-06
    }

    public bool IsTrusted(IPAddress address)
    {
        return Dns.GetHostEntry(address).HostName.EndsWith(".plant.local", StringComparison.OrdinalIgnoreCase); // EXPECT CS-NET-08
    }
}

public class Slow
{
    public int Ask(string host)
    {
        using var client = new TcpClient(host, 502);
        return client.GetStream().ReadByte();                                  // EXPECT CS-NET-03
    }
}

public class Tls
{
    public HttpClientHandler All()
    {
        var handler = new HttpClientHandler();
        handler.ServerCertificateCustomValidationCallback = (m, c, chain, e) => true; // EXPECT CS-TLS-01
        handler.SslProtocols = SslProtocols.Tls11;                             // EXPECT CS-TLS-02
        handler.CheckCertificateRevocationList = false;                        // EXPECT CS-TLS-04
        return handler;
    }

    public void Chain(X509Certificate2 cert)
    {
        using var chain = new X509Chain();
        chain.Build(cert);                                                     // EXPECT CS-TLS-03
    }

    public bool Ours(X509Certificate2 cert)
    {
        return cert.Subject == "CN=plant";                                     // EXPECT CS-TLS-05
    }

    public void Install(X509Certificate2 cert)
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        store.Add(cert);                                                       // EXPECT CS-TLS-06
    }

    public void Copy(string host, string user, string key)
    {
        using var ssh = new SftpClient(host, user, key);                       // EXPECT CS-TLS-07
        ssh.Connect();
    }
}

public class Crypto
{
    private readonly byte[] fixedKey = Encoding.UTF8.GetBytes("0123456789abcdef");

    public byte[] Old(byte[] data)
    {
        using var des = DES.Create();                                          // EXPECT CS-CRY-01
        return des.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
    }

    public byte[] Proof(byte[] data)
    {
        return MD5.HashData(data);                                             // EXPECT CS-CRY-02
    }

    public byte[] Blocks(byte[] data, byte[] key)
    {
        using var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;                                             // EXPECT CS-CRY-03
        aes.Key = key;
        return aes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
    }

    public ICryptoTransform Known()
    {
        using var aes = Aes.Create();
        aes.Key = fixedKey;                                                    // EXPECT CS-CRY-04
        aes.IV = new byte[16];                                                 // EXPECT CS-CRY-05
        return aes.CreateDecryptor();
    }

    public string NewPassword()
    {
        var random = new Random();
        return "p" + random.Next(1000, 9999);                                  // EXPECT CS-CRY-06
    }

    public byte[] HashPassword(string password)
    {
        return SHA256.HashData(Encoding.UTF8.GetBytes(password));              // EXPECT CS-CRY-07
    }

    public byte[] Derive(string phrase, byte[] salt)
    {
        return new Rfc2898DeriveBytes(phrase, salt, 1000, HashAlgorithmName.SHA256).GetBytes(32); // EXPECT CS-CRY-08
    }

    public RSA Small()
    {
        return RSA.Create(1024);                                               // EXPECT CS-CRY-09
    }

    public byte[] Wrap(RSA rsa, byte[] key)
    {
        return rsa.Encrypt(key, RSAEncryptionPadding.Pkcs1);                   // EXPECT CS-CRY-10
    }

    public void Accept(RSA rsa, byte[] data, byte[] signature)
    {
        rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss); // EXPECT CS-CRY-12
    }

    public string EncryptText(string text)
    {
        var data = Encoding.UTF8.GetBytes(text);
        for (int i = 0; i < data.Length; i++)
        {
            data[i] = (byte)(data[i] ^ 0x5A);                                  // EXPECT CS-CRY-13
        }
        return Convert.ToHexString(data);
    }

    public byte[] Keep(byte[] data)
    {
        return ProtectedData.Protect(data, null, DataProtectionScope.LocalMachine); // EXPECT CS-CRY-14
    }

    public int NewId()
    {
        return new Random(42).Next();                                          // EXPECT CS-CRY-15
    }
}

public class Sender
{
    public byte[] ProtectMessage(byte[] data, byte[] key)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        using var encryptor = aes.CreateEncryptor();                           // EXPECT CS-CRY-11
        return encryptor.TransformFinalBlock(data, 0, data.Length);
    }
}

public class Secrets
{
    private const string ApiKey = "9f8e7d6c5b4a39281706";                      // EXPECT CS-SEC-01
    private string password = "";                                              // EXPECT CS-SEC-04
    private readonly byte[] key = Encoding.UTF8.GetBytes("plantplantplant1");
    private readonly ILogger logger;

    public Secrets(ILogger logger) => this.logger = logger;

    public string Address(string pin)
    {
        return "https://scada/login?password=" + pin + "&key=" + ApiKey;       // EXPECT CS-SEC-03
    }

    public void Login(string given)                                            // EXPECT CS-LOG-04
    {
        password = given;
        string user = Environment.UserName;
        Console.WriteLine(user.Length + password.Length);
    }

    public string DecryptPassword(byte[] data)                                 // EXPECT CS-SEC-05
    {
        using var aes = Aes.Create();
        aes.Key = key;                                                         // EXPECT CS-CRY-04
        return Encoding.UTF8.GetString(aes.CreateDecryptor().TransformFinalBlock(data, 0, data.Length));
    }

    public void Note(string userPassword)
    {
        logger.LogInformation("login with {Password}", userPassword);          // EXPECT CS-LOG-01
    }

    public void Tell(Exception ex)
    {
        MessageBox.Show(ex.ToString());                                        // EXPECT CS-LOG-02
    }

    public void BackdoorLogin(string name)                                     // EXPECT CS-LOG-03
    {
        Console.WriteLine(name);
    }

    public void Remove(System.Collections.Generic.List<string> tags, string tag)
    {
        Debug.Assert(tags.Remove(tag));                                        // EXPECT CS-LOG-05
    }

    public void Text(int level)
    {
        logger.LogInformation($"level is {level}");                            // EXPECT CS-LOG-06
    }

    public void Bomb()
    {
        if (DateTime.UtcNow > new DateTime(2028, 6, 6))                        // EXPECT CS-LOG-03
        {
            Process.GetCurrentProcess().Kill();
        }
    }
}
