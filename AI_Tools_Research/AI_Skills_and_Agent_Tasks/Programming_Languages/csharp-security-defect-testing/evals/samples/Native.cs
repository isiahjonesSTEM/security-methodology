using System;
using System.IO;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

namespace Plant.Samples;

// Planted defects: pointers, native code and reflection.
public static class Driver
{
    [DllImport("plcdrv.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    internal static extern bool Connect(string station);                       // EXPECT CS-NAT-01

    [DllImport("plcdrv.dll")]
    internal static extern bool WriteCoil(int station, int coil, bool on);     // EXPECT CS-NAT-04

    [DllImport("plcdrv.dll")]
    internal static extern bool ReadCoil(int station, int coil);               // EXPECT CS-NAT-04

    [DllImport("plcdrv.dll")]
    internal static extern void SetCallback(AlarmHandler handler);

    [DllImport("plcdrv.dll")]
    internal static extern int Status(int hWnd);                               // EXPECT CS-NAT-06

    [DllImport("plcdrv.dll")]
    internal static extern void SetName(string name);                          // EXPECT CS-NAT-07

    [DllImport("plcdrv.dll", CharSet = CharSet.Unicode)]
    internal static extern void GetName(StringBuilder name, int size);

    [DllImport("plcdrv.dll")]
    public static extern void StopAll();                                       // EXPECT CS-NAT-09
}

public delegate void AlarmHandler(int code);

public unsafe class Memory
{
    private byte* kept;
    private byte[] data = new byte[64];

    public byte At(byte* p, int i)
    {
        return p[i];                                                           // EXPECT CS-UNS-01
    }

    public void Copy(NetworkStream s, IntPtr to)
    {
        var reader = new BinaryReader(s);
        int n = reader.ReadInt32();
        Marshal.Copy(data, 0, to, n);                                          // EXPECT CS-UNS-02 CS-PAR-02
    }

    public int Stack(NetworkStream s)
    {
        int n = new BinaryReader(s).ReadInt32();
        Span<byte> room = stackalloc byte[n];                                  // EXPECT CS-UNS-03
        return room.Length;
    }

    public void Keep()
    {
        fixed (byte* p = data)
        {
            kept = p;                                                          // EXPECT CS-UNS-04
        }
    }

    public byte First() => *kept;

    public int Hold(int size)
    {
        IntPtr room = Marshal.AllocHGlobal(size);                              // EXPECT CS-UNS-05
        return Marshal.ReadInt32(room);
    }
}

public class Calls
{
    public void Load(NetworkStream s)
    {
        string name = new StreamReader(s).ReadLine() ?? "";
        NativeLibrary.Load(name);                                              // EXPECT CS-NAT-02
    }

    public string Name()
    {
        var name = new StringBuilder(32);
        Driver.GetName(name, 256);                                             // EXPECT CS-NAT-03
        return name.ToString();
    }

    public int Error()
    {
        Driver.WriteCoil(1, 2, true);                                          // EXPECT CS-NAT-04
        bool ok = Driver.ReadCoil(1, 2);
        return ok ? 0 : Marshal.GetLastWin32Error();
    }

    public void Listen()
    {
        Driver.SetCallback(OnAlarm);                                           // EXPECT CS-NAT-05
    }

    private void OnAlarm(int code)                                             // EXPECT CS-NAT-10
    {
        if (code < 0)
        {
            throw new InvalidOperationException("alarm " + code);
        }
    }

    public object? Excel()
    {
        var excel = Activator.CreateInstance(Type.GetTypeFromProgID("Excel.Application")!); // EXPECT CS-NAT-08
        return excel?.ToString();
    }

    public Assembly Plugin()
    {
        return Assembly.LoadFrom("plugins/report.dll");                        // EXPECT CS-NAT-11
    }
}

public class Reflect
{
    public object? Make(NetworkStream s)
    {
        string name = new StreamReader(s).ReadLine() ?? "";
        var type = Type.GetType(name);                                         // EXPECT CS-RFL-01
        return type?.FullName;
    }

    public object Script(NetworkStream s)
    {
        string code = new StreamReader(s).ReadToEnd();                         // EXPECT CS-RES-05
        return CSharpScript.EvaluateAsync(code);                               // EXPECT CS-RFL-02
    }

    public object? Inside(object plc)
    {
        return plc.GetType().GetField("secret", BindingFlags.NonPublic | BindingFlags.Instance)?.GetValue(plc); // EXPECT CS-RFL-03
    }

    public Assembly Upload(NetworkStream s)
    {
        byte[] raw = Convert.FromBase64String(new StreamReader(s).ReadLine() ?? "");
        return Assembly.Load(raw);                                             // EXPECT CS-RFL-04
    }

    public void Fill(object target, NetworkStream s)
    {
        var reader = new StreamReader(s);
        string name = reader.ReadLine() ?? "";
        string value = reader.ReadLine() ?? "";
        target.GetType().GetProperty(name)?.SetValue(target, value);           // EXPECT CS-RFL-05 CS-RFL-01
    }

    public string Late(string json)
    {
        dynamic doc = Newtonsoft.Json.JsonConvert.DeserializeObject(json);     // EXPECT CS-RFL-06
        return doc.station;                                                    // EXPECT CS-NUL-02
    }
}
