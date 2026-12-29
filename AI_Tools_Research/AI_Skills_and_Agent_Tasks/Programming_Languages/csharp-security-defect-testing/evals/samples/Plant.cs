using System;
using System.Collections.Generic;
using System.Data;
using System.Diagnostics;
using System.IO.Ports;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using MQTTnet.Client;
using NModbus;
using Opc.Ua;
using Opc.Ua.Client;
using Sharp7;
using Siemens.Engineering;

namespace Plant.Samples;

// Planted defects: SCADA, industrial protocols, control and safety.
public class Scada
{
    private readonly IModbusMaster master;
    private readonly Queue<string> alarmQueue = new();
    private readonly Queue<(ushort, ushort)> pendingWrites = new();
    private bool connected;

    public Scada(IModbusMaster master) => this.master = master;

    public void Write_Click(object sender, EventArgs e)
    {
        master.WriteSingleRegister(1, 100, 1);                                 // EXPECT CS-SCD-01 CS-SCD-04 CS-PRT-05
    }

    public void SetSpeed(NetworkStream s)
    {
        ushort speed = new System.IO.BinaryReader(s).ReadUInt16();
        master.WriteSingleRegister(1, 101, speed);                             // EXPECT CS-SCD-02
    }

    public double Level(Session session)
    {
        return (double)session.ReadValue("ns=2;s=Tank.Level").Value;           // EXPECT CS-SCD-03
    }

    public void Alarm(string text)
    {
        if (alarmQueue.Count >= 100)
        {
            alarmQueue.Dequeue();                                              // EXPECT CS-SCD-05
        }
        alarmQueue.Enqueue(text);
    }

    public void Quiet(AlarmSystem system)
    {
        system.AlarmsEnabled = false;                                          // EXPECT CS-SCD-06
    }

    public void StoreSample(DataTable history, double value)
    {
        history.Rows.Add(DateTime.Now, value);                                 // EXPECT CS-SCD-07
    }

    public void Load(DownloadProvider provider, object target)
    {
        provider.Download(target);                                             // EXPECT CS-SCD-08
    }

    public void RunMacro(MacroHost host)
    {
        host.RunScript(System.IO.File.ReadAllText(@"\\server\share\macro.txt")); // EXPECT CS-SCD-09
    }

    public void Later(ushort address, ushort value)
    {
        if (!connected)
        {
            pendingWrites.Enqueue((address, value));                           // EXPECT CS-SCD-10
        }
    }
}

public class Protocols
{
    private readonly S7Client client = new();
    private readonly SerialPort port = new("COM3");                            // EXPECT CS-PRT-12 CS-RES-03

    public object Anonymous()
    {
        return new EndpointDescription { SecurityMode = MessageSecurityMode.None }; // EXPECT CS-PRT-01
    }

    public void Trust(ApplicationConfiguration config)
    {
        config.SecurityConfiguration.AutoAcceptUntrustedCertificates = true;   // EXPECT CS-PRT-02
    }

    public string Policy() => SecurityPolicies.Basic256;                       // EXPECT CS-PRT-03

    public void WriteNode(Session session, WriteValueCollection values)
    {
        session.Write(null, values, out var answers, out var infos);           // EXPECT CS-PRT-04
    }

    public ushort[] Registers(IModbusMaster master)
    {
        return master.ReadHoldingRegisters(1, 40001, 2);                       // EXPECT CS-PRT-06
    }

    public object Broker()
    {
        return new MqttClientOptionsBuilder().WithTcpServer("broker", 1883).Build(); // EXPECT CS-PRT-07
    }

    public async Task Everything(IMqttClient mqtt)
    {
        await mqtt.SubscribeAsync("#");                                        // EXPECT CS-PRT-08
    }

    public void OnMessage(byte[] payload)
    {
        if (payload.Length < 2)
        {
            return;
        }
        int percent = payload[0] * 256 + payload[1];
        client.SetInt(percent);                                                // EXPECT CS-PRT-09 CS-PRT-05
    }

    public byte[] ReadBlock()
    {
        var data = new byte[8];
        client.DBRead(1, 0, 8, data);                                          // EXPECT CS-PRT-10
        return data;
    }

    public void Again()
    {
        while (!client.Connected)                                              // EXPECT CS-PRT-11
        {
            int answer = client.ConnectTo("10.0.0.7", 0, 1);
            Trace.WriteLine(answer);
        }
    }

    public void StartPolling()
    {
        new Thread(Poll) { IsBackground = true }.Start();
    }

    private void Poll()
    {
        try
        {
            port.ReadTimeout = 500;
            Trace.WriteLine(port.ReadLine());
        }
        catch (TimeoutException ex)
        {
            Trace.WriteLine(ex.Message);
        }
    }

    public void SendLine(string text)
    {
        port.WriteLine(text);
    }

    public object? Classic()
    {
        var type = Type.GetTypeFromProgID("Matrikon.OPC.Simulation", "plant-pc"); // EXPECT CS-PRT-13
        return type?.FullName;
    }

    public object Snmp()
    {
        return new Lextm.SharpSnmpLib.OctetString("public");                   // EXPECT CS-PRT-14
    }
}

public class Control
{
    private readonly IModbusMaster master;
    private bool simulation;

    public Control(IModbusMaster master) => this.master = master;

    public void Bypass(Plc plc)
    {
        plc.Write("SIS.TripBypass", true);                                     // EXPECT CS-SAF-01 CS-PRT-05
    }

    public void Protect(Plc plc, double pressure, double tripPressure)
    {
        if (pressure > tripPressure)                                           // EXPECT CS-SAF-02
        {
            plc.Write("Pump1.Stop", true);
        }
    }

    public void Drive(Plc plc, CancellationToken token)
    {
        while (!token.IsCancellationRequested)                                 // EXPECT CS-SAF-03
        {
            plc.Write("Pump1.Speed", 40);
            token.WaitHandle.WaitOne(100);
        }
    }

    public void Begin(Plc plc)
    {
        beat = new Timer(Beat, plc, 0, 500);                                   // EXPECT CS-CON-10
    }

    private Timer? beat;                                                       // EXPECT CS-RES-03

    private void Beat(object? state)
    {
        try
        {
            ((Plc)state!).Write("PC.Heartbeat", 1);                            // EXPECT CS-SAF-04
        }
        catch (InvalidOperationException ex)
        {
            Trace.WriteLine(ex.Message);
        }
    }

    public void Init(Plc plc)
    {
        plc.Write("Valve1.Percent", 0);                                        // EXPECT CS-SAF-05
    }

    public void Sequence(Plc plc)
    {
        plc.Write("Valve1.Percent", 100);
        plc.Write("Pump1.Run", 1);                                             // EXPECT CS-SAF-06
        plc.Write("Heater1.Run", 1);
    }

    public bool AtLimit(double level, double levelLimit)
    {
        return level == levelLimit;                                            // EXPECT CS-SAF-07 CS-NUM-07
    }

    public double Difference(double inletBar, double outletPsi)
    {
        return inletBar - outletPsi;                                           // EXPECT CS-SAF-09
    }

    public void Move(Plc plc)
    {
        if (simulation)                                                        // EXPECT CS-SAF-10
        {
            plc.Write("Pump2.Run", 1);
        }
    }

    public void Toggle() => simulation = !simulation;

    public string Report(Plc plc)
    {
        plc.Write("Pump3.Run", 1);
        string message = "";
        message = "pump started";                                              // EXPECT CS-SAF-11
        return message;
    }
}

public class PidLoop
{
    private double integral;

    public void Cycle(Plc plc, double error)
    {
        integral += error * 0.1;
        plc.Write("Valve1.Percent", Math.Clamp(integral, 0, 100));             // EXPECT CS-SAF-08 CS-PRT-05
        Thread.Sleep(100);
    }
}

public class Advisor
{
    public void Apply(Plc plc, PredictionEngine model, double[] input)
    {
        double prediction = model.Predict(input);
        plc.Write("Valve1.Percent", prediction);                               // EXPECT CS-SAF-12 CS-PRT-05
    }
}

public class Room
{
    public string Enter(OperatorSession session, Plc plc)
    {
        return session.Start("operator") + plc.Name;
    }

    public void Go_Click(object sender, EventArgs e)
    {
        if (current.Login("operator") && CanWrite)
        {
            LogAudit("go");
            plc.Write("Pump1.Run", 1);                                         // EXPECT CS-ACC-14 CS-PRT-05
        }
    }

    private static void LogAudit(string text) => Trace.WriteLine(text);

    private readonly OperatorSession current = new();
    private readonly Plc plc = new();
    public bool CanWrite { get; set; }
}
