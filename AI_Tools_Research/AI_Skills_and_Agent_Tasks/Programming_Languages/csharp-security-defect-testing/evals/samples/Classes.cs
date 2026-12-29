using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net.Sockets;

namespace Plant.Samples;

// Planted defects: classes, events and exceptions.
public class Device
{
    protected string address = "";

    public Device()
    {
        Open();                                                                // EXPECT CS-CLS-01
    }

    protected virtual void Open() { }

    public void Reset() { }
}

public class Drive : Device
{
    public new void Reset() { }                                                // EXPECT CS-CLS-05

    protected override void Open() { }
}

public struct Position
{
    private int steps;

    public int Steps => steps;

    public void Move(int by)                                                   // EXPECT CS-CLS-02
    {
        steps += by;
    }
}

public enum Mode
{
    Off,
    Manual,
    Auto
}

public enum Rights                                                             // EXPECT CS-CLS-09
{
    Read = 1,
    Write = 2,
    Start = 4,
    Admin = 8
}

public record Batch(string Name, List<double> Doses);

public class Classes
{
    public static string Site = "north";                                       // EXPECT CS-CLS-10
    private static readonly int Total = Count * 2;                             // EXPECT CS-CLS-11
    private static readonly int Count = int.Parse(Environment.GetEnvironmentVariable("COUNT") ?? "4", CultureInfo.InvariantCulture); // EXPECT CS-CLS-12 CS-NUM-17
    public const int DefaultPort = 502;                                        // EXPECT CS-CLS-14
    private string name = "";
    private Mode mode;

    public string Name
    {
        get { return Name; }                                                   // EXPECT CS-CLS-04
        set { name = value; }
    }

    public int Sum() => Total + name.Length;

    public Rights Operator() => Rights.Read | Rights.Start;

    public void Start(object device)
    {
        var drive = (Drive)device;                                             // EXPECT CS-CLS-03
        drive.Reset();
    }

    public void Rename(string newName)
    {
        name = name;                                                           // EXPECT CS-CLS-06
    }

    public string Text(Mode m)
    {
        string text = "";
        switch (m)                                                             // EXPECT CS-CLS-07
        {
            case Mode.Off:
                text = "off";
                break;
            case Mode.Auto:
                text = "auto";
                break;
        }
        return text;
    }

    public void Set(NetworkStream s)
    {
        int value = new BinaryReader(s).ReadInt32();
        mode = (Mode)value;                                                    // EXPECT CS-CLS-08
    }

    public Mode Current() => mode;

    public string Which(object o)
    {
        switch (o)
        {
            case Device:
                return "device";
            case Drive:                                                        // EXPECT CS-CLS-13
                return "drive";
            default:
                return "";
        }
    }

    public Batch Again(Batch old)
    {
        var next = old with { Name = "next" };                                 // EXPECT CS-CLS-15
        next.Doses.Add(1.5);
        return next;
    }

    public void After(FileStream file)
    {
        file.Dispose();
        file.Flush();                                                          // EXPECT CS-CLS-16
    }
}

public class Feed
{
    public event EventHandler? Changed;
    public event EventHandler? TripRaised;
    private readonly object gate = new();

    public void Raise()
    {
        TripRaised?.Invoke(this, EventArgs.Empty);                             // EXPECT CS-DLG-03
    }

    public void Late()
    {
        if (Changed != null)
        {
            Changed(this, EventArgs.Empty);                                    // EXPECT CS-DLG-06
        }
    }

    public void Locked()
    {
        lock (gate)
        {
            Changed?.Invoke(this, EventArgs.Empty);                            // EXPECT CS-DLG-05
        }
    }
}

public class TankView
{
    private readonly Feed service;
    private int seen;

    public TankView(Feed service)
    {
        this.service = service;
    }

    public void Attach()
    {
        service.Changed += OnChanged;                                          // EXPECT CS-DLG-01
    }

    private void OnChanged(object? sender, EventArgs e) => seen++;

    public int Seen() => seen;
}

public class Remover
{
    public void Detach(Feed feed)
    {
        feed.Changed -= (s, e) => Console.WriteLine("changed");                // EXPECT CS-DLG-02
    }

    public List<Action> Buttons()
    {
        var all = new List<Action>();
        for (int i = 0; i < 4; i++)
        {
            all.Add(() => Console.WriteLine(i));                               // EXPECT CS-DLG-04
        }
        return all;
    }
}

public class Faults
{
    private double level;
    private bool busy;
    private bool open;

    public void Silent(Action work)
    {
        try
        {
            work();
        }
        // EXPECT-NEXT CS-EXC-01
        catch (InvalidOperationException)
        {
        }
    }

    public void All(Action work)
    {
        try
        {
            work();
        }
        // EXPECT-NEXT CS-EXC-02
        catch (Exception)
        {
            open = false;
        }
    }

    public void Again(Action work)
    {
        try
        {
            work();
        }
        catch (IOException ex)
        {
            Console.WriteLine(ex.Message);
            throw ex;                                                          // EXPECT CS-EXC-03
        }
    }

    public int Hide(Func<int> work)
    {
        int n = 0;
        try
        {
            n = work();
        }
        finally
        {
            throw new InvalidOperationException("closed " + n);                // EXPECT CS-EXC-04
        }
    }

    public string Lost(string path)
    {
        try
        {
            return File.ReadAllText(path);
        }
        catch (IOException)
        {
            throw new InvalidOperationException("no recipe");                  // EXPECT CS-EXC-05
        }
    }

    public bool IsValid(string text)
    {
        try
        {
            return text.Length > int.Parse(text, CultureInfo.InvariantCulture);
        }
        catch (FormatException)
        {
            return true;                                                       // EXPECT CS-EXC-06
        }
    }

    public double ReadLevel(Func<double> read)
    {
        try
        {
            level = read();
        }
        catch (IOException)
        {
            return 0.0;                                                        // EXPECT CS-EXC-07
        }
        return level;
    }

    public void Fill(double amount, double limit)
    {
        busy = true;                                                           // EXPECT CS-EXC-08
        Check(amount, limit);
        busy = false;
    }

    private static void Check(double amount, double limit)
    {
        if (amount > limit)
        {
            throw new InvalidOperationException("too much");
        }
    }

    public void Vague(bool ready)
    {
        if (!ready)
        {
            throw new Exception("not ready");                                  // EXPECT CS-EXC-09
        }
    }

    public void End(string text)
    {
        if (text.Length == 0)
        {
            Environment.Exit(1);                                               // EXPECT CS-EXC-10
        }
    }

    public override string ToString()
    {
        if (!open)
        {
            throw new InvalidOperationException("closed");                     // EXPECT CS-EXC-11
        }
        return "open";
    }

    public void Memory(Action work)
    {
        try
        {
            work();
        }
        catch (OutOfMemoryException)                                           // EXPECT CS-EXC-12
        {
            Console.WriteLine("goes on");
        }
    }
}
