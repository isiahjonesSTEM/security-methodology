using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;

namespace Plant.Samples;

// Planted defects: null, numbers and time. Every line with a defect names the check that has to find it.
public class Pump
{
    public string Name { get; set; } = "";
    public Pump? Next;
    public int Speed;
    public void Stop() { }
}

public class Nulls
{
    private readonly List<Pump> pumps = new();
    private readonly Dictionary<string, Pump> byName = new();
    public event EventHandler? Changed;

    public int Missing(bool found)
    {
        Pump? p = null;
        if (found)
        {
            pumps.Clear();
        }
        return p.Speed;                                                        // EXPECT CS-NUL-01
    }

    private Pump? Find(string name)
    {
        return byName.TryGetValue(name, out var p) ? p : null;
    }

    public int Unchecked(string name)
    {
        var p = Find(name);
        return p.Speed;                                                        // EXPECT CS-NUL-02
    }

    public string Half(Pump? p, bool on)
    {
        if (p != null && on)
        {
            p.Stop();
        }
        return p.Name;                                                         // EXPECT CS-NUL-03
    }

    public void Late(Pump p)
    {
        p.Stop();
        if (p == null)                                                         // EXPECT CS-NUL-04
        {
            return;
        }
        p.Speed = 1;
    }

    public bool Wrong(Pump? p)
    {
        return p != null || p.Speed > 0;                                       // EXPECT CS-NUL-05
    }

    public void Kind(object o)
    {
        var p = o as Pump;
        p.Stop();                                                              // EXPECT CS-NUL-06
    }

    public int Number(int? limit)
    {
        return limit.Value;                                                    // EXPECT CS-NUL-07
    }

    public string First(string name)
    {
        return pumps.FirstOrDefault(x => x.Name == name).Name;                 // EXPECT CS-NUL-08
    }

    public string[] Names(bool any)
    {
        if (!any)
        {
            return null;                                                       // EXPECT CS-NUL-09
        }
        return pumps.Select(x => x.Name).ToArray();
    }

    public void Each(Nulls? other)
    {
        foreach (var p in other?.pumps)                                        // EXPECT CS-NUL-10
        {
            p.Stop();
        }
    }

    public void Silent(string name)
    {
        Pump p = pumps.SingleOrDefault(x => x.Name == name)!;                  // EXPECT CS-NUL-11
        byName[name] = p;
    }

    protected void Raise()
    {
        Changed(this, EventArgs.Empty);                                        // EXPECT CS-NUL-12
    }
}

public class Numbers
{
    private double pressureLimit;

    public int Grow(BinaryReader r, System.Net.Sockets.NetworkStream s)
    {
        var data = new BinaryReader(s);
        int size = data.ReadInt32();
        return size + 16;                                                      // EXPECT CS-NUM-01
    }

    public uint Shrink(System.Net.Sockets.NetworkStream s)
    {
        uint size = new BinaryReader(s).ReadUInt32();
        return size - 8;                                                       // EXPECT CS-NUM-02
    }

    public long Late(int hours)
    {
        const int perHour = 3_600_000;
        long ms = hours * perHour;                                             // EXPECT CS-NUM-03
        return ms;
    }

    public short Cut(System.Net.Sockets.NetworkStream s)
    {
        int value = new BinaryReader(s).ReadInt32();
        return (short)value;                                                   // EXPECT CS-NUM-04
    }

    public int Share(System.Net.Sockets.NetworkStream s)
    {
        int parts = new BinaryReader(s).ReadInt32();
        return 1000 / parts;                                                   // EXPECT CS-NUM-05
    }

    public double Ratio(int done, int all)
    {
        double ratio = done / all;                                             // EXPECT CS-NUM-06
        return ratio;
    }

    public bool Same(double a, double b)
    {
        return a == b;                                                         // EXPECT CS-NUM-07
    }

    public bool Bad(double level)
    {
        return level == double.NaN;                                            // EXPECT CS-NUM-08
    }

    public void SetLimit(string text)
    {
        pressureLimit = double.Parse(text, CultureInfo.InvariantCulture);      // EXPECT CS-NUM-09
    }

    public int Place(string tag)
    {
        return Math.Abs(tag.GetHashCode()) % 16;                               // EXPECT CS-NUM-10
    }

    public int Whole(double flow)
    {
        return Convert.ToInt32(flow);                                          // EXPECT CS-NUM-11
    }

    public float Counter(long totalCount)
    {
        return (float)totalCount;                                              // EXPECT CS-NUM-12
    }

    public int Shift(int flags)
    {
        return flags >> 32;                                                    // EXPECT CS-NUM-13
    }

    public string Mixed(int count)
    {
        return "count " + count == "count 1" ? "one" : "many";                 // EXPECT CS-NUM-14
    }

    public int Next(int turn)
    {
        turn = turn++;                                                         // EXPECT CS-NUM-15
        return turn;
    }

    public int Wide(sbyte raw)
    {
        return (int)raw;                                                       // EXPECT CS-NUM-16
    }

    public int Text()
    {
        return int.Parse(Console.ReadLine() ?? "0");                           // EXPECT CS-NUM-17
    }

    public int Quiet(System.Net.Sockets.NetworkStream s)
    {
        int a = new BinaryReader(s).ReadInt32();
        return unchecked(a * 60);                                              // EXPECT CS-NUM-18 CS-NUM-01
    }

    public int Try(string text)
    {
        int.TryParse(text, out int value);                                     // EXPECT CS-NUM-19
        return value;
    }

    public int Steps()
    {
        int n = 0;
        for (double x = 0; x < 1.0; x += 0.1)                                  // EXPECT CS-NUM-20
        {
            n++;
        }
        return n;
    }
}

public class Times
{
    public TimeSpan Took(Action work)
    {
        var start = DateTime.Now;
        work();
        return DateTime.Now - start;                                           // EXPECT CS-TIM-01
    }

    public bool WaitFor(Func<bool> ready)
    {
        var start = DateTime.UtcNow;
        while (!ready())
        {
            if (DateTime.UtcNow - start > TimeSpan.FromSeconds(5))             // EXPECT CS-TIM-02
            {
                return false;
            }
        }
        return true;
    }

    public bool Over(int end)
    {
        return Environment.TickCount > end;                                    // EXPECT CS-TIM-03
    }

    public DateTime Read(string text)
    {
        return DateTime.Parse(text);                                           // EXPECT CS-TIM-04
    }

    public void Write(string path, DateTime when)
    {
        File.AppendAllText(path, when.ToString());                             // EXPECT CS-TIM-05
    }

    public bool Older(DateTime other)
    {
        var mine = other.ToUniversalTime();
        return mine < DateTime.Now;                                            // EXPECT CS-TIM-06
    }

    public int Length(TimeSpan run)
    {
        return run.Seconds;                                                    // EXPECT CS-TIM-07
    }

    public DateTime Tomorrow(DateTime day)
    {
        day.AddDays(1);                                                        // EXPECT CS-TIM-08
        return day;
    }

    public DateTime NextYear(DateTime day)
    {
        return new DateTime(day.Year + 1, day.Month, day.Day);                 // EXPECT CS-TIM-09
    }

    public string Stamp(DateTime when)
    {
        return when.ToString("yyyy-MM-dd hh:mm", CultureInfo.InvariantCulture); // EXPECT CS-TIM-10
    }
}
