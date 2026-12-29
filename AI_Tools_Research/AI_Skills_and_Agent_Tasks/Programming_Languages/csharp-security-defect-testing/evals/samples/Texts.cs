using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace Plant.Samples;

// Planted defects: text, equality, collections and LINQ.
public class Texts
{
    public bool Same(string a)
    {
        return a.ToLower() == "tank-1";                                        // EXPECT CS-TXT-01
    }

    public void Save(StreamWriter file, double level)
    {
        file.WriteLine(level.ToString());                                      // EXPECT CS-TXT-02
    }

    public string Clean(string tag)
    {
        tag.Trim();                                                            // EXPECT CS-TXT-03
        return tag;
    }

    public string Format(NetworkStream s, int n)
    {
        string pattern = new StreamReader(s).ReadLine() ?? "";
        return string.Format(pattern, n);                                      // EXPECT CS-TXT-04
    }

    public string Places(int a)
    {
        return string.Format("{0} of {1}", a);                                 // EXPECT CS-TXT-05
    }

    public bool Slow(string text)
    {
        return Regex.IsMatch(text, @"^(\w+\s?)*$");                            // EXPECT CS-TXT-06
    }

    public bool Own(NetworkStream s, string text)
    {
        string pattern = new StreamReader(s).ReadLine() ?? "";
        return Regex.IsMatch(text, pattern);                                   // EXPECT CS-TXT-07
    }

    public bool ValidTag(string tag)
    {
        return Regex.IsMatch(tag, @"[A-Z]{2}\d{3}");                           // EXPECT CS-TXT-08
    }

    public bool ValidName(string name)
    {
        return Regex.IsMatch(name, @"^[a-z]+$");                               // EXPECT CS-TXT-09
    }

    public byte[] Bytes(string operatorName)
    {
        return Encoding.ASCII.GetBytes(operatorName);                          // EXPECT CS-TXT-10
    }

    public string Head(NetworkStream s)
    {
        string line = new StreamReader(s).ReadLine() ?? "";
        return line.Substring(0, 4);                                           // EXPECT CS-TXT-11
    }

    public string Tail(string tag)
    {
        return tag.Substring(tag.IndexOf('.'));                                // EXPECT CS-TXT-12
    }

    public string All(List<string> rows)
    {
        string text = "";
        foreach (string row in rows)
        {
            text += row + "\n";                                                // EXPECT CS-TXT-13
        }
        return text;
    }

    public bool Allowed(string userRole)
    {
        return userRole.StartsWith("admin");                                   // EXPECT CS-TXT-14
    }

    public string Checked(string path)
    {
        if (path.Contains("..", StringComparison.Ordinal))
        {
            throw new ArgumentException("path");
        }
        path = Uri.UnescapeDataString(path);                                   // EXPECT CS-TXT-15
        return path;
    }
}

public class Money : IComparable<Money>
{
    public int Cents;

    public override bool Equals(object? obj)                                   // EXPECT CS-EQL-02
    {
        return ((Money)obj!).Cents == Cents;                                   // EXPECT CS-EQL-04
    }

    public int CompareTo(Money? other)
    {
        return other is null ? 1 : Cents - other.Cents;                        // EXPECT CS-EQL-05
    }
}

public class Key
{
    public string Name { get; set; } = "";

    public override bool Equals(object? obj) => obj is Key k && k.Name == Name;

    public override int GetHashCode() => Name.GetHashCode();                   // EXPECT CS-EQL-03
}

public class Equal
{
    public bool Boxed(object a, object b)
    {
        return a == b;                                                         // EXPECT CS-EQL-01
    }

    public bool Numbers(int a, int b)
    {
        return ReferenceEquals(a, b);                                          // EXPECT CS-EQL-06
    }

    public bool Both(int level)
    {
        return level == level;                                                 // EXPECT CS-EQL-07
    }

    public bool Lists(byte[] a, byte[] b)
    {
        return a.Equals(b);                                                    // EXPECT CS-EQL-08
    }

    public bool IsPump(object o)
    {
        return o.GetType().Name == "Pump";                                     // EXPECT CS-EQL-09
    }

    public bool File(string fileName)
    {
        return fileName == "config.xml";                                       // EXPECT CS-EQL-10
    }
}

public class Lists
{
    private readonly int[] levels = new int[8];
    private readonly Dictionary<string, int> limits = new();
    private static readonly List<string> history = new();                      // EXPECT CS-COL-11

    public int At(NetworkStream s)
    {
        int i = new BinaryReader(s).ReadInt32();
        return levels[i];                                                      // EXPECT CS-COL-01
    }

    public int Sum(int[] values)
    {
        int sum = 0;
        for (int i = 0; i <= values.Length; i++)                               // EXPECT CS-COL-02
        {
            sum += values[i];
        }
        return sum;
    }

    public void Drop(List<string> tags)
    {
        foreach (string tag in tags)
        {
            if (tag.Length == 0)
            {
                tags.Remove(tag);                                              // EXPECT CS-COL-03
            }
        }
    }

    public int Limit(string tag)
    {
        return limits[tag];                                                    // EXPECT CS-COL-04
    }

    public void AddLimit(string tag, int value)
    {
        limits.Add(tag, value);                                                // EXPECT CS-COL-05
    }

    public int Highest(List<int> values)
    {
        return values.Max();                                                   // EXPECT CS-COL-06
    }

    public void Copy(int[] from, int[] to)
    {
        Buffer.BlockCopy(from, 0, to, 0, from.Length);                         // EXPECT CS-COL-07
    }

    public byte[] Buffer1(NetworkStream s)
    {
        int size = new BinaryReader(s).ReadInt32();
        return new byte[size];                                                 // EXPECT CS-COL-08
    }

    public int[] GetLevels()
    {
        return levels;                                                         // EXPECT CS-COL-09
    }

    public void Remember(string text)
    {
        history.Add(text);
    }

    public string Head(FileStream file)
    {
        byte[] head = new byte[16];
        int n = file.Read(head, 0, 16);                                        // EXPECT CS-COL-12
        return Encoding.UTF8.GetString(head);
    }
}

public class Queries
{
    public int Twice(IQueryable<Pump> pumps)
    {
        var fast = pumps.Where(p => p.Speed > 10);                             // EXPECT CS-LNQ-01
        int n = fast.Count();
        foreach (var p in fast)
        {
            n += p.Speed;
        }
        return n;
    }

    public IEnumerable<string> Lines(string path)
    {
        using (var reader = new StreamReader(path))
        {
            return Rows(reader).Where(x => x.Length > 0);                      // EXPECT CS-LNQ-02
        }
    }

    private static IEnumerable<string> Rows(StreamReader reader)
    {
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            yield return line;
        }
    }

    public bool Some(IEnumerable<int> values)
    {
        return values.Count() > 0;                                             // EXPECT CS-LNQ-03
    }

    public List<int> Order(List<int> values)
    {
        values.OrderBy(x => x);                                                // EXPECT CS-LNQ-04
        return values;
    }

    public List<Pump> Page(IQueryable<Pump> pumps, int page)
    {
        return pumps.Skip(page * 20).Take(20).ToList();                        // EXPECT CS-LNQ-05
    }

    public List<Pump> Sorted(List<Pump> pumps)
    {
        return pumps.OrderBy(p => p.Name).OrderBy(p => p.Speed).ToList();      // EXPECT CS-LNQ-06
    }

    public List<int> Count(List<int> values)
    {
        int seen = 0;
        var big = values.Where(v => { seen++; return v > 10; }).ToList();      // EXPECT CS-LNQ-07
        Console.WriteLine(seen);
        return big;
    }
}
