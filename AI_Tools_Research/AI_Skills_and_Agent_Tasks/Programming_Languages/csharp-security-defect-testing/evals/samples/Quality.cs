using System;
using System.Collections.Generic;

namespace Plant.Samples;

// Planted defects: quality.
public class Quality
{
    public int Ways(int a, int b, int c, int d)                                // EXPECT CS-QLT-01
    {
        int n = 0;
        if (a > 0) { n++; }
        if (a > 1) { n++; }
        if (a > 2) { n++; }
        if (a > 3) { n++; }
        if (b > 0) { n++; }
        if (b > 1) { n++; }
        if (b > 2) { n++; }
        if (b > 3) { n++; }
        if (c > 0) { n++; }
        if (c > 1) { n++; }
        if (c > 2) { n++; }
        if (c > 3) { n++; }
        if (d > 0) { n++; }
        if (d > 1) { n++; }
        if (d > 2) { n++; }
        if (d > 3) { n++; }
        if (a > b) { n++; }
        if (b > c) { n++; }
        if (c > d) { n++; }
        if (d > a) { n++; }
        if (a > c) { n++; }
        return n;
    }

    public int Never()
    {
        return 1;
        Console.WriteLine("never");                                            // EXPECT CS-QLT-03
    }

    public int Unused(int a)
    {
        int twice = a * 2;                                                     // EXPECT CS-QLT-04
        return a;
    }

    public int CopyOne(List<int> values)
    {
        int sum = 0;
        int count = 0;
        foreach (int v in values)
        {
            if (v > 10)
            {
                sum += v;
                count++;
            }
        }
        Console.WriteLine(sum);
        Console.WriteLine(count);
        return sum;
    }

    public int CopyTwo(List<int> values)                                       // EXPECT CS-QLT-05
    {
        int sum = 0;
        int count = 0;
        foreach (int v in values)
        {
            if (v > 10)
            {
                sum += v;
                count++;
            }
        }
        Console.WriteLine(sum);
        Console.WriteLine(count);
        return sum;
    }

    // EXPECT-NEXT CS-QLT-07
    // TODO: check the password before release
    public void Empty(int a)
    {
        // EXPECT-NEXT CS-QLT-06
        if (a > 1)
        {
        }
    }

    public int Many(int a, int b, int c, int d, int e, int f, int g, int h)    // EXPECT CS-QLT-08
    {
        return a + b + c + d + e + f + g + h;
    }

    public bool Same(byte raw)
    {
        return raw >= 0;                                                       // EXPECT CS-QLT-09
    }

    public void Mistake(bool ready)
    {
        if (ready = true)                                                      // EXPECT CS-QLT-10
        {
            Console.WriteLine(ready);
        }
    }

    public void Lines(bool open)
    {
        if (open)
            Console.WriteLine("open");
            Console.WriteLine("log");                                          // EXPECT CS-QLT-11
    }

    public void Forever(int a)
    {
        while (a > 0)                                                          // EXPECT CS-QLT-12
        {
            Console.WriteLine("on");
        }
    }

    public int Again(int a)                                                    // EXPECT CS-QLT-13
    {
        int next = Again(a - 1);
        return next + 1;
    }

    public string Twice(bool open)
    {
        if (open)                                                              // EXPECT CS-QLT-14
        {
            return "ok";
        }
        else
        {
            return "ok";
        }
    }

    public bool High(double pressure)
    {
        return pressure > 87.5;                                                // EXPECT CS-QLT-15
    }
}
