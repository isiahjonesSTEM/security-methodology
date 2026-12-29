using System;

namespace Plain;

internal static class Program
{
    private static int Main(string[] args)
    {
        Console.WriteLine(args.Length == 0 ? "nothing to do" : "started");
        return 0;
    }
}
