// Writes the public names of the runtime library of Visual Basic .NET, one "type member" in each line. surface.py --self-check compares them with the page.
using System;
using System.Linq;
using System.Reflection;

public static class Names
{
    public static void Main(string[] args)
    {
        foreach (string file in args)
        {
            foreach (Type t in Assembly.LoadFrom(file).GetExportedTypes().Where(t => t.Namespace != null && t.Namespace.StartsWith("Microsoft.VisualBasic", StringComparison.Ordinal) && !t.Namespace.EndsWith("CompilerServices", StringComparison.Ordinal)))
            {
                Console.WriteLine("type " + t.FullName);
                foreach (string name in t.GetMembers(BindingFlags.Public | BindingFlags.Static | BindingFlags.DeclaredOnly).Where(m => !m.Name.Contains("_") && !t.IsEnum).Select(m => m.Name).Distinct())
                {
                    Console.WriteLine(t.Name + " " + name);
                }
            }
        }
    }
}
