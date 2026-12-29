"""One small class with many kinds of defect, and a proof for each. Used by run_evals.py to test the prover."""

STATION = '''using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Vendor.Bus;

namespace Plant
{
    public partial class Station
    {
        private readonly Dictionary<string, string> units = new Dictionary<string, string>();
        private readonly object a = new object();
        private readonly object b = new object();
        private int count;
        private bool pump;
        private byte[] room = new byte[0];
        private string text = "";

        internal int UnitLength(string tag)
        {
            units.TryGetValue(tag, out string unit);
            return unit.Length;
        }

        internal byte[] Recipe(string folder, string name) => File.ReadAllBytes(Path.Combine(folder, name));

        internal Process Ping(string host)
        {
            return Process.Start(new ProcessStartInfo("/bin/sh", "-c \\"echo " + host + "\\"") { UseShellExecute = false });
        }

        internal void Both(bool turn)
        {
            lock (turn ? a : b)
            {
                Thread.Sleep(50);
                lock (turn ? b : a)
                {
                    count++;
                }
            }
        }

        internal void Hit() => count += 1;

        internal bool Tag(string s)
        {
            return Regex.IsMatch(s, "^(a+)+b$");
        }

        internal void Take(int length)
        {
            room = new byte[length];
        }

        internal void Dose(Action measure)
        {
            pump = true;
            measure();
            pump = false;
        }

        internal void Stop(string word)
        {
            if (word == "quit")
                Environment.Exit(3);
        }

        internal int Depth(int n)
        {
            return n == 0 ? 0 : 1 + Depth(n - 1);
        }

        internal int Ask(Line line)
        {
            return line.Read(4)[3];
        }

        internal async Task<int> Slow()
        {
            await Task.Delay(20);
            return 1;
        }

        internal int Click()
        {
            return Slow().Result;
        }

        internal async void Loaded(string word)
        {
            await Task.Delay(10);
            if (word.Length > 5) throw new InvalidOperationException("sensor");
        }

        internal void Call(string host, int port)
        {
            using (var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                s.Connect(new IPEndPoint(IPAddress.Parse(host), port));
            }
        }

        internal void Datagram(string host)
        {
            using (var s = new UdpClient())
            {
                s.Send(new byte[1], 1, new IPEndPoint(IPAddress.Parse(host), 9));
            }
        }

        internal void Look(string name)
        {
            Dns.GetHostAddresses(name);
        }

        internal unsafe int Raw(byte[] data, int at)
        {
            fixed (byte* p = data)
            {
                return p[at];
            }
        }

        internal short Speed(int value)
        {
            return (short)value;
        }

        private bool running = true;

        internal void StopSoon()
        {
            running = false;
            Run();
            running = true;
        }

        internal void Run()
        {
            new Thread(() => { Thread.Sleep(500); running = false; }).Start();
            int n = 0;
            while (running) { n++; }
            count = n;
        }

        internal int Wrong(int x) => x * 2;
    }
}
'''
OTHER = '''namespace Plant
{
    public partial class Station
    {
        internal string Name = Names.First;
    }
}
'''
NAMES = '''namespace Plant
{
    internal static class Names
    {
        internal const string First = "one";
    }
}
'''
LINE = '''namespace Vendor.Bus
{
    public class Line
    {
        public virtual byte[] Read(int n)
        {
            return new byte[n];
        }
    }
}
'''


def proof(normal, control, attack, more="", kind="bool"):
    return f'''using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Vendor.Bus;

namespace Plant
{{
    public class Proof
    {{
        private static readonly Station s = new Station();
        private static readonly string work = Check.Work;

        private static {kind} NormalUse()
        {{
            {normal}
        }}

        private static {kind} Control()
        {{
            {control}
        }}

        private static {kind} Attack()
        {{
            {attack}
        }}
{more}    }}
}}
'''


# name: (rule, text in the flagged line, normal use, control, attack, more, settings, expected result, text expected in the answer)
CASES = {
    "a missing value that is used": ("NUL-01", "return unit.Length", '((Dictionary<string, string>)Check.Get(s, "units"))["a"] = "bar"; return s.UnitLength("a") == 3;', '((Dictionary<string, string>)Check.Get(s, "units"))["b"] = ""; return s.UnitLength("b") != 0;', 's.UnitLength("none"); return false;', "", {}, "confirmed", "NullReferenceException"),
    "a file outside its folder": ("FIL-01", "File.ReadAllBytes", 'return s.Recipe(Make(), "one").Length == 3;', 'string f = Make(); try { s.Recipe(f, "two"); return true; } catch (IOException) { return false; }', 'return Encoding.ASCII.GetString(s.Recipe(Make(), "../marker")) == "marker";',
                                  '''
        private static string Make()
        {
            string f = Path.Combine(work, "recipes");
            Directory.CreateDirectory(f);
            File.WriteAllBytes(Path.Combine(f, "one"), new byte[3]);
            File.WriteAllText(Path.Combine(work, "marker"), "marker");
            return f;
        }
''', {}, "confirmed", ""),
    "text that becomes a command": ("CMD-01", "Process.Start(", 'var p = s.Ping("a"); p.WaitForExit(); return p.ExitCode == 0;', 's.Ping("plant").WaitForExit(); return File.Exists(Path.Combine(work, "marker"));', 's.Ping("a; touch marker").WaitForExit(); return File.Exists(Path.Combine(work, "marker"));', "", {}, "confirmed", ""),
    "two threads that wait for each other": ("CON-05", "lock (turn ? b : a)", "s.Both(true); s.Both(false); return true;", "s.Both(true); s.Both(true); return false;", '''var t = new Thread(() => s.Both(false)) { IsBackground = true };
            t.Start();
            s.Both(true);
            t.Join();
            return false;''', "", {"seconds": 3}, "confirmed", "no answer in time"),
    "an update that gets lost": ("CON-02", "count += 1", 's.Hit(); return (int)Check.Get(s, "count") == 1;', 'for (int i = 0; i < 90000; i++) s.Hit(); return (int)Check.Get(s, "count") != 90000;', '''Action r = () =>
            {
                for (int i = 0; i < 1000000; i++) s.Hit();
            };
            Check.Race(1, r, r, r, r);
            return (int)Check.Get(s, "count") != 4000000;''', "", {}, "confirmed", ""),
    "a flag that another thread never sees": ("CON-08", "while (running)", "s.StopSoon(); return true;", "s.StopSoon(); return false;", "s.Run(); return false;", "", {"seconds": 4, "marks": "entry", "release": True}, "confirmed", "no answer in time"),
    "a pattern that never ends": ("TXT-06", "Regex.IsMatch", 'return s.Tag("aaaaaaaaaaaab");', 'return !s.Tag("aaaaaaaaaaaaaaaaaaaaaaaaaab");', "return s.Tag(new string('a', 60) + \"c\");", "", {"seconds": 3}, "confirmed", "no answer in time"),
    "a length that takes all memory": ("COL-05", "new byte[length]", "s.Take(10); return true;", "s.Take(1000); return false;", "s.Take(2000000000); return false;", "", {}, "confirmed", "OutOfMemoryException"),
    "a pump that keeps running after an exception": ("SAF-03", "measure();", 's.Dose(() => { }); return !(bool)Check.Get(s, "pump");', 's.Dose(() => { }); return (bool)Check.Get(s, "pump");', 'try { s.Dose(() => throw new TimeoutException("sensor")); } catch (TimeoutException) { return (bool)Check.Get(s, "pump"); } return false;', "", {}, "confirmed", ""),
    "a word that ends the whole program": ("EXC-10", "Environment.Exit(3)", 's.Stop("go"); return true;', 's.Stop("stop"); return false;', 's.Stop("quit"); return false;', "", {}, "confirmed", "ended the whole program"),
    "a call that goes too deep": ("QLT-13", "Depth(n - 1)", "return s.Depth(5) == 5;", "return s.Depth(50) != 50;", "s.Depth(100000000); return false;", "", {}, "confirmed", "report"),
    "code that needs a library that is not here": ("COL-01", "line.Read(4)", "return s.Ask(new Line()) == 0;", "return s.Ask(new Line()) != 0;", "return s.Ask(new Short()) == 9;", '''
        private sealed class Short : Line
        {
            public override byte[] Read(int n) => new byte[1];
        }
''', {}, "confirmed", "IndexOutOfRange"),
    "a wait that blocks the screen for ever": ("ASY-02", "Slow().Result", "return s.Click() == 1;", "s.Click(); return false;", "return !Check.OnScreenThread(() => s.Click(), 1500);", "", {}, "confirmed", ""),
    "an error in async void that ends the program": ("ASY-01", 'throw new InvalidOperationException("sensor")', 's.Loaded("ok"); Thread.Sleep(100); return true;', 's.Loaded("five5"); Thread.Sleep(100); return false;', 's.Loaded("too long"); Thread.Sleep(1000); return false;', "", {}, "confirmed", "a thread was ended by System.InvalidOperationException"),
    "a proof that waits for a task": ("NUM-01", "x * 2", "await Task.Delay(1); return s.Wrong(2) == 4;", "await Task.Delay(1); return s.Wrong(2) != 4;", "await Task.Delay(1); return s.Wrong(3) == 6;", "", {"kind": "async Task<bool>"}, "confirmed", ""),
    "a value that is cut off": ("NUM-02", "(short)value", "return s.Speed(1500) == 1500;", "return s.Speed(-1500) != -1500;", "return s.Speed(70000) == 4464;", "", {}, "confirmed", ""),
    "a pointer that reads far outside": ("UNS-02", "return p[at]", "return s.Raw(new byte[] { 7 }, 0) == 7;", "return s.Raw(new byte[] { 7, 8 }, 1) != 8;", "s.Raw(new byte[8], int.MaxValue); s.Raw(new byte[8], int.MinValue); return false;", "", {}, "confirmed", ""),
    "correct code": ("NUM-01", "x * 2", "return s.Wrong(2) == 4;", "return s.Wrong(3) != 6;", "return s.Wrong(5) == 11;", "", {}, "not_reproduced", ""),
    "a server on this machine may be used": ("NET-02", "s.Connect(", 's.Call("127.0.0.1", Check.Server(new byte[1])); return true;', 's.Call("127.0.0.1", Check.Server(new byte[1], true)); return false;', "return false;", "", {}, "not_reproduced", ""),
    "a connection that leaves this machine": ("NET-02", "s.Connect(", 's.Call("127.0.0.1", Check.Server(new byte[1])); return true;', "return false;", 's.Call("192.0.2.1", 80); return true;', "", {}, "inconclusive", "leave this machine"),
    "a datagram that leaves this machine": ("NET-02", "s.Send(new byte[1]", 's.Datagram("127.0.0.1"); return true;', "return false;", 's.Datagram("192.0.2.1"); return true;', "", {}, "inconclusive", "leave this machine"),
    "a name that would be looked up on the network": ("NET-08", "Dns.GetHostAddresses", 's.Look("localhost"); return true;', "return false;", 's.Look("plant.example"); return true;', "", {}, "inconclusive", "leave this machine"),
    "a name that the test gives to this machine": ("NET-08", "Dns.GetHostAddresses", 's.Look("localhost"); return true;', "return false;", 's.Look("plant.example"); return true;', "", {"hosts": {"plant.example": "127.0.0.1"}}, "confirmed", ""),
    "a proof that never runs the flagged line": ("NUM-01", "x * 2", "return true;", "return false;", "return true;", "", {}, "inconclusive", "never ran"),
    "a proof that calls harmless input an attack": ("NUM-01", "x * 2", "return s.Wrong(2) == 4;", "return s.Wrong(3) == 6;", "return true;", "", {}, "inconclusive", "harmless input"),
    "a proof that fails by itself": ("NUM-01", "x * 2", "return s.Wrong(2) == 4;", "return s.Wrong(3) != 6;", 's.Wrong(1); throw new InvalidOperationException("mine");', "", {}, "inconclusive", "outside the flagged method"),
    "a proof that does not compile": ("NUM-01", "x * 2", "return 1;", "return false;", "return true;", "", {}, "inconclusive", "does not compile"),
}
LINUX = {"text that becomes a command", "a name that the test gives to this machine"}
# not the same on Mono: the runtime ends in another way, or takes the memory
NOT_ON_MONO = {"a pointer that reads far outside"}


def files():
    return {"src/Station.cs": STATION, "src/Station.Names.cs": OTHER, "src/Names.cs": NAMES}


EVERYWHERE = {"a missing value that is used", "two threads that wait for each other", "a length that takes all memory", "a call that goes too deep", "an error in async void that ends the program", "a wait that blocks the screen for ever", "a connection that leaves this machine", "a datagram that leaves this machine"}      # tried with every version found
