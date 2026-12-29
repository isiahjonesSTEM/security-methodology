// Starts one step of a proof in its own process, notes which lines ran, and ends the run when something would leave this machine.
// Compiled by prove.py for the .NET version under test: .NET Core 2.1 and later, .NET Framework 4.5 and later, and Mono.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;

/// <summary>The marks in the copy of the flagged file call this class.</summary>
public static class ProofMark
{
    internal const int Threads = 512;
    private static readonly MemoryMappedViewAccessor Room = Open();
    private static int threads;
    [ThreadStatic]
    private static int mine;

    private static MemoryMappedViewAccessor Open()
    {
        string name = Environment.GetEnvironmentVariable("PROOF_MARKS");
        if (string.IsNullOrEmpty(name))
        {
            return null;
        }
        long size = new FileInfo(name).Length;
        return MemoryMappedFile.CreateFromFile(name, FileMode.Open, null, size).CreateViewAccessor();
    }

    /// <summary>File: one byte for each line, and in front of it the last line of all threads and of each thread.</summary>
    public static void At(int line)
    {
        if (Room == null)
        {
            return;
        }
        if (mine == 0)
        {
            mine = Math.Min(Interlocked.Increment(ref threads), Threads - 1);
        }
        Room.Write(4 * (Threads + 1) + line, (byte)1);
        Room.Write(0, line);
        Room.Write(4 * mine, line);
    }

    public static T At<T>(int line, T value)
    {
        At(line);
        return value;
    }

    /// <summary>The lines where the threads were last.</summary>
    internal static IEnumerable<int> Last()
    {
        for (int i = 0; Room != null && i < Threads; i++)
        {
            int n = Room.ReadInt32(4 * i);
            if (n > 0)
            {
                yield return n;
            }
        }
    }
}

public static class ProofStart
{
    private static volatile bool done;
    private static readonly object Talk = new object();

    private static void Say(string text)
    {
        lock (Talk)
        {
            Console.Error.WriteLine(text);
            Console.Error.Flush();
        }
    }

    private static void Frames(Exception e)
    {
        for (; e != null; e = e.InnerException)
        {
            foreach (StackFrame f in new StackTrace(e, true).GetFrames() ?? new StackFrame[0])
            {
                MethodBase m = f.GetMethod();
                if (f.GetFileLineNumber() > 0)
                {
                    Say("PROOF-AT " + Path.GetFileName(f.GetFileName() ?? "?") + " " + (m == null || m.DeclaringType == null ? "?" : m.DeclaringType.FullName) + " " + f.GetFileLineNumber());
                }
            }
        }
    }

    private static string Name(Exception e)
    {
        return e.GetType().FullName + ": " + (e.Message ?? "").Replace("\r", " ").Replace("\n", " ");
    }

    /// <summary>Arguments: assembly, class of the proof, step, seconds, names that stay on this machine.</summary>
    public static int Main(string[] args)
    {
        string folder = Path.GetDirectoryName(Path.GetFullPath(args[0]));
        string[] more = (Environment.GetEnvironmentVariable("PROOF_LIBS") ?? "").Split(new[] { Path.PathSeparator }, StringSplitOptions.RemoveEmptyEntries);
        AppDomain.CurrentDomain.AssemblyResolve += (s, e) =>
        {
            string file = new AssemblyName(e.Name).Name + ".dll";
            string found = new[] { Path.Combine(folder, file) }.Concat(more.Where(x => string.Equals(Path.GetFileName(x), file, StringComparison.OrdinalIgnoreCase))).FirstOrDefault(File.Exists);
            return found == null ? null : Assembly.LoadFrom(found);
        };
        AppDomain.CurrentDomain.UnhandledException += (s, e) =>
        {
            Exception x = e.ExceptionObject as Exception;
            Say("PROOF: a thread was ended by " + (x == null ? "an unknown error" : Name(x)));
            Frames(x);
            done = true;
            Environment.Exit(7);
        };
        AppDomain.CurrentDomain.ProcessExit += (s, e) =>
        {
            if (!done)
            {
                Say("PROOF: the code ended the whole program");
            }
        };
        string[] names = args.Skip(4).ToArray();
        ProofGuard.Start(names);
        Type type = Assembly.LoadFrom(Path.GetFullPath(args[0])).GetType(args[1], true);
        MethodInfo step = type.GetMethod(args[2], BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic);
        if (step == null)
        {
            Say("PROOF: NOT STARTED, " + args[1] + " has no static method " + args[2]);
            done = true;
            return 8;
        }
        Say("PROOF: started");
        Thread run = new Thread(() =>
        {
            try
            {
                object got = step.Invoke(null, null);
                Task task = got as Task;
                if (task != null)
                {
                    task.GetAwaiter().GetResult();
                    got = task.GetType().GetProperty("Result").GetValue(task, null);
                }
                Say("PROOF: returned " + (got is bool ? (bool)got ? "true" : "false" : "no answer"));
            }
            catch (Exception e)
            {
                Exception x = e is TargetInvocationException && e.InnerException != null ? e.InnerException : e;
                Say("PROOF: ended by " + Name(x));
                Frames(x);
            }
        });
        run.IsBackground = true;
        run.Start();
        if (!run.Join(int.Parse(args[3]) * 1000))
        {
            foreach (int n in ProofMark.Last().Distinct())
            {
                Say("PROOF-LAST " + n);
            }
            Say("PROOF: no answer in time");
        }
        done = true;
        Environment.Exit(0);
        return 0;
    }
}

/// <summary>Watches connections and name lookups from inside. On Linux the process also has a network of its own, without a way out.</summary>
internal static class ProofGuard
{
#if NET5_0_OR_GREATER
    private static Listener listener;

    internal static void Start(string[] names)
    {
        Listener.Names = names;
        listener = new Listener();
    }

    private sealed class Listener : System.Diagnostics.Tracing.EventListener
    {
        internal static string[] Names = new string[0];

        protected override void OnEventSourceCreated(System.Diagnostics.Tracing.EventSource source)
        {
            if (source.Name == "System.Net.Sockets" || source.Name == "System.Net.NameResolution")
            {
                EnableEvents(source, System.Diagnostics.Tracing.EventLevel.Informational);
            }
        }

        protected override void OnEventWritten(System.Diagnostics.Tracing.EventWrittenEventArgs e)
        {
            if (e.Payload == null || e.Payload.Count == 0)
            {
                return;
            }
            string to = Convert.ToString(e.Payload[0], System.Globalization.CultureInfo.InvariantCulture);
            if (e.EventName == "ConnectStart" && !Near(to))
            {
                Leave("a connection to " + Readable(to));
            }
            else if (e.EventName == "ResolutionStart" && !Names.Contains(to, StringComparer.OrdinalIgnoreCase) && !IPAddress.TryParse(to, out _) && to.Length > 0 && !string.Equals(to, Environment.MachineName, StringComparison.OrdinalIgnoreCase))
            {
                Leave("a lookup of the name " + to);
            }
        }

        // InterNetwork:16:{0,80,127,0,0,1,0,...}  or  InterNetworkV6:28:{0,80,0,0,0,0,then 16 bytes,...}
        private static byte[] Bytes(string text)
        {
            int i = text.IndexOf('{');
            return i < 0 ? new byte[0] : text.Substring(i + 1).TrimEnd('}').Split(',').Select(byte.Parse).ToArray();
        }

        private static IPAddress Address(string text)
        {
            byte[] b = Bytes(text);
            return text.StartsWith("InterNetworkV6", StringComparison.Ordinal) && b.Length >= 22 ? new IPAddress(b.Skip(6).Take(16).ToArray()) : text.StartsWith("InterNetwork", StringComparison.Ordinal) && b.Length >= 6 ? new IPAddress(b.Skip(2).Take(4).ToArray()) : null;
        }

        private static bool Near(string text)
        {
            IPAddress a = Address(text);
            return a == null || IPAddress.IsLoopback(a) || a.IsIPv4MappedToIPv6 && IPAddress.IsLoopback(a.MapToIPv4()) || a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any);
        }

        private static string Readable(string text)
        {
            byte[] b = Bytes(text);
            return b.Length > 1 ? Address(text) + " port " + (b[0] * 256 + b[1]) : text;
        }
    }
#else
    internal static void Start(string[] names)
    {
        _ = names;
    }
#endif

    internal static void Leave(string what)
    {
        Console.Error.WriteLine("PROOF-LEFT " + what);
        Console.Error.Flush();
        Process.GetCurrentProcess().Kill();
    }
}

/// <summary>Helpers for proofs. Everything stays on this machine and in the folder of the step.</summary>
public static class Check
{
    /// <summary>The empty folder of this step.</summary>
    public static string Work
    {
        get { return Environment.GetEnvironmentVariable("PROOF_WORK"); }
    }

    /// <summary>Runs all jobs at the same moment, many times, to show a race. Returns the first failure, or null.</summary>
    public static Exception Race(int rounds, params Action[] jobs)
    {
        Exception first = null;
        for (int n = 0; n < rounds && first == null; n++)
        {
            using (Barrier go = new Barrier(jobs.Length))
            {
                Thread[] all = jobs.Select(job => new Thread(() =>
                {
                    try
                    {
                        go.SignalAndWait();
                        job();
                    }
                    catch (Exception e)
                    {
                        Interlocked.CompareExchange(ref first, e, null);
                    }
                })).ToArray();
                foreach (Thread t in all)
                {
                    t.Start();
                }
                foreach (Thread t in all)
                {
                    t.Join();
                }
            }
        }
        return first;
    }

    /// <summary>Files and connections this process holds open, or -1 where the system does not tell.</summary>
    public static int OpenFiles()
    {
        return Directory.Exists("/proc/self/fd") ? Directory.GetFiles("/proc/self/fd").Length : Process.GetCurrentProcess().HandleCount;
    }

    /// <summary>Bytes of memory still held after a cleanup.</summary>
    public static long HeldMemory()
    {
        for (int i = 0; i < 3; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }
        return GC.GetTotalMemory(true);
    }

    /// <summary>Milliseconds a job takes.</summary>
    public static long Millis(Action job)
    {
        Stopwatch w = Stopwatch.StartNew();
        job();
        return w.ElapsedMilliseconds;
    }

    /// <summary>A server on this machine that sends one answer to each connection. Returns the port. silent = accepts and never answers.</summary>
    public static int Server(byte[] answer, bool silent = false)
    {
        TcpListener s = new TcpListener(IPAddress.Loopback, 0);
        s.Start();
        Thread t = new Thread(() =>
        {
            List<TcpClient> open = new List<TcpClient>();
            while (true)
            {
                TcpClient c = s.AcceptTcpClient();
                open.Add(c);
                if (!silent)
                {
                    c.GetStream().Write(answer, 0, answer.Length);
                    c.Client.Shutdown(SocketShutdown.Send);
                }
            }
        });
        t.IsBackground = true;
        t.Start();
        return ((IPEndPoint)s.LocalEndpoint).Port;
    }

    /// <summary>Runs a job the way a screen does: everything after an await comes back to this one thread. True when it ended in time.</summary>
    public static bool OnScreenThread(Action job, int milliseconds)
    {
        Exception wrong = null;
        Thread t = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new Pump());
            try
            {
                job();
            }
            catch (Exception e)
            {
                wrong = e;
            }
        });
        t.IsBackground = true;
        t.Start();
        bool ended = t.Join(milliseconds);
        if (wrong != null)
        {
            ExceptionDispatchInfo.Capture(wrong).Throw();
        }
        return ended;
    }

    private sealed class Pump : SynchronizationContext
    {
        public override void Post(SendOrPostCallback d, object state)
        {
            // the thread is busy with the job, so nobody takes this work: what a screen does during a click
        }
    }

    /// <summary>Reads or writes a private field or property. The object can be a type for a static one.</summary>
    public static object Get(object of, string name)
    {
        FieldInfo f = Member(of, t => t.GetField(name, All));
        if (f != null)
        {
            return f.GetValue(of is Type ? null : of);
        }
        PropertyInfo p = Member(of, t => t.GetProperty(name, All));
        if (p == null)
        {
            throw new MissingMemberException(name);
        }
        return p.GetValue(of is Type ? null : of, null);
    }

    public static void Set(object of, string name, object value)
    {
        FieldInfo f = Member(of, t => t.GetField(name, All)) ?? Member(of, t => t.GetField("<" + name + ">k__BackingField", All));
        if (f == null)
        {
            throw new MissingFieldException(name);
        }
        f.SetValue(of is Type ? null : of, value);
    }

    private const BindingFlags All = BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;

    private static T Member<T>(object of, Func<Type, T> look)
        where T : MemberInfo
    {
        for (Type t = of as Type ?? of.GetType(); t != null; t = t.BaseType)
        {
            T m = look(t);
            if (m != null)
            {
                return m;
            }
        }
        return null;
    }

    /// <summary>Calls a private method, or a constructor with the name "new". Exceptions of the code pass through as they are.</summary>
    public static object Call(object of, string name, params object[] args)
    {
        try
        {
            if (name == "new")
            {
                return Activator.CreateInstance((Type)of, All & ~BindingFlags.DeclaredOnly & ~BindingFlags.Static, null, args, null);
            }
            for (Type t = of as Type ?? of.GetType(); t != null; t = t.BaseType)
            {
                foreach (MethodInfo m in t.GetMethods(All).Where(m => m.Name == name && m.GetParameters().Length == args.Length))
                {
                    if (m.GetParameters().Zip(args, (p, a) => a == null ? !p.ParameterType.IsValueType : p.ParameterType.IsInstanceOfType(a) || p.ParameterType.IsByRef).All(x => x))
                    {
                        return m.Invoke(m.IsStatic ? null : of, args);
                    }
                }
            }
        }
        catch (TargetInvocationException e)
        {
            ExceptionDispatchInfo.Capture(e.InnerException ?? e).Throw();
        }
        throw new MissingMethodException(name);
    }

    /// <summary>Everything a stream gives, up to a limit.</summary>
    public static byte[] Read(Stream from, int limit)
    {
        byte[] all = new byte[limit];
        int n = 0;
        int k;
        while (n < limit && (k = from.Read(all, n, limit - n)) > 0)
        {
            n += k;
        }
        Array.Resize(ref all, n);
        return all;
    }
}
