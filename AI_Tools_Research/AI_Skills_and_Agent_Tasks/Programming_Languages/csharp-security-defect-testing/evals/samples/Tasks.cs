using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Data.Common;
using System.IO;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Plant.Samples;

// Planted defects: async code, threads, locks and things that must be closed.
public class Tasks
{
    private readonly HttpClient http = new();
    private readonly SemaphoreSlim gate = new(1);
    private bool started;

    public async void Fire(string url)                                         // EXPECT CS-ASY-01
    {
        await http.GetStringAsync(url);
    }

    public string Block(string url)
    {
        return http.GetStringAsync(url).Result;                                // EXPECT CS-ASY-02
    }

    public async Task Forget(string url)
    {
        http.GetStringAsync(url);                                              // EXPECT CS-ASY-03
        await Task.Yield();
    }

    public Task<string> Early(string path)
    {
        using (var reader = new StreamReader(path))
        {
            return reader.ReadToEndAsync();                                    // EXPECT CS-ASY-04
        }
    }

    public async Task<string> NoEnd(string url, CancellationToken token)
    {
        return await http.GetStringAsync(url);                                 // EXPECT CS-ASY-05
    }

    public void Each(List<string> urls)
    {
        urls.ForEach(async u => await http.GetStringAsync(u));                 // EXPECT CS-ASY-06
    }

    public async Task Slow()
    {
        Thread.Sleep(500);                                                     // EXPECT CS-ASY-07
        await Task.Yield();
    }

    public async Task Begin(string url)
    {
        if (!started)
        {
            await http.GetStringAsync(url);
            started = true;                                                    // EXPECT CS-ASY-08
        }
    }

    public async Task<int> Twice(ValueTask<int> value)
    {
        int a = await value;
        return a + await value;                                                // EXPECT CS-ASY-09
    }

    public async Task Lost(string url)
    {
        await Task.Factory.StartNew(async () => await http.GetStringAsync(url)); // EXPECT CS-ASY-10
    }

    public async Task Cancel(string url, CancellationToken token)
    {
        try
        {
            await http.GetStringAsync(url, token);
        }
        catch (Exception ex)                                                   // EXPECT CS-ASY-11
        {
            LogError(ex.Message);
        }
    }

    private static void LogError(string text) => Console.Error.WriteLine(text);

    public async Task Guard(string url)
    {
        await gate.WaitAsync();                                                // EXPECT CS-ASY-12
        await http.GetStringAsync(url);
        gate.Release();
    }
}

public class Shared
{
    private int count;
    private int turns;
    private readonly List<string> names = new();
    private readonly object left = new();
    private readonly object right = new();
    private object moving = new();
    private bool stop;
    private long energy;
    private static Shared? instance;
    [ThreadStatic]
    private static int depth = 5;                                              // EXPECT CS-CON-17
    private readonly ConcurrentDictionary<string, int> seen = new();

    public void Start()
    {
        new Thread(Work) { IsBackground = true }.Start();
        new Thread(Watch) { IsBackground = true }.Start();
    }

    private void Work()
    {
        try
        {
            count++;                                                           // EXPECT CS-CON-01
            names.Add("work");                                                 // EXPECT CS-COL-10
            energy = Environment.TickCount64;                                  // EXPECT CS-CON-16
        }
        catch (InvalidOperationException ex)
        {
            Console.WriteLine(ex.Message);
        }
    }

    public string Show()
    {
        return count + " " + names.Count + " " + energy + " " + depth;
    }

    public void TurnLocked()
    {
        lock (left)
        {
            turns++;
        }
    }

    public void TurnFree()
    {
        turns = 0;                                                             // EXPECT CS-CON-02
    }

    public void LeftRight()
    {
        lock (left)
        {
            lock (right)
            {
                turns++;
            }
        }
    }

    public void RightLeft()
    {
        lock (right)
        {
            lock (left)                                                        // EXPECT CS-CON-03
            {
                turns++;
            }
        }
    }

    public void OnThis()
    {
        lock (this)                                                            // EXPECT CS-CON-04
        {
            Console.WriteLine("locked");
        }
    }

    public void Replace()
    {
        lock (moving)                                                          // EXPECT CS-CON-05
        {
            moving = new object();
        }
    }

    public void Enter(Action work)
    {
        Monitor.Enter(left);                                                   // EXPECT CS-CON-06
        work();
        Monitor.Exit(left);
    }

    public void Hold()
    {
        lock (right)
        {
            Thread.Sleep(1000);                                                // EXPECT CS-CON-07
        }
    }

    private void Watch()
    {
        while (!stop)                                                          // EXPECT CS-CON-08
        {
        }
    }

    public void Stop() => stop = true;

    public static Shared Get()
    {
        if (instance == null)                                                  // EXPECT CS-CON-09
        {
            instance = new Shared();
        }
        return instance;
    }

    public void Kill(Thread t)
    {
        t.Abort();                                                             // EXPECT CS-CON-13
    }

    public void Serve(TcpListener server)
    {
        while (true)
        {
            var client = server.AcceptTcpClient();
            new Thread(() => Answer(client)).Start();                          // EXPECT CS-CON-14
        }
    }

    private static void Answer(TcpClient client)
    {
        try
        {
            client.Close();
        }
        catch (SocketException ex)
        {
            Console.WriteLine(ex.Message);
        }
    }

    public void Once(string tag)
    {
        if (!seen.ContainsKey(tag))                                            // EXPECT CS-CON-15
        {
            seen[tag] = 1;
        }
    }

    public void Wait(ManualResetEvent ready)
    {
        ready.WaitOne();                                                       // EXPECT CS-CON-18
    }
}

public class Clocks
{
    private Timer? poll;                                                       // EXPECT CS-RES-03
    private int value;

    public void Begin()
    {
        poll = new Timer(Poll, null, 0, 100);                                  // EXPECT CS-CON-10 CS-CON-12
    }

    private void Poll(object? state)
    {
        value = Ask();
        Console.WriteLine(value);
    }

    private static int Ask()
    {
        using var c = new TcpClient("localhost", 502);
        return c.Available;
    }

    public void Lost()
    {
        var once = new Timer(_ => Console.WriteLine("tick"), null, 0, 1000);   // EXPECT CS-CON-11
    }

    public void End() => poll?.Dispose();
}

public class Resources
{
    public string Open(string path)
    {
        var reader = new StreamReader(path);                                   // EXPECT CS-RES-01
        return reader.ReadToEnd();
    }

    public int Middle(string path)
    {
        var file = File.OpenRead(path);                                        // EXPECT CS-RES-02
        int first = file.ReadByte();
        file.Close();
        return first;
    }

    public async Task<string> Ask(string url)
    {
        using var client = new HttpClient();                                   // EXPECT CS-RES-04
        return await client.GetStringAsync(url);
    }

    public string Endless(TcpClient c)
    {
        using var reader = new StreamReader(c.GetStream());
        return reader.ReadToEnd();                                             // EXPECT CS-RES-05
    }

    public void Temp(byte[] data)
    {
        string name = Path.GetTempFileName();                                  // EXPECT CS-RES-06
        File.WriteAllBytes(name, data);
    }

    public void Attach()
    {
        AppDomain.CurrentDomain.ProcessExit += OnExit;                         // EXPECT CS-RES-07
    }

    private void OnExit(object? sender, EventArgs e) => Temp(Array.Empty<byte>());

    public int Pool(Stream s)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(1024);                     // EXPECT CS-RES-09
        int n = s.Read(buffer, 0, buffer.Length);
        return n;
    }

    public void Write(string path)
    {
        var writer = new StreamWriter(path);                                   // EXPECT CS-RES-10
        writer.WriteLine("done");
    }

    public void Book(DbConnection db)
    {
        var t = db.BeginTransaction();                                         // EXPECT CS-RES-11
        Console.WriteLine(t.IsolationLevel);
    }
}

public class Holder
{
    private readonly FileStream log = new("log.txt", FileMode.Append);         // EXPECT CS-RES-03

    public void Add(string text) => log.Write(Encoding.UTF8.GetBytes(text));
}

public class Finalized : IDisposable
{
    private readonly FileStream log = new("log.txt", FileMode.Append);

    ~Finalized()
    {
        log.Dispose();
    }

    public void Dispose()                                                      // EXPECT CS-RES-08
    {
        log.Dispose();
    }
}
