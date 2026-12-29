using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.MemoryMappedFiles;
using System.Net;
using System.Security.AccessControl;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;
using Sharp7;

namespace Plant.Samples;

// Planted defects: operator screens and Windows services.
public class PumpForm : Form
{
    private readonly S7Client plc = new();
    private readonly byte[] data = new byte[16];
    private readonly TextBox levelBox = new();
    private readonly Label statusLabel = new();
    private readonly TextBox passwordBox = new();
    private readonly WebBrowser browser = new();
    private Thread? worker;

    private void Refresh_Click(object sender, EventArgs e)
    {
        Thread.Sleep(2000);                                                    // EXPECT CS-GUI-01
    }

    private void Watch_Click(object sender, EventArgs e)
    {
        worker = new Thread(Watch) { IsBackground = true };
        worker.Start();
    }

    private void Watch()
    {
        try
        {
            levelBox.Text = "12";                                              // EXPECT CS-GUI-02
        }
        catch (InvalidOperationException ex)
        {
            Trace.WriteLine(ex.Message);
        }
    }

    private void Ask()
    {
        Task.Run(() => Invoke(() => Trace.WriteLine("asked"))).Wait();         // EXPECT CS-GUI-03 CS-ASY-02
    }

    private void ShowLevel()
    {
        try
        {
            levelBox.Text = plc.DBRead(1, 0, 2, data).ToString();              // EXPECT CS-GUI-04
        }
        catch (IOException ex)
        {
            Trace.WriteLine(ex.Message);
        }
    }

    private async void Start_Click(object sender, EventArgs e)
    {
        try
        {
            if (User.IsInRole("operator"))
            {
                LogAudit("start");
                await Task.Yield();
                int answer = plc.DBWrite(1, 0, 1, data);                       // EXPECT CS-GUI-01 CS-GUI-05 CS-GUI-07 CS-PRT-05
                Trace.WriteLine(answer);
            }
        }
        catch (IOException ex)
        {
            Trace.WriteLine(ex.Message);
        }
    }

    private static void LogAudit(string text) => Trace.WriteLine(text);

    private void Prepare()
    {
        passwordBox.UseSystemPasswordChar = false;                             // EXPECT CS-GUI-06
        browser.ObjectForScripting = this;                                     // EXPECT CS-GUI-09
    }

    private void Paint(bool running)
    {
        statusLabel.BackColor = running ? Color.Green : Color.Red;             // EXPECT CS-GUI-10
    }

    private void Rights()
    {
        stopButton.Visible = User.IsInRole("operator");                        // EXPECT CS-ACC-03
    }

    private readonly Button stopButton = new();

    private void StopButton_Click(object sender, EventArgs e)
    {
        Trace.WriteLine("stop");
    }
}

public static class Entry
{
    public static void Main()
    {
        Application.Run(new PumpForm());                                       // EXPECT CS-GUI-08
    }
}

public class PollService : ServiceBase
{
    private Thread? worker;

    protected override void OnStart(string[] args)
    {
        worker = new Thread(Work) { IsBackground = true };
        worker.Start();
        Thread.Sleep(60000);                                                   // EXPECT CS-WIN-07
    }

    private void Work()
    {
        try
        {
            Trace.WriteLine("work");
        }
        catch (IOException ex)
        {
            Trace.WriteLine(ex.Message);
        }
    }

    protected override void OnStop()                                           // EXPECT CS-WIN-08
    {
        Trace.WriteLine("stopped");
    }
}

public class Installer
{
    public void Create()
    {
        CreateService("poll", @"C:\Program Files\Plant\poll.exe");             // EXPECT CS-WIN-01
        var process = new ServiceProcessInstaller();
        process.Account = ServiceAccount.LocalSystem;                          // EXPECT CS-WIN-02
    }

    private static void CreateService(string name, string path) => Trace.WriteLine(name + path);

    public void Open(RegistryKey key)
    {
        var rights = key.GetAccessControl();
        rights.AddAccessRule(new RegistryAccessRule("Users", RegistryRights.FullControl, AccessControlType.Allow)); // EXPECT CS-WIN-03
        rights.SetAccessRule(new RegistryAccessRule("Everyone", RegistryRights.FullControl, AccessControlType.Allow)); // EXPECT CS-WIN-03
    }

    public void Update()
    {
        using var client = new WebClient();                                    // EXPECT CS-OLD-03
        client.DownloadFile("https://updates.example.com/setup.exe", "setup.exe");
        Process.Start(@".\setup.exe");                                         // EXPECT CS-WIN-04
    }

    public bool IsAdmin()
    {
        return (int?)Registry.CurrentUser.OpenSubKey("Plant")?.GetValue("IsAdmin") == 1; // EXPECT CS-WIN-06
    }

    public MemoryMappedFile Share()
    {
        return MemoryMappedFile.CreateOrOpen(@"Global\plant", 4096);           // EXPECT CS-WIN-09
    }
}
