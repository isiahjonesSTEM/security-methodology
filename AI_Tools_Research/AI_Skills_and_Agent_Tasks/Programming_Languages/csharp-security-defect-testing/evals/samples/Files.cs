using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net.Sockets;
using System.Security.AccessControl;
using Microsoft.AspNetCore.Http;

namespace Plant.Samples;

// Planted defects: file paths, archives and programs that are started.
public class Files
{
    public string Read(TcpClient c)
    {
        string name = new StreamReader(c.GetStream()).ReadLine() ?? "";
        return File.ReadAllText("/data/" + name);                              // EXPECT CS-FIL-01
    }

    public void Unpack(string zip, string folder)
    {
        using var archive = ZipFile.OpenRead(zip);
        foreach (var entry in archive.Entries)
        {
            entry.ExtractToFile(folder + "/" + entry.FullName);                // EXPECT CS-FIL-02
        }
    }

    public void ImportArchive(string zip)
    {
        ZipFile.ExtractToDirectory(zip, "/data/import");                       // EXPECT CS-FIL-03
    }

    public string Join(TcpClient c)
    {
        string name = new StreamReader(c.GetStream()).ReadLine() ?? "";
        return Path.Combine("/data", name);                                    // EXPECT CS-FIL-04
    }

    public string Token(string tokenFile)
    {
        if (File.Exists(tokenFile))                                            // EXPECT CS-FIL-05
        {
            return File.ReadAllText(tokenFile);
        }
        return "";
    }

    public void Report(byte[] data)
    {
        string path = Path.Combine(Path.GetTempPath(), "report.csv");          // EXPECT CS-FIL-06
        using var file = File.Create(path);
        file.Write(data);
    }

    public void Open(DirectoryInfo folder)
    {
        var rights = folder.GetAccessControl();
        rights.AddAccessRule(new FileSystemAccessRule("Everyone", FileSystemRights.FullControl, AccessControlType.Allow)); // EXPECT CS-FIL-07
        folder.SetAccessControl(rights);
    }

    public string Weak(string name)
    {
        if (name.Contains(".."))                                               // EXPECT CS-FIL-08
        {
            return "";
        }
        return File.ReadAllText("/data/" + name);
    }

    public void Upload(IFormFile file)
    {
        string path = Path.Combine("/data/upload", file.FileName);             // EXPECT CS-FIL-09
        using var target = File.Create(path);                                  // EXPECT CS-FIL-01
        file.CopyTo(target);
    }

    public void SaveRecipe(string recipePath, string text)
    {
        File.WriteAllText(recipePath, text);                                   // EXPECT CS-FIL-10
    }

    public void Clear(TcpClient c)
    {
        string name = Path.GetFileName(new StreamReader(c.GetStream()).ReadLine() ?? "");
        Directory.Delete("/data/" + name, true);                               // EXPECT CS-FIL-11
    }
}

public class Commands
{
    public void Ping(TcpClient c)
    {
        string host = new StreamReader(c.GetStream()).ReadLine() ?? "";
        Process.Start("cmd.exe", "/c ping " + host);                           // EXPECT CS-CMD-01 CS-CMD-03
    }

    public void Convert(TcpClient c)
    {
        string file = new StreamReader(c.GetStream()).ReadLine() ?? "";
        Process.Start(@"C:\tools\convert.exe", file);                          // EXPECT CS-CMD-02
    }

    public void Any(TcpClient c)
    {
        string tool = new StreamReader(c.GetStream()).ReadLine() ?? "";
        Process.Start(tool);                                                   // EXPECT CS-CMD-04
    }

    public string Output()
    {
        using var p = new Process();
        p.StartInfo.FileName = "/usr/bin/df";
        p.StartInfo.RedirectStandardOutput = true;
        p.Start();
        p.WaitForExit();                                                       // EXPECT CS-CMD-05
        return p.StandardOutput.ReadToEnd();
    }

    public void Admin()
    {
        var info = new ProcessStartInfo(@"C:\tools\setup.exe");
        info.Verb = "runas";                                                   // EXPECT CS-CMD-06
        Process.Start(info);
    }

    public void Browse(string link)
    {
        Process.Start(new ProcessStartInfo { FileName = link, UseShellExecute = true }); // EXPECT CS-CMD-07
    }
}
