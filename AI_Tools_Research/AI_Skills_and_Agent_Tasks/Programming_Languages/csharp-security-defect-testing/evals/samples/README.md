# Samples

Small files used to measure `scan.py`. **They contain deliberate defects. Never build, run or copy them.** The passwords and keys are invented.

| File | Contents |
|---|---|
| `Values.cs`, `Texts.cs`, `Classes.cs` | Null, numbers and time; text, equality, collections and LINQ; classes and exceptions |
| `Tasks.cs`, `Files.cs` | Async, threads and locks; files, archives, commands and memory |
| `Native.cs`, `Loading.cs`, `Data.cs` | Unsafe code, `DllImport` and reflection; stored objects, WCF, remoting, XML and messages; SQL, Entity Framework and other text that becomes an instruction |
| `Web.cs`, `Secure.cs` | Requests, sessions, rights and ASP.NET Core; network, TLS, cryptography, secrets and logs |
| `Plant.cs`, `Screens.cs` | SCADA, protocols, control and safety; WinForms screens and Windows services |
| `Device.cs`, `Cyclic.cs`, `Handheld.cs` | Small boards, C# inside a controller, and an old handheld |
| `OldParts.cs`, `Quality.cs` | Old functions and libraries; quality |
| `Clean.cs`, `CleanPlant.cs` | Correct code that looks similar and must not be reported. The first one compiles without warnings |
| [`old_project`](./old_project) | Old builds, settings, pages, package lists, start commands and a container |
| [`plain_project`](./plain_project) | A build with nothing to report |

Each defect line is labeled `EXPECT` with the check that must find it, or `EXPECT-NEXT` on the line before. To add a check, add at least one defect and one correct look-alike. Compiled files and packages are made during the tests, so none are kept here. Build files end with `.sample`, so that no service takes their old packages for ours. The tests use a copy with the real names.
