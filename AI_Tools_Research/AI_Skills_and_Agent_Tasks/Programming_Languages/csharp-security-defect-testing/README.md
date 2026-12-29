# C# and .NET security defect testing

Finds, proves and fixes defects in C# and .NET code. Operator screens, SCADA and historian servers, OPC clients, engineering tools, Windows services and many web services are written in it, and some controllers run C# functions in their cycle. C# rarely crashes by a wild pointer, so its defects look different: a task that nobody waits for, a screen that freezes, a value that is missing or old, text that becomes a command, or stored data that runs code while it is read.

It tests your code wherever it lives: a folder, an archive, a NuGet package, a DLL without its source, a repository on any host, or code pasted into a chat. Proofs run on a private copy. Tests on a real panel, server, controller, device or interface go to [`dynamic-testing`](../../Verification_and_Validation/dynamic-testing), in an approved place and under an order that people sign.

## What it covers

- C# 1 to 15, and .NET Framework 1.0 to 4.8.1, .NET Core 1.0 to .NET 11, Mono, Silverlight, Compact Framework and small boards. 20,797 public types in 828 namespaces, with the risks and what to test for each namespace. A self-check compares the list with the .NET on your computer.
- **Behavior:** missing values, numbers, time and zones, text and culture, equality, collections, LINQ, classes, exceptions, async, tasks, threads, locks, timers, memory, files, handles and connections.
- **Unsafe and native code:** pointers, spans, `stackalloc`, `DllImport`, COM, the search path of DLLs, and loading code by name.
- **Input:** web requests, messages, network, pipes, serial, files, archives, stored objects such as `BinaryFormatter`, WCF, remoting, XML, JSON, commands, SQL, Entity Framework, LDAP and logs.
- **Access and secrets:** logins, sessions, rights, other people's rows, TLS, certificates, cryptography, and passwords in code, settings, logs and compiled files.
- **Web:** ASP.NET Core, MVC, Web API, Web Forms, Blazor, SignalR and gRPC, with `web.config`, `appsettings.json`, Razor pages and IIS.
- **Screens and Windows:** WinForms and WPF operator screens, double clicks, frozen and stale screens, services, registry, setup and updates.
- **Plant code:** TIA Openness, FactoryTalk Optix, System Platform, historians and OPC Classic; OPC UA, S7, Modbus, ADS, EtherNet/IP, MQTT, SNMP and BACnet libraries; quality, age, word order, answers, reconnects and records of who changed what.
- **Safety:** every write to a safety system, a bypass or a force; outputs that stay on after an exception or a lost connection; heartbeats, limits, units, simulation modes, and answers of an AI that reach the plant.
- **Controllers and small devices:** C# functions in PLCnext controllers, nanoFramework, Micro Framework and Compact Framework.
- **Packages, builds and compiled files:** NuGet versions with known weaknesses, packages with known sabotage, names that imitate a known package, package sources, project files, containers, and DLL, EXE and NuGet files without source.
- **Legacy backlog:** every version without support, Web Forms, WCF servers, remoting, Silverlight, code access security, old packages and old project formats.
- **468 checks made automatically,** with the closest rules of the .NET analyzers. Warnings of the C# compiler and of the analyzers in your SDK come on top when the code compiles, and results of other tools can be read in.

Visual Basic source goes to [`visual-basic-security-defect-testing`](../visual-basic-security-defect-testing). The settings, packages and compiled files of Visual Basic projects are read here.

## What you get

- Each finding with its own proof and exact fix. Proofs are small programs that run on the .NET version you choose, so that a deadlock, a frozen screen, a lost error, a full memory and a skipped line are seen. Your files are not changed.
- A map of how findings connect, which share a cause, and how outside input reaches them.
- A fix order with reasons, and the next skill for deeper testing.
- One pull request per fix or shared cause, for a person to decide.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf) for step-by-step instructions. Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants). To try the tools yourself:

```
python3 scripts/intake.py YOUR_CODE --out work/code
python3 scripts/surface.py work/code
python3 scripts/scan.py work/code
python3 scripts/connect.py work/code --out work/results
```

They need Python 3.9 or later. Proofs also need the .NET SDK, 6 or later, and testing fixes needs git.

## Measured results, version 1.0.0

**NIST Juliet C# 1.3**, an independent test suite that was not written for this skill. All 28,940 cases of 105 weakness types, read without compiling:

| Form of the case | Cases | Defect found | Corrected code also reported |
|---|---|---|---|
| Straight code | 896 | 79% | 3% |
| Inside conditions and loops | 13,339 | 79% | 4% |
| Spread over methods, classes and files | 14,705 | 78% | 3% |
| All | 28,940 | 78% | 3% |

A third of the missed cases, 2,030, begin with a random number, which this skill does not treat as input from outside. Without them, 84% are found. Others are left out on purpose, because they would flood a report, such as ordinary comments like TODO.

**Real security advisories.** The public list for NuGet packages names the change that fixed the defect for 558 advisories, and 227 of these are in C# files. The changed files were read alone, before and after the fix:

| Result | Advisories |
|---|---|
| The scanner reported something at the changed lines | 74 |
| It no longer did after the fix | 52 |
| It was the defect of the advisory, by our reading | about 17 |

This is the honest picture of any scanner: most real defects are broken rules of one product, such as who may see what or when a token ends, and no pattern knows them. That is why step 2 of the skill makes the agent read the code along a list, and why people review.

The checks were improved while looking at both results, so expect lower numbers on your code. Neither has much about screens, async, plants or protocols, so they say nothing about those checks. Run them yourself with `evals/measure.py` and `evals/measure_fixes.py`.

**Its own samples:** all 535 planted defects found and none of the correct look-alikes reported. These were written together with the checks, so they show that the checks work, not how much they find.

**Real projects:** in seven public projects, among them protocol libraries, a message client and a service framework, with 3,022 files, it reports between 20 and 825 candidates each. These are candidates to test, not confirmed defects.

## Limits

- The scanner finds candidates. It reads without compiling or starting anything, so it misses what a framework wires together at run time, and defects that need knowledge of the design. The agent's own reading and your reviewers are still needed.
- Everything was tested on Linux, with .NET Core 2.1 and 3.1, .NET 5 to 11, and Mono. **No proof ran on Windows or on .NET Framework itself,** and no window, Windows service, registry key or COM object was run. Such findings are marked `needs_windows`, and [`test_kit`](./test_kit) has a step for them.
- The checks for SCADA products, engineering interfaces, controllers and small boards were written from public documents, and tested on made-up samples and public libraries only. `GAPS.md` says how to close each of these.
- Safety and access checks go by names. They do not show that a safety function is right, and nothing here shows compliance with a coding rule or OWASP ASVS.
- Pull requests open on GitHub only, tested against a stand-in. For other hosts, or no repository, it writes a patch and a decision form.
- A clean result means nothing was found by these methods. It does not mean the code is free of defects.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The tools |
| [`references`](./references) | Language surface, checks, support dates and standards |
| [`variants`](./variants) | Versions for language, multimodal and machine learning models |
| [`assets`](./assets) | Templates to copy |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your services |
