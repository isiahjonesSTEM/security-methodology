# Scripts

Standard library only. None of them can approve or merge.

| Script | Does | Runs the target code |
|---|---|---|
| `intake.py` | Copies code from a folder, archive, git host or paste into a work copy | No |
| `surface.py` | Maps every library type, language feature and package the code uses, in source and in compiled files | No |
| `deps.py` | Finds packages in project files and in DLL files, their versions, support dates, known vulnerabilities and known sabotage | No |
| `interfaces.py` | Lists every way in and out, and the checks visible there | No |
| `scan.py` | Finds candidate defects, and reads results of other analyzers (`--sarif`) | No. `--analyze` compiles files with the C# compiler and the analyzers of your SDK, never with those of the project, and runs nothing |
| `assemblies.py` | Reads a DLL, EXE or NuGet file and says what is in it | No |
| `prove.py` | Compiles and runs proof tests on the .NET version you choose, and decides each result | Yes |
| `connect.py` | Shared causes, paths from outside input, fix order, next skills | No |
| `fix_pr.py` | Tests a fix before and after, then opens the pull request or writes a patch and decision form | Yes |

These parts are used by the scripts above:

| Part | Holds |
|---|---|
| `rules.py` | The list of checks: number, weakness, how to prove it, how to repair it. `--write` rebuilds two pages in `../references` |
| `csmodel.py` | Reads C# source from version 1 to 15: types, members, statements, patterns, queries, raw text, unsafe code and `#if` |
| `csapi.py` | What the scanner knows about libraries: what a method gives back, where outside data enters, and what makes it harmless |
| `flow.py` | Follows values through methods, fields, properties, constructors and collections, across files |
| `cslook.py` | Questions about one method: calls, types, what is around a line |
| `checks_flow.py` | Checks that depend on values: injection, overflow, null, sizes, paths |
| `checks_lang.py`, `checks_run.py` | Null, numbers, time, text, equality, collections, LINQ, classes and exceptions; async, threads, memory, files and quality |
| `checks_sec.py` | Cryptography, TLS, XML, secrets, web, logins, frameworks, network, reflection, native code, stored objects, remoting, Windows and logging |
| `checks_plant.py` | SCADA, protocols, control, functional safety, units, operator screens, controllers and small devices |
| `project.py` | Project files, packages, `web.config` and other settings, pages, XAML, manifests, start commands, containers and compiled files |
| `legacy.py`, `reports.py` | Old functions and libraries; results of the C# compiler, the .NET analyzers and other tools |
| `sdk.py` | Finds the SDKs, runtimes, reference packs and Mono of this computer. `DOTNET_ROOTS` names more folders |
| [`runner`](./runner) | Small C# programs around a proof |

Each step of a proof runs in its own process with a time and memory limit, an empty folder, and no tokens or options from your environment. On Linux it gets a network of its own without a way out, also for programs it starts. On other systems, connections and name lookups are watched from inside on .NET 5 and later, and a proof that uses anything else on the network is refused. The project's own tests are outside this guard. This is not a sandbox, so use a container for code you do not trust.
