# Scripts

Standard library only. None of them can approve or merge.

| Script | Does | Runs the target code |
|---|---|---|
| `intake.py` | Copies code from a folder, archive, git host or paste into a work copy | No |
| `surface.py` | Maps every statement, function, object, control, Windows call and product the code uses | No |
| `interfaces.py` | Lists every way in and out, and the checks visible there | No |
| `scan.py` | Finds candidate defects in source, Office files, workbooks, projects and compiled programs, and reads results of other analyzers (`--sarif`) | No. `--analyze` compiles Visual Basic .NET files with the compiler of your SDK, and runs nothing |
| `prove.py` | Runs proof tests in the engine that fits the code, and decides each result. `export` writes the same proofs for Office and Visual Basic 6, and `read` takes the logs that come back | Yes, as a copy |
| `connect.py` | Shared causes, paths from outside input, fix order, next skills | No |
| `fix_pr.py` | Tests a fix before and after, then opens the pull request or writes a patch and decision form | Yes, as a copy |

These parts are used by the scripts above:

| Part | Holds |
|---|---|
| `rules.py` | The list of checks: number, weakness, how to prove it, how to repair it. `--write` rebuilds two pages in `../references` |
| `vbmodel.py` | Reads the source of every dialect: declarations, statements, expressions, forms, `#If`, queries, lambdas and XML |
| `vbfiles.py` | Finds the code in source files, forms, web pages, script files, Office files and HMI files, and prepares it for the reader |
| `office.py` | Opens Office files without Office: macros, sheets, formulas, names, links and connections |
| `binaries.py` | Reads compiled programs without starting them |
| `vbflow.py`, `vbapi.py` | Follow values through procedures and modules; what the scanner knows about functions, objects and where outside data enters |
| `look.py` | Questions about one procedure: calls, types, what is around a line |
| `checks_lang.py` | Values, numbers, time, text, arrays, errors, objects, events and files |
| `checks_sys.py` | Windows calls, commands, SQL, paths, network, web pages, scripts, secrets, logins, ciphers and logs |
| `checks_plant.py` | HMI and SCADA scripts, protocols, functional safety and operator screens |
| `checks_office.py`, `project.py` | Office macros; workbooks, Office containers, project and setup files, compiled programs |
| `checks_net.py`, `legacy.py`, `reports.py` | Visual Basic .NET; old parts and quality; results of the compiler and of other tools |
| `engines.py` | Prepares proofs for LibreOffice, the script host, Office and Visual Basic 6: marks, stand-ins, and what these engines do differently |
| `sdk.py` | Finds the .NET SDKs and runtimes of this computer. `DOTNET_ROOTS` names more folders |
| [`runner`](./runner) | Small programs around a proof |

Each step of a proof runs in its own process with a time limit, an empty folder, and no tokens or options from your environment. On Linux it gets a network of its own without a way out. `Shell`, `WScript.Shell`, `MsgBox`, `InputBox` and `SendKeys` are replaced and written down. A Windows call or an object that the proof does not answer for stops the proof. Files inside of the code under test are real, so a proof works in its empty folder. This is not a sandbox, so use a container for code you do not trust. The project's own tests are outside this guard.
