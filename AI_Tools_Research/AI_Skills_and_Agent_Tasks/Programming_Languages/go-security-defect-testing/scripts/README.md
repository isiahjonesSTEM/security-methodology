# Scripts

Standard library only. None of them can approve or merge.

| Script | Does | Runs the target code |
|---|---|---|
| `intake.py` | Copies code from a folder, archive, git host or paste into a work copy | No |
| `surface.py` | Maps every package, language feature, setting and module the code uses | No |
| `deps.py` | Finds modules in `go.mod`, older lists, scripts and compiled programs, with support dates, known vulnerabilities and known sabotage | No |
| `interfaces.py` | Lists every way in and out, and the checks visible there | No |
| `scan.py` | Finds candidate defects, and reads results of other analyzers (`--sarif`) | No. `--analyze` starts go vet, staticcheck, gosec, errcheck and govulncheck, which compile the code and run nothing of it |
| `prove.py` | Compiles and runs proof tests with the Go version you choose, and decides each result | Yes, the function under test |
| `connect.py` | Shared causes, paths from outside input, fix order, next skills | No |
| `fix_pr.py` | Tests a fix before and after, then opens the pull request or writes a patch and decision form | Yes |

These parts are used by the scripts above:

| Part | Holds |
|---|---|
| `rules.py` | The list of checks: number, weakness, how to prove it, how to repair it. `--write` rebuilds two pages in `../references` |
| `gomodel.py` | Reads Go source from version 1.0 to 1.27: packages, types, functions, statements and generics |
| `gotypes.py` | Finds the type of every value, in the project and in the libraries it knows |
| `flow.py` | Follows values through functions, methods, structs, closures, goroutines and interfaces, across packages |
| `goapi.py` | What the scanner knows about libraries: where outside data enters, what makes it harmless, what writes to a controller |
| `golook.py` | Questions about one function: calls, what is around a line, is something done on every way out |
| `std.txt`, `libs.txt` | Names and types of the standard library with the version that brought them, and of common plant and web modules. No code of them |
| `checks_flow.py` | Checks that depend on values: injection, overflow, nil, sizes, paths |
| `checks_lang.py`, `checks_run.py` | Errors, panics, nil, numbers, text, time, slices, types and JSON; goroutines, channels, locks, context, files, unsafe code and C |
| `checks_sec.py`, `checks_plant.py` | Web, logins, network, TLS, cryptography, secrets and logs; SCADA, protocols, control, functional safety and TinyGo |
| `project.py`, `quality.py` | Modules, settings, Makefiles, pipelines, containers, services and compiled programs; quality, old functions and versions |
| `binaries.py` | Reads version, modules and build settings from a compiled Go program, without running it |
| `reports.py` | Results of go vet, staticcheck, gosec, errcheck, govulncheck and SARIF files |
| `gosdk.py` | Finds the Go versions of this computer. `GO_VERSIONS` names more folders, `GO_TOOLS` the folder of the analyzers |
| `gomarks.py` | Makes the copy of the flagged file that notes which lines ran |
| [`runner`](./runner) | The parts that go around a proof |

Each step of a proof runs in its own process with a limit for time, memory and open files, and without tokens or options from your environment. On Linux it runs on a private computer: the programs of this computer can only be read, and everything else is in memory and gone afterwards. The step looks for holes in this fence before it starts, and one hole stops it. The compiler itself runs outside of the fence. The project's own tests, which `fix_pr.py` starts when you give the command, are outside of it, too, so use a container for code you do not trust.
