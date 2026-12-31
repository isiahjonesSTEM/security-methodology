# Scripts

Standard library only. None of them can approve or merge.

| Script | Does | Runs the target code |
|---|---|---|
| `intake.py` | Copies code or a finished app from a folder, archive, git host or paste into a work copy | No |
| `surface.py` | Maps every package, language feature, compiler option and Android setting the code uses | No |
| `deps.py` | Finds libraries and plugins in Gradle and Maven files, version catalogs, lock files and finished apps, with support dates and known vulnerabilities | No |
| `interfaces.py` | Lists every way in and out, and the checks visible there | No |
| `scan.py` | Finds candidate defects, and reads results of other analyzers (`--sarif`) | No. `--analyze` starts the Kotlin compiler and detekt, which read the code and run nothing of it |
| `prove.py` | Compiles and runs proof tests with the Kotlin and Java versions you choose, and decides each result | Yes |
| `connect.py` | Shared causes, paths from outside input, fix order, next skills | No |
| `fix_pr.py` | Tests a fix before and after, then opens the pull request or writes a patch and decision form | Yes |

These parts are used by the scripts above:

| Part | Holds |
|---|---|
| `rules.py` | The list of checks: number, weakness, how to prove it, how to repair it. `--write` rebuilds two pages in `../references` |
| `ktmodel.py` | Reads Kotlin source from version 1.0 to 2.5, also scripts and early coroutines: classes, functions, lambdas, templates, `when` and generics |
| `kttypes.py` | Finds the type of every value and whether it can be null, in the project and in the libraries it knows |
| `flow.py` | Follows values through functions, classes, lambdas, scopes, flows and interfaces, across files |
| `ktapi.py` | What the scanner knows about libraries: where outside data enters, what makes it harmless, what writes to a controller |
| `ktlook.py` | Questions about one function: calls, what is around a line, is something done on every way out |
| `libs.txt` | Names and types of the standard library, Android and common libraries. No code of them |
| `checks_flow.py`, `sinks.py` | Checks that depend on values: null, sizes, numbers; text that becomes a path, command, query, page or address |
| `checks_lang.py`, `checks_run.py` | Null, errors, numbers, text, time, classes, collections and JSON; coroutines, flows, threads, locks and resources |
| `checks_app.py` | Android: screens, open parts, web views, storage, background work, Bluetooth, NFC and USB |
| `checks_sec.py`, `checks_plant.py` | Web, logins, SQL, network, TLS, cryptography, secrets, logs and native code; SCADA, protocols, control and functional safety |
| `project.py`, `quality.py` | Manifests, resources, builds, settings, containers and pipelines; quality, old functions and versions |
| `binaries.py`, `classes.py` | Reads finished apps and libraries (APK, AAB, AAR, JAR, DEX, native libraries) and compiled classes, without running them |
| `reports.py` | Results of the Kotlin compiler, detekt, Android lint, and SARIF files |
| `ktsdk.py` | Finds the Kotlin compilers and Java versions of this computer. `KOTLIN_VERSIONS` names more folders, `KOTLIN_TOOLS` the folder of detekt |
| [`runner`](./runner) | Small Java programs: the watcher around a proof, and helpers for proofs |

Each step of a proof runs in its own virtual machine with a time and memory limit, an empty folder, and no tokens or options from your environment. Names are not looked up on the network, and a connection or datagram that would leave this machine ends the run. Programs that a proof starts are outside this guard, and so are the project's own tests. This is not a sandbox, so use a container for code you do not trust.
