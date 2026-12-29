# Scripts

Standard library only. None of them can approve or merge.

| Script | Does | Runs the target code |
|---|---|---|
| `intake.py` | Copies code from a folder, archive, git host or paste into a work copy | No |
| `surface.py` | Maps every library class, language feature and framework the code uses | No |
| `deps.py` | Finds libraries in build files and in JAR files, their versions, support dates and known vulnerabilities | No |
| `interfaces.py` | Lists every way in and out, and the checks visible there | No |
| `scan.py` | Finds candidate defects, and reads results of other analyzers (`--sarif`) | No. `--analyze` compiles files, without annotation processors, and runs nothing |
| `prove.py` | Compiles and runs proof tests on the Java version you choose, and decides each result | Yes |
| `connect.py` | Shared causes, paths from outside input, fix order, next skills | No |
| `fix_pr.py` | Tests a fix before and after, then opens the pull request or writes a patch and decision form | Yes |

These parts are used by the scripts above:

| Part | Holds |
|---|---|
| `rules.py` | The list of checks: number, weakness, how to prove it, how to repair it. `--write` rebuilds two pages in `../references` |
| `jmodel.py` | Reads Java source of every version: classes, records, methods, lambdas, switch patterns and expressions |
| `japi.py` | What the scanner knows about libraries: what a method gives back, where outside data enters, and what makes it harmless |
| `flow.py` | Follows values through methods, fields, constructors, collections and builders, across files |
| `jlook.py` | Questions about one method: calls, types, what is around a line |
| `checks_flow.py` | Checks that depend on values: injection, overflow, null, sizes, keys |
| `checks_lang.py`, `checks_run.py` | Null, numbers, time, text, equality, collections, streams, classes and exceptions; threads, memory, files and quality |
| `checks_sec.py` | Cryptography, TLS, XML, secrets, web, logins, frameworks, network, reflection, native code, stored objects, RMI and logging |
| `plant.py`, `checks_plant.py` | Equipment, units and writes; SCADA, protocols, functional safety, gateways, Android and operator screens |
| `project.py`, `classes.py` | Builds, settings, start commands, containers and manifests; compiled classes, archives and signatures |
| `legacy.py`, `reports.py` | Old functions, versions and libraries; results of `javac` and other tools |
| [`runner`](./runner) | Small Java programs: the watcher around a proof, helpers for proofs, and the list of library classes |

Each step of a proof runs in its own virtual machine with a time and memory limit, an empty folder, and no tokens or options from your environment. Names are not looked up on the network, and a connection or datagram that would leave this machine ends the run. Programs that a proof starts are outside this guard, and so are the project's own tests. This is not a sandbox, so use a container for code you do not trust.
