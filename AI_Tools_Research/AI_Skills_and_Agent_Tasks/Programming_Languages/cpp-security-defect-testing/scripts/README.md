# Scripts

Standard library only. None of them can approve or merge.

| Script | Does | Runs the target code |
|---|---|---|
| `intake.py` | Copies code from a folder, archive, git host or paste into a work copy | No |
| `surface.py` | Maps every header, library name and language feature the code uses | No |
| `deps.py` | Finds package files and copied-in libraries, their versions, support dates and known vulnerabilities | No |
| `interfaces.py` | Lists every way in and out, and the checks visible there | No |
| `scan.py` | Finds candidate defects, and reads results of other analyzers (`--sarif`) and sanitizers (`--logs`) | No. `--analyze` compiles files to objects, but runs nothing |
| `prove.py` | Builds and runs proof tests with sanitizers and library checks, and decides each result | Yes |
| `connect.py` | Shared causes, paths from outside input, fix order, next skills | No |
| `fix_pr.py` | Tests a fix before and after, then opens the pull request or writes a patch and decision form | Yes |

These parts are used by the scripts above:

| Part | Holds |
|---|---|
| `rules.py` | The list of checks: number, weakness, how to prove it, how to repair it, and which C check became which C++ check. `--write` rebuilds two pages in `../references` |
| `cmodel.py` | Reads C++ source: tokens, `#if` branches, macros, classes, templates, functions, lambdas, calls and conditions |
| `view.py` | Questions about one function: types, uses of a variable, what can run after what |
| `flow.py` | Follows outside data between functions, constructors, members, containers and virtual calls, and finds interrupts, signals and threads |
| `origins.py` | Follows raw pointers to where they were made, to see who owns them and how they must be released |
| `sizes.py` | Works out sizes that are fixed in the source, through `new`, constants, classes and calls |
| `cpp_objects.py`, `cpp_types.py` | Ownership, lifetime, containers and lambdas; classes, casts, unions, templates and numbers |
| `cpp_work.py`, `cpp_control.py` | Exceptions, threads, streams, parsers, databases and network; safety, access, controllers and quality |
| `cpp_platforms.py` | Windows with COM, macOS, Qt, class libraries, firmware, drivers, GPUs and other languages |
| `cpp_project.py` | What shows only when files are compared: builds, modules, headers, versions and generated code |
| `checks_code.py`, `checks_system.py`, `checks_safety.py`, `checks_platforms.py` | The checks carried in from the C skill |
| `legacy.py` | Old functions, compilers, platforms and libraries |
| `builds.py`, `reports.py` | Build files, compiled files and the analyzers of g++ and clang++; results of other tools |

Scripts that run target code remove tokens and proxies from its environment, use a temporary folder, and stop connections that leave the machine during proofs. The project's own tests run without that network block. This is not a sandbox, so use a container for code you do not trust.
