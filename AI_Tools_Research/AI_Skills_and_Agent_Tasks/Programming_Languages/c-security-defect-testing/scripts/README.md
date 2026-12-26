# Scripts

Standard library only. None of them can approve or merge.

| Script | Does | Runs the target code |
|---|---|---|
| `intake.py` | Copies code from a folder, archive, git host or paste into a work copy | No |
| `surface.py` | Maps every header, function and language feature the code uses | No |
| `deps.py` | Finds copied-in libraries, their versions, support dates and known vulnerabilities | No |
| `interfaces.py` | Lists every way in and out, and the checks visible there | No |
| `scan.py` | Finds candidate defects | No. `--analyze` compiles files to objects, but runs nothing |
| `prove.py` | Builds and runs proof tests with sanitizers, and decides each result | Yes |
| `connect.py` | Shared causes, paths from outside input, fix order, next skills | No |
| `fix_pr.py` | Tests a fix before and after, then opens the pull request or writes a patch and decision form | Yes |

These parts are used by the scripts above:

| Part | Holds |
|---|---|
| `rules.py` | The list of checks: number, weakness, how to prove it, how to repair it. `--write` rebuilds `../references/checks.md` |
| `cmodel.py` | Reads C source: tokens, `#if` branches, macros, functions, calls and conditions |
| `flow.py` | Follows outside data between functions and files, and finds interrupts, signals and threads |
| `sizes.py` | Works out sizes that are fixed in the source |
| `checks_code.py`, `checks_system.py` | The checks for memory, numbers and logic, and for files, network, secrets, devices and drivers |
| `checks_safety.py`, `checks_platforms.py` | The checks for safety, access and quality, and for Windows, macOS and embedded compilers |
| `legacy.py` | Old dialects, functions, compilers, platforms and libraries |
| `builds.py` | Build files, compiled files, and the gcc and clang analyzers |

Scripts that run target code remove tokens and proxies from its environment, use a temporary folder, and stop connections that leave the machine during proofs. The project's own tests run without that network block. This is not a sandbox, so use a container for code you do not trust.
