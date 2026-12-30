# Scripts

Standard library only. None of them can approve or merge.

| Script | Does | Runs the target code |
|---|---|---|
| `intake.py` | Copies scripts from a folder, archive, package, git host or paste into a work copy | No |
| `surface.py` | Maps every word, command, program and starter the scripts use | No |
| `interfaces.py` | Lists every way in and out, who starts each script, and the checks visible there | No |
| `scan.py` | Finds candidate defects, and reads results of other analyzers (`--analyze`, `--sarif`) | No |
| `prove.py` | Runs proof tests in the program that fits the script, and decides each result | Yes, as a copy on a private computer |
| `connect.py` | Shared causes, paths from outside input, fix order, next skills | No |
| `fix_pr.py` | Tests a fix before and after, then opens the pull request or writes a patch and decision form | Yes, as a copy on a private computer |

These parts are used by the scripts above:

| Part | Holds |
|---|---|
| `rules.py` | The list of checks: number, weakness, how to prove it, how to repair it. `--write` rebuilds two pages in `../references` |
| `shmodel.py`, `psmodel.py`, `batmodel.py`, `tclmodel.py` | Read the grammar of the shells, PowerShell, batch files, and Tcl with Expect |
| `shfiles.py` | Finds scripts, also inside of cron files, units, tasks, images, builds, pipelines, playbooks, package files, sudoers, udev rules, SSH settings and other scripts |
| `look.py` | Questions about one command: its options, what stands before and behind it, whether somebody asks for its result, and where a value comes from |
| `checks_sh.py`, `checks_ps.py`, `checks_bat.py`, `checks_tcl.py` | The checks for each language |
| `checks_around.py` | Services, timers, images, builds, pipelines, rights around a script, and quality |
| `checks_plant.py` | Commands to a plant, functional safety, bypass and force |
| `reports.py` | Results of ShellCheck, PSScriptAnalyzer and other tools |
| `marks.py` | The copy of a script for a proof, with a mark in front of each statement |
| `engines.py` | Finds the shells, PowerShell, Wine, Tcl and Expect of this computer. `PROOF_PROGRAMS` names more, with `:` between them (`;` on Windows) |
| [`runner`](./runner) | One step of a proof on its private computer |
