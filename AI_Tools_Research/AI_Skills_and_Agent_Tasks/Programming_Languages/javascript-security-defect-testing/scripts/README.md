# Scripts

Standard library only. None of them can approve or merge.

| Script | Does | Runs the target code |
|---|---|---|
| `intake.py` | Copies code from a folder, archive, git host or paste into a work copy | No |
| `surface.py` | Maps every module, object, language feature, package and Node-RED node the code uses | No |
| `deps.py` | Finds packages in the files of npm, Yarn, pnpm, Bun, Deno and Bower, in pages and copied files, with their versions, support dates and known vulnerabilities | No |
| `interfaces.py` | Lists every way in and out, and the checks visible there | No |
| `scan.py` | Finds candidate defects, and reads results of other analyzers (`--sarif`) | No. `--analyze` starts the TypeScript compiler of this machine, which only checks |
| `prove.py` | Runs proof tests on the version of Node.js you choose, and decides each result | Yes, on a private copy |
| `connect.py` | Shared causes, paths from outside input, fix order, next skills | No |
| `fix_pr.py` | Tests a fix before and after, then opens the pull request or writes a patch and decision form | Yes |

These parts are used by the scripts above:

| Part | Holds |
|---|---|
| `rules.py` | The list of checks: number, weakness, how to prove it, how to repair it. `--write` rebuilds two pages in `../references` |
| `jsmodel.py` | Reads JavaScript of every edition, TypeScript and JSX |
| `jslook.py` | Questions about one file: which name means what, what is exported, which package a call belongs to |
| `flow.py` | Follows values through functions, classes, objects, callbacks, promises and modules, across files, and knows where outside data enters and what makes it harmless |
| `patterns.py` | Finds regular expressions that can take minutes |
| `checks_flow.py`, `checks_proto.py`, `checks_more.py` | Checks that depend on values: injection, missing values, numbers, names from outside, prototype pollution |
| `checks_lang.py`, `checks_run.py` | Comparison, arrays, objects, classes, text and types; promises, events, errors, memory and quality |
| `checks_sec.py`, `checks_app.py` | Pages, logins, rights, frameworks, TLS, cryptography, secrets and logs; Electron, extensions, apps, cloud functions, tool servers and native modules |
| `checks_plant.py` | Node-RED, web HMI pages, protocols, equipment, functional safety and small engines |
| `project.py` | Packages, lock files, builds, bundles, pages, settings, start commands, containers, build servers and manifests |
| `legacy.py`, `reports.py` | Old functions, versions and libraries; results of the TypeScript compiler and other tools |
| `marks.py` | Makes the private copy note which statements ran, without moving a line |
| [`runner`](./runner) | Small programs that Node.js runs: one step of a proof, stand-ins, a small page, and the list of names |

Each step of a proof runs in its own Node.js with a time and memory limit, an empty folder, and no tokens or options from your environment. Names are not looked up on the network, and a connection or datagram that would leave this machine ends the run. On Linux the network is also closed by the system. Programs that a proof starts, native modules and the project's own tests are outside the first guard. This is not a sandbox, so use a container for code you do not trust.
