# Line project

Made-up files that start scripts, with deliberate defects. **Never install, build or run them.** Files that end with `.sample` get their real name only in the copy that the tests use, so that no service reads them as files of this catalog.

| Folder or file | Contents |
|---|---|
| `etc` | Timers of cron, a start script, and a rule for plugged-in sticks |
| `units` | Services of systemd |
| `image` | A Dockerfile and a compose file |
| `ci` | A build pipeline |
| `shells` | A C shell script, a script with line ends of Windows, and one that no shell can read |
| `Makefile.sample` | Recipes of make |

Findings about a whole file, and those in lines that cannot hold a label, are listed in [`../../run_evals.py`](../../run_evals.py).
