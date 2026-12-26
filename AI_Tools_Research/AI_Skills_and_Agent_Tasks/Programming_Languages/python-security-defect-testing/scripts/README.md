# Scripts

Standard library only. Each has `--help`. None of them can approve or merge.

| Script | Does | Runs the target code |
|---|---|---|
| `intake.py` | Copies code from a folder, archive, notebook, git host or paste into a work copy | No |
| `surface.py` | Maps every module, builtin and hook the code uses | No |
| `scan.py` | Finds candidate defects | No |
| `checks_more.py` | Error handling, concurrency, network, web and AI checks, used by `scan.py` | No |
| `checks_safety.py` | Safety, access, quality and platform checks, used by `scan.py` | No |
| `legacy.py` | Finds old Python, old packages and old libraries inside packages | No, but `--interpreter` starts the chosen Python |
| `interfaces.py` | Lists every interface and checks its attributes | No |
| `deps.py` | Walks installed packages, their native code and known vulnerabilities | No, but starts the chosen Python to list packages |
| `tls_lab.py` | Local TLS servers with good and bad certificates | Yes |
| `prove.py` | Runs proof tests and decides each result | Yes |
| `connect.py` | Shared causes, paths from outside input, fix order, next skills | No |
| `fix_pr.py` | Tests a fix before and after, then opens the pull request or writes a patch and decision form | Yes |

Scripts that run target code remove tokens and proxies from its environment, use a temporary folder, and block Python connections that leave the machine during proofs. The project's own tests run without that network block. This is not a sandbox, so use a container for code you do not trust.
