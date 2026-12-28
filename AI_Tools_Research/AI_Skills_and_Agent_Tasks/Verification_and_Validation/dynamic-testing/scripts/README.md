# Scripts

| File | Does |
|---|---|
| `dyn.py` | Keeps targets, features, cases, orders, results and points, runs the cases, finds what does not fit, and writes the report and the files for other skills |
| `links.py` | The connections. Each one reaches only the address that it was made for |

Standard library only, Python 3.9 or later. Serial ports work on Linux and macOS. It uses helpers of [`acceptance-testing`](../../acceptance-testing), and the record of [`quality-control`](../../../Quality_and_Improvement/quality-control) with its protected history. Run it with `--help`.

`run` is the only command that connects to a target. It refuses to start without a signed order, a tried stop, a tried separation and the right device. Only `push` writes to the POA&M.
