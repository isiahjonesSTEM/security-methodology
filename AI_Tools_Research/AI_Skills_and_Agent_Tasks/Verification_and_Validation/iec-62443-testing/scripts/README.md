# Scripts

| File | Does |
|---|---|
| `iec.py` | Keeps zones, systems, assets, targets, results, measures and claims, compares SL-T, SL-C and SL-A, and writes test sheets, the report and the files for other skills |

Standard library only, Python 3.9 or later. It uses the record of [`quality-control`](../../../Quality_and_Improvement/quality-control) and [`independent-verification`](../../independent-verification), with its protected history, and the crosswalk of [`weakness-prevention`](../../../Engineering_References/weakness-prevention). Run it with `--help`. It never connects to anything. Only `push` writes to the POA&M.
