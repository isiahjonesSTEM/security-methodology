# Assets

| File | Use |
|---|---|
| `conditions.json` | The library: 118 conditions that must never happen, with effect, cause, what prevents it, test, class, phase, design rules and sources |
| `elements-template.csv` | The elements of a unit. Names are invented |
| `own-conditions-template.csv` | What people say must never happen here |
| `example-tank.st` | A small program with mistakes, for the first try |
| `example-tank-corrected.st` | The same program, corrected. One question is left open in it |

To add a condition for everybody, add it to `conditions.json` with a test that can fail, run the evals, and propose a pull request. For one plant, use `add`.
