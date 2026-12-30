# Runner

What goes around a proof. `prove.py` uses these files; nobody else has to.

| File | Does |
|---|---|
| `ProofKit.go` | Goes into the copy of the package as a test file. It runs one step, gives it the helpers of `Proof`, and writes down what came back, a panic with its place, and which marked lines ran |
| `step.py` | Builds the private computer on Linux, looks for holes in it, starts the compiled test with its limits, and asks Go for the place of every goroutine when the time is over |

The private computer has its own files in memory, `/usr` to read only, a few devices, a network without any way out, and its own processes, names and users. `/work` is the folder of the step.

`ProofKit.go` has to compile with Go 1.6, so it uses only what was there then.
