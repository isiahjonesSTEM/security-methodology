# Runner

Java programs that `prove.py` compiles and uses. They work with Java 8 and later.

| File | Does |
|---|---|
| `ProofMain.java` | Runs one step of a proof and says how it ended: result, exception, deadlock, no answer in time |
| `ProofWatch.java` | Starts the virtual machine of the proof and watches it from outside. Notes which lines of the flagged file ran, also inside of inline functions, and ends the run when something would leave this machine |
| [`proof`](./proof) | Helpers for proofs: private members, races, open files, memory, time, and a test server on this machine |
