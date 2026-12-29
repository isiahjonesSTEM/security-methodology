# Runner

Java programs that the scripts compile and use. They work with Java 8 and later, except `ListTypes.java`, which needs Java 11.

| File | Does |
|---|---|
| `ProofMain.java` | Runs one step of a proof and says how it ended: result, exception, deadlock, no answer in time |
| `ProofWatch.java` | Starts the virtual machine of the proof and watches it from outside. Notes which lines of the flagged file ran, and ends the run when something would leave this machine |
| `proof/Check.java` | Helpers for proofs: private members, races, open files, memory, time, and a test server on this machine |
| `ListTypes.java` | Lists the public classes of the Java on this machine, for `surface.py --self-check` |
