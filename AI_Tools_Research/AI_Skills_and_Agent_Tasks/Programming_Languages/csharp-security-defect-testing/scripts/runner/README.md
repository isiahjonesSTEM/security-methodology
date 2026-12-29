# Runner

C# programs that `prove.py` compiles and uses. They are compiled anew for each run, with the compiler of your .NET SDK.

| File | Does |
|---|---|
| `ProofBuild.cs` | Compiles a proof together with the code under test, and puts a mark before each statement in a copy of the flagged file. The file itself is not changed. Needs the .NET SDK 6 or later |
| `ProofStart.cs` | Runs one step of a proof and says how it ended: result, exception, crash, no answer in time. Notes which lines ran, and ends the run when something would leave this machine. Also holds `Check`, the helpers for proofs. Works on .NET Core 2.1 and later, .NET Framework 4.5 and later, and Mono |
