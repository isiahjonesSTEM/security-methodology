# Runner

Small programs that `prove.py` puts around a proof.

| File | Does |
|---|---|
| `ProofOffice.bas` | For VBA and Visual Basic 6: marks lines, writes down what the code wanted to start or show, and starts one step. Works in LibreOffice, and in the editors of Office and Visual Basic 6 |
| `ProofScript.vbs` | The same for VBScript, with stand-ins for the objects of a classic ASP page |
| `ProofStart.cs` | For Visual Basic .NET: runs one step and says how it ended: result, exception, crash, no answer in time. Notes which lines ran, and ends the run when something would leave this machine. Holds `Check`, the helpers for proofs |
| `Names.cs` | Writes the public names of the runtime library of Visual Basic .NET, for `surface.py --self-check` |

The C# programs are compiled anew for each run, with the compiler of your .NET SDK.
