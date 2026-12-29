# Samples

Small files used to measure `scan.py`. **They contain deliberate defects. Never build, run or copy them.** The passwords and keys are invented.

| File | Contents |
|---|---|
| `Values.bas`, `Times.bas` | Values, Variants and numbers; time, text, arrays and collections |
| `Errors.frm`, `Native.bas` | Errors, COM objects, files, events; Windows calls and commands |
| `Data.bas`, `Page.asp`, `Login.asp`, `Panel.hta` | SQL, files and network; classic ASP; a page with all rights |
| `Nightly.vbs`, `Secure.bas` | A scheduled script; secrets, logins, ciphers and logs |
| `Station.vbs`, `Panel.frm`, `Sheet.bas` | HMI scripts; protocols, safety and an operator screen; a workbook that writes to a plant |
| `Modern.vb`, `Screen.vb` | Visual Basic .NET: language, runtime, threads, web and a screen |
| `Office.bas`, `Old.frm`, `Node.cls`, `Quality.bas` | Office macros; old parts; objects that hold each other; quality |
| `Field.bas`, `Field.vb` | Mistakes and look-alikes of the kind found in public projects, written anew |
| `Clean.bas`, `CleanPanel.frm`, `Clean.vb`, `Clean.asp`, `Clean.vbs` | Correct code that looks similar and must not be reported |
| [`old_project`](./old_project) | A Visual Basic 6 project, a .NET project, a web folder and setup files |

Each defect line is labeled `EXPECT` with the check that must find it, or `EXPECT-NEXT` on the line before. To add a check, add at least one defect and one correct look-alike. Workbooks, Office files and compiled programs are made during the tests, so none are kept here.
