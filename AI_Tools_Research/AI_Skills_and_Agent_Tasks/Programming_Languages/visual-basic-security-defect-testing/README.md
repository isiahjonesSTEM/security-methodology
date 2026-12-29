# Visual Basic and VBA security defect testing

Finds, proves and fixes defects in Visual Basic 1 to 6, VBA, VBScript, Visual Basic .NET, and the Basic dialects of HMI and SCADA products. Operator screens, test benches, reports, recipes and many engineering workbooks run on this code, often for 20 years and without a second look. It rarely crashes loudly. One `On Error Resume Next` hides the failed line, and the program goes on with an old or empty value.

It tests your code wherever it lives: a folder, an archive, a repository on any host, code pasted into a chat, or macros and formulas inside of an Office file, which it reads without Office. Proofs run on a private copy. Tests on a real screen, server, controller, device or interface go to [`dynamic-testing`](../../Verification_and_Validation/dynamic-testing), in an approved place and under an order that people sign.

## What it covers

- **All dialects:** Visual Basic 1 to 6 with forms, classes and project files; VBA in Excel, Word, PowerPoint, Outlook, Visio and HMI products; VBScript in scheduled scripts, HMI screens, HTA and classic ASP; Visual Basic .NET on .NET Framework and .NET. 1,149 words, functions, objects, controls, Windows calls and product names, with the risk and what to test for each. A self-check compares the list with the reader and with the .NET on your computer.
- **Values and numbers:** undeclared names, `Nothing`, `Null`, `Empty`, Variants, `ByRef`, 16-bit Integers, rounding, `Val`, `Timer` at midnight, dates and decimal signs of another country.
- **Errors and objects:** hidden errors, handlers without an end, settings that stay changed, recordsets, files and started programs that nobody closes, events that start themselves.
- **Windows:** `Declare` on 32 and 64 bit, buffers, pointers, commands, registry, files, ActiveX parts.
- **Text that becomes an instruction:** commands, SQL, criteria, `Execute` and `Eval`, paths, formulas, LDAP, HTML.
- **Office files:** macros that start by themselves, hidden modules, stored code that differs from the source, Excel 4 macros, templates and links from other places, passwords, signatures, wrong workbook or sheet, last row.
- **Engineering workbooks:** errors in cells, broken rows of formulas, numbers typed over a formula, mixed units, sums that miss a row, hidden sheets, links, connections with a password, and workbooks that decide about safety limits.
- **HMI and SCADA scripts:** WinCC, iFIX, FactoryTalk View, CIMPLICITY, Citect, zenon and others: writes without a check, quality and age of values, records of who changed what, blocked scripts, lost connections, simulation modes.
- **Protocols and safety:** serial, Winsock, DDE, OPC Classic, Modbus and vendor controls; every write to a safety system, a bypass or a force; outputs that stay on after an error.
- **Web, secrets, logins and records:** classic ASP, Web Forms, TLS, broken ciphers, passwords in code, cells, settings and programs, checks that a user can go around, logs.
- **Legacy backlog:** VBScript, which Windows will switch off, Visual Basic 6 and its parts, DAO, RDO, CAPICOM, old controls, compiled programs without source, project and setup files.
- **401 checks made automatically,** with the closest inspection of Rubberduck, message of the Visual Basic compiler or rule of the .NET analyzers. Warnings of the compiler come on top for Visual Basic .NET, and results of other tools can be read in.

C# in the same solution, NuGet packages and .NET settings go to [`csharp-security-defect-testing`](../csharp-security-defect-testing).

## What you get

- Each finding with its own proof and exact fix. A proof is a small macro, script or module with normal use, a harmless control and an attack. It shows a wrong number, a hidden error, an endless loop, an early end and a skipped line. Commands are never started; they are written down. Your files are not changed.
- The same proof as modules for the editor of Office or Visual Basic 6, to repeat it on your test computer.
- A map of how findings connect, which share a cause, and how outside input reaches them.
- A fix order with reasons, and the next skill for deeper testing.
- One pull request per fix or shared cause, for a person to decide. Changes of macros inside of a workbook are shown line by line.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf) for step-by-step instructions. Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants). To try the tools yourself:

```
python3 scripts/intake.py YOUR_CODE --out work/code
python3 scripts/surface.py work/code
python3 scripts/scan.py work/code
python3 scripts/connect.py work/code --out work/results
```

They need Python 3.9 or later. Proofs also need one of these, and testing fixes needs git:

| Code | Proofs run in |
|---|---|
| VBA, Visual Basic 1 to 6 | LibreOffice, in its VBA mode |
| VBScript, classic ASP | The script host of Windows, or Wine on Linux |
| Visual Basic .NET | The .NET SDK, 6 or later |

## Measured results, version 1.0.0

- **Samples of this skill:** 425 planted defects in source, forms, pages, project and setup files, all found, with no false alarm, and 35 workbooks, Office files and programs with one mistake each. The samples were written together with the checks, so this shows that nothing broke. It does not show how much is found in your code.
- **Public code, reading:** 46 public projects in Visual Basic 6, VBA, VBScript and Visual Basic .NET, with 7,340 code parts and 36,226 procedures, in four minutes. 106 parts were read only partly. Most of these hold broken or unfinished code, or examples with gaps, and each one is named in the result.
- **Public code, how many findings are right:** 87 of 100 findings picked at random. An AI judged them by reading, and no person has checked that yet. Style and cleanup checks were left out of the pick. The wrong ones were mostly names that mean something else, and code that is safe for a reason elsewhere in the project. Errors seen in earlier picks were repaired first, and this pick was new.
- **Public code, how much is found:** little. In 154 small bug fixes from the history of 12 of these projects, about 32 repaired a general mistake that a rule could see. The scan named 3 of them on the version before the fix. The other fixes changed product logic, layout or texts, which no rule can know.
- **Proofs:** 56 cases in four engines, among them 15 that must be refused, because the proof is weak, leaves the computer, needs a part that is not there, or asks for something that this engine answers in another way than Microsoft. Visual Basic .NET ran on .NET Core 3.1 to .NET 11.
- **No independent test suite:** the public collection of test programs of NIST is in C, C++, Java, PHP and C#, and has none for Visual Basic.
- **Not run:** Microsoft Office, Visual Basic 6, the script host of Microsoft, .NET Framework, and every HMI product. The [`test_kit`](./test_kit) has a step for each.

## Limits

- The scanner finds candidates. It reads without compiling or starting anything, so it misses what Office, Windows or an HMI does by itself, and defects that need knowledge of the design. The agent's own reading and your reviewers are still needed.
- Everything was tested on Linux. **No proof ran in Microsoft Office, Visual Basic 6 or the script host of Microsoft.** LibreOffice and Wine calculate a few things in another way. For the checks where this matters, a proof without an effect is never counted as "not reproduced".
- Files that a designer writes again, such as `.Designer.vb`, are checked for secrets, connections and protocols only. QuickBASIC and QB64 files are named and not read, because they are another language.
- The checks for HMI and SCADA products were written from public documents and tried on made-up samples and a few public examples only.
- Safety and access checks go by names. They do not show that a safety function or a calculation in a workbook is right.
- Access databases, encrypted files and the project databases of HMI products cannot be read. Each file that was not read is named in the result.
- Pull requests open on GitHub only, tested against a stand-in. For other hosts, or no repository, it writes a patch and a decision form. Macros inside of an Office file are changed by a person in the editor.
- A clean result means nothing was found by these methods. It does not mean the code is free of defects.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer.

## Folder contents

| File or folder | Contents |
|---|---|
| `SKILL.md` | Steps for an AI agent |
| `User_Guide.pdf` | Steps for people |
| [`scripts`](./scripts) | The tools |
| [`references`](./references) | The language surface, all checks with proof and repair, standards |
| [`assets`](./assets) | Templates for proofs, fixes and exceptions |
| [`variants`](./variants) | Language, multimodal and machine learning models |
| [`evals`](./evals) | Tests of the skill, with samples |
| [`test_kit`](./test_kit) | Shows what works on your computer |
| `GAPS.md`, `gaps.json` | What is missing, and how to close it |
