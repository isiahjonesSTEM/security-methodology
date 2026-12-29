# Gaps in visual-basic-security-defect-testing

What this skill does not do yet, or was never tried on.

**16 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [VB-GAP-01](#vb-gap-01) | Microsoft Office | Not tested | A test computer with Office | `office` |
| [VB-GAP-02](#vb-gap-02) | Visual Basic 1 to 6 | Not tested | A test computer with Visual Basic 6 | `vb6` |
| [VB-GAP-03](#vb-gap-03) | VBScript of Microsoft | Not tested | A Windows test computer with VBScript | `windows-script` |
| [VB-GAP-04](#vb-gap-04) | HMI and SCADA products | Not tested | A license and a test system | `hmi` |
| [VB-GAP-05](#vb-gap-05) | Files that need the product to open them | Partly covered | The product | `access` |
| [VB-GAP-06](#vb-gap-06) | Workbooks as engineering tools | Partly covered | An engineer who knows the basis | None |
| [VB-GAP-07](#vb-gap-07) | Functional safety | Partly covered | A functional safety person | None |
| [VB-GAP-08](#vb-gap-08) | Rights of each user | Partly covered | The rules of your design | None |
| [VB-GAP-09](#vb-gap-09) | Defects the scanner misses | Partly covered | Code with known defects | `product` |
| [VB-GAP-10](#vb-gap-10) | Behavior on the real target | Not covered | A test system and a person who approves | None |
| [VB-GAP-11](#vb-gap-11) | Interfaces under real traffic | Not covered | An isolated place and an approval | None |
| [VB-GAP-12](#vb-gap-12) | Old and other .NET | Partly covered | A Windows test computer | `net` |
| [VB-GAP-13](#vb-gap-13) | PowerShell, batch files and other scripts around it | Not covered | The skill for the language | None |
| [VB-GAP-14](#vb-gap-14) | Coding rules and test coverage | Partly covered | Your tool and its results | None |
| [VB-GAP-15](#vb-gap-15) | Other AI models | Not tested | Access to the model | `model` |
| [VB-GAP-16](#vb-gap-16) | Real pull requests | Not tested | A private test repository | `github` |

## VB-GAP-01

**Microsoft Office.** Built, but never run in this setting.

- **What is missing:** No proof ran in Microsoft Office. Proofs of VBA run in LibreOffice 24.2 in its VBA mode. It does not overflow in the middle of a calculation with Integer, rounds halves up in hidden conversions, takes almost equal decimal numbers as equal, gives other error numbers in a few cases, and turns text that is no number into 0 without an error.
- **Why it is not in the skill:** Office runs on Windows and Mac only and needs a license.
- **Why it matters:** A defect in a calculation can look harmless here and stop a macro in Excel. For these checks the prover never says "not reproduced"; it says that the answer has to come from Office.
- **What to add:** Results of the exported proofs in the version of Office you use, 32 and 64 bit.
- **How:**
  1. Run the step `office` of the kit. It writes four proofs as modules that you import into an empty workbook on a test computer.
  2. For your own findings, run `prove.py export`, then the three macros, then `prove.py read`.
  3. Add each new difference to `DIFFERENT` in `engines.py`, with one case in `proof_cases.py`.
- **Where:** `scripts/engines.py`, `evals/proof_cases.py`
- **Closed when:** The four proofs give the expected result in your Office, and every difference is in the list

## VB-GAP-02

**Visual Basic 1 to 6.** Built, but never run in this setting.

- **What is missing:** Source, forms, project files and compiled programs are read. Nothing was compiled or run with Visual Basic itself. Proofs of this code run in LibreOffice, without the real controls.
- **Why it is not in the skill:** The editor of Visual Basic 6 has had no support since April 8, 2008, and only owners of a license have it.
- **Why it matters:** Many operator programs and test benches still run on it. Forms, arrays of controls and ActiveX parts behave in their own way.
- **What to add:** Runs in the real editor, and corrections.
- **How:**
  1. Run the step `vb6` of the kit on a test computer with Visual Basic 6.
  2. Use `prove.py export` for a confirmed finding, and import the files into an empty project.
  3. Compile with all checks on, and compare the list of parts with the `.vbp` file.
- **Where:** `scripts/engines.py`, `scripts/vbmodel.py`, `scripts/project.py`
- **Closed when:** A proof and one of your programs give the same result there

## VB-GAP-03

**VBScript of Microsoft.** Built, but never run in this setting.

- **What is missing:** Proofs of VBScript and classic ASP ran in the script host of Wine 9.0 on Linux, with stand-ins for the web server. That script host does not know `Eval` and `ExecuteGlobal`, and answers a few things in another way, such as `-2 ^ 2` and `DateAdd` at the end of a month.
- **Why it is not in the skill:** The original exists only in Windows, where Microsoft will switch it off by default and later remove it.
- **Why it matters:** A script can behave differently on the real computer.
- **What to add:** The same proofs on Windows.
- **How:**
  1. Run the step `windows-script` of the kit on a Windows test computer. `prove.py` uses the script host of Windows there by itself.
  2. For pages, repeat a confirmed finding on a test web server with classic ASP.
  3. Add differences to `DIFFERENT` in `engines.py`.
- **Where:** `scripts/engines.py`, `scripts/runner/ProofScript.vbs`
- **Closed when:** All proofs of the step pass on Windows

## VB-GAP-04

**HMI and SCADA products.** Built, but never run in this setting.

- **What is missing:** The checks for WinCC, iFIX, FactoryTalk View, CIMPLICITY, Citect, zenon, InTouch, OPC Classic and vendor controls (`VB-SCD`, `VB-PRT`) were written from public documents and tried on made-up samples. No product was started, and no tag was written.
- **Why it is not in the skill:** The products need a license, and a skill must not change a running system by itself.
- **Why it matters:** A script runs with the rights of the whole HMI. A wrong or missed finding can hide a command without a check.
- **What to add:** Corrections for the product and version you use, and a test system.
- **How:**
  1. Run `product` with exported scripts and pictures of a real project. Put each wrong or missed case in `evals/samples/Station.vbs`, `Panel.frm` or `CleanPanel.frm`.
  2. Add the names of your product to `PLANT`, `WRITE` and `READ` in `checks_plant.py`, and to the language surface.
  3. Repeat a confirmed finding in the simulation of the product with the step `hmi`.
- **Where:** `scripts/checks_plant.py`, `references/language-surface.md`
- **Closed when:** Your product is in the samples, and a proof was repeated in its simulation

## VB-GAP-05

**Files that need the product to open them.** Some of it is checked.

- **What is missing:** Macros are read out of Excel, Word, PowerPoint, Outlook, Visio and Project files, and out of drawing and HMI files that keep them in the same way. Not read: Access databases, `.frx` files with pictures and texts of forms, project databases of HMI products, encrypted files, and P-code of compiled programs.
- **Why it is not in the skill:** These formats are not published, or need the password.
- **Why it matters:** The code in them can be the part that matters.
- **What to add:** An export as text from the product.
- **How:**
  1. Export modules, forms and reports from Access as text, as the step `access` says.
  2. Export screens and scripts from the HMI editor as text or XML, and scan the folder.
  3. Look at `not_scanned` in every result. It names each file that was not read.
- **Where:** `scripts/vbfiles.py`, `scripts/office.py`
- **Closed when:** No file of your project is in `not_scanned` without a person who knows about it

## VB-GAP-06

**Workbooks as engineering tools.** Some of it is checked.

- **What is missing:** 21 checks find errors, broken rows, typed-over formulas, mixed units and missing protection. Whether the method, the factors and the inputs are right is not checked, and no formula is calculated again.
- **Why it is not in the skill:** The right answer comes from the engineering basis, not from the workbook.
- **Why it matters:** A wrong sizing or trip point can hurt people.
- **What to add:** Known cases with a known answer, calculated by another person or tool.
- **How:**
  1. Write down three cases with their answers from the design basis, one at each end of the range.
  2. Calculate them in the workbook and in a second tool, and compare.
  3. Record who checked which version. Give the workbook to `validation` when it decides something.
- **Where:** `scripts/project.py`
- **Closed when:** The workbook gives the known answers, and the record names version and person

## VB-GAP-07

**Functional safety.** Some of it is checked.

- **What is missing:** The checks see writes to a safety system, outputs after an error, limits, quality, age, units, heartbeats, simulation modes and workbooks with trip points, mostly by name. They do not see whether the safety function itself is right, or what a safe state is for your process.
- **Why it is not in the skill:** That needs the hazard analysis, the safety requirements and the plant.
- **Why it matters:** A wrong value on a screen or a command without a limit can hurt people. A clean scan proves very little about that.
- **What to add:** The names your code uses, and a link from each output to its requirement and test.
- **How:**
  1. Add your own names to `SAFETY`, `WRITE` and `PLANT` in `checks_plant.py`.
  2. For each output, add a proof that fails in the middle, and one with a bad and an old value, and read the state.
  3. Give each safety function to `safety-systems-testing`.
- **Where:** `scripts/checks_plant.py`
- **Closed when:** Each output is linked to a requirement and a test that a functional safety person accepted

## VB-GAP-08

**Rights of each user.** Some of it is checked.

- **What is missing:** A command, page or macro without any sign of a login or right is reported. Whether the right person may do the right thing is not checked.
- **Why it is not in the skill:** The rules for who may do what are in your design, not in the code.
- **Why it matters:** Many device protocols have no login, so this program is the only place that can refuse a dangerous command.
- **What to add:** A table of commands and roles, and tests made from it.
- **How:**
  1. Write down each command, who may send it, and in which operating mode.
  2. Add a proof for each command: allowed role works, other role is refused, no login is refused.
  3. Load the table into `dynamic-testing` as `roles`. It tries each command as each role, and as nobody.
  4. Test 1.1, 1.2, 2.1 and 2.8 of the program with `iec-62443-testing`, on each interface, at the target level.
- **Where:** `scripts/checks_sys.py`, `evals/samples/Secure.bas`
- **Closed when:** Every command is tried as each role, and the results are on the POA&M

## VB-GAP-09

**Defects the scanner misses.** Some of it is checked.

- **What is missing:** Every planted defect in the samples is found, but the samples were written together with the checks. The public collection of test programs of NIST (SARD) is in C, C++, Java, PHP and C#, so there is no independent test suite to measure with, and no large set of public projects was measured. 3,152 procedures of Basic libraries that come with LibreOffice, and 23 files of public examples, were read to find reading errors and false alarms.
- **Why it is not in the skill:** The reader works without compiling and does not know the rules of your product.
- **Why it matters:** A clean scan can hide a serious defect, and nobody has measured yet how many it misses.
- **What to add:** A measurement on code that was not written for this skill, and reading by people and agents along the list in step 2 of `SKILL.md`.
- **How:**
  1. Take code with known defects, such as old findings of your own reviews. Run `scan.py`, and count what it finds and what it misses.
  2. Put each missed defect, and one correct look-alike, into the samples.
  3. Read the results of a second analyzer with `--sarif`.
- **Where:** `evals/samples`, `scripts/vbapi.py`
- **Closed when:** A measured rate on code that was not written for this skill is in the README

## VB-GAP-10

**Behavior on the real target.** Nothing checks it yet.

- **What is missing:** Leaks over weeks, blocked screens, midnight, summer time, country settings and slow devices on the real computer.
- **Why it is not in the skill:** Proofs run on another computer with stand-ins for the equipment. A skill must not touch equipment by itself.
- **Why it matters:** A script that is correct in a proof can stop an HMI after three weeks.
- **What to add:** A run on your test system, with a person who allows it.
- **How:**
  1. Describe the target in the record: version of Windows, Office or HMI, 32 or 64 bit, country setting.
  2. For a long run, write response time, memory, handles and open files as measures into `operational-test-evaluation`, with limits agreed before the test.
  3. Set the clock of the test system to just before midnight and to the change to summer time, and watch.
- **Where:** `SKILL.md`
- **Closed when:** The long run and the clock tests are recorded for your target

## VB-GAP-11

**Interfaces under real traffic.** Nothing checks it yet.

- **What is missing:** No interface is run as a whole with wrong, late, repeated or very large input, or for a long time.
- **Why it is not in the skill:** This skill proves one procedure at a time. Running a whole interface needs its own environment, limits and approvals.
- **Why it matters:** Defects between procedures often do not show in single proofs.
- **What to add:** A run with `dynamic-testing`, with its result on the POA&M.
- **How:**
  1. Load the list from `interfaces.py` into `dynamic-testing` as `interfaces`.
  2. Have a person choose the lab, spare, backup or maintenance window, and approve the scope.
  3. Record what was not run on the POA&M.
- **Where:** `scripts/interfaces.py`, `SKILL.md`
- **Closed when:** Every interface of the list was run, or stands on the POA&M with a reason

## VB-GAP-12

**Old and other .NET.** Some of it is checked.

- **What is missing:** Proofs of Visual Basic .NET ran on .NET Core 3.1 to .NET 11. On .NET Core 2.1 they run when the code has no `On Error` and no `End`, because the library of that version lacks them. .NET Framework was not run. Mono is used only when it has the library of Visual Basic, which it did not have here. `My` and windows are not part of a proof.
- **Why it is not in the skill:** These parts exist only on Windows, or are not in current packages.
- **Why it matters:** Most old Visual Basic .NET programs run on .NET Framework.
- **What to add:** Results on a Windows test computer.
- **How:**
  1. On Windows, run `prove.py` with `--dotnet framework`.
  2. For code with `My` or a window, pass a stand-in file, and repeat normal use in the real program.
  3. Give packages, settings and the version of .NET to `csharp-security-defect-testing`.
- **Where:** `scripts/prove.py`, `scripts/sdk.py`
- **Closed when:** The proofs of the step `net` pass with `--dotnet framework`

## VB-GAP-13

**PowerShell, batch files and other scripts around it.** Nothing checks it yet.

- **What is missing:** Batch files, PowerShell and setup scripts beside the code are listed, and read only for how they register parts.
- **Why it is not in the skill:** Each language needs a reader of its own.
- **Why it matters:** A scheduled task often starts a batch file that starts the script.
- **What to add:** The skill for shell scripts. Until then, a person.
- **How:**
  1. Read each listed file by hand, along the checks for commands and passwords.
  2. Put what you find on the POA&M as a manual finding.
- **Where:** `scripts/scan.py`
- **Closed when:** No file of your project is listed as not read
- **What to add to planned skills:**
  - Shell and PowerShell (`defect-testing:shell`): Reads batch files, PowerShell and shell scripts that start or surround Visual Basic code

## VB-GAP-14

**Coding rules and test coverage.** Some of it is checked.

- **What is missing:** `references/coding-standards.md` names the closest inspections of Rubberduck, messages of the Visual Basic compiler and rules of the .NET analyzers. Compliance with a coding rule is not measured, and coverage of your tests is not read.
- **Why it is not in the skill:** Compliance needs every rule, a plan and recorded exceptions. For VBA and VBScript there is no published standard of this kind that we know of.
- **Why it matters:** Contracts can ask for a standard or a coverage limit by name.
- **What to add:** Results of your compliance tool and your coverage tool.
- **How:**
  1. Export the results of your tool as SARIF and pass them with `--sarif`.
  2. For coverage of Visual Basic .NET, enter the limit in the checks CH-06 and CH-07 of the `quality-control` skill.
- **Where:** `scripts/reports.py`, `references/coding-standards.md`
- **Closed when:** The report of your tool is part of the results

## VB-GAP-15

**Other AI models.** Built, but never run in this setting.

- **What is missing:** How well the language, multimodal and machine learning versions work on real models.
- **Why it is not in the skill:** They need accounts and models of others, and the result changes with each model version.
- **Why it matters:** A model that misses most defects looks as sure of itself as one that finds them.
- **What to add:** A measured score for each model and version you use.
- **How:**
  1. Run the `model` step to get the questions, and give them to your model with the single file.
  2. Run it again with `--answers`. Record model, version, date and score in the table of variants.
  3. For photos of a screen or a sheet, prepare five examples whose answer you know, and score them the same way.
  4. Do not use a model below your limit without a person who reads the same code.
  5. Load the score into `quality-assurance` with `load models`. It says when the model may work alone.
- **Where:** `variants`
- **Closed when:** The table of variants has a score for your model

## VB-GAP-16

**Real pull requests.** Built, but never run in this setting.

- **What is missing:** Opening a pull request on the real GitHub service, and on GitLab, Bitbucket, Azure DevOps or Gerrit. Macros inside of an Office file are changed by a person in the editor; the tools only check and show the difference.
- **Why it is not in the skill:** The tests use a stand-in so that nothing is sent. The other services have interfaces of their own, and only Office writes its files safely.
- **Why it matters:** A difference in rights or settings can stop the approval step, which everything after it depends on.
- **What to add:** One real run for GitHub, and a sender for the service you use.
- **How:**
  1. Run the `github` step in a private test repository.
  2. For another service, use `fix_pr.py package` now. To add it, write a sender beside `open` in `fix_pr.py` with the same rules: private only, nothing merged, one per finding.
  3. Keep exported modules (`.bas`, `.cls`, `.frm`) beside the workbook, so that every change can be read line by line.
- **Where:** `scripts/fix_pr.py`
- **Closed when:** A person approved a real pull request that this skill opened

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit visual-basic-security-defect-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close visual-basic-security-defect-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
