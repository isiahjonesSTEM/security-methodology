# Gaps in shell-powershell-security-defect-testing

What this skill does not do yet, or was never tried on.

**15 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [SH-GAP-01](#sh-gap-01) | Windows PowerShell 1.0 to 5.1 | Not tested | A Windows test computer | `windows-powershell` |
| [SH-GAP-02](#sh-gap-02) | Batch files on real Windows | Not tested | A Windows test computer | `windows-batch` |
| [SH-GAP-03](#sh-gap-03) | Parts of Windows around a script | Not covered | A test domain | `endpoint` |
| [SH-GAP-04](#sh-gap-04) | Shells that were not here | Partly covered | The shell or system you use | `shells` |
| [SH-GAP-05](#sh-gap-05) | Shells of devices | Not tested | A firmware image or a spare device | `device` |
| [SH-GAP-06](#sh-gap-06) | Deleting with everything below, and disks | Partly covered | A test computer that may be lost | `delete` |
| [SH-GAP-07](#sh-gap-07) | Tests without the private computer | Partly covered | A computer for tests | `fence` |
| [SH-GAP-08](#sh-gap-08) | Languages inside of scripts | Partly covered | A person who reads the language | None |
| [SH-GAP-09](#sh-gap-09) | Functional safety | Partly covered | A functional safety person | None |
| [SH-GAP-10](#sh-gap-10) | Vendor programs and protocols | Not tested | Your tools and a test system | `project` |
| [SH-GAP-11](#sh-gap-11) | Defects the scanner misses | Partly covered | Scripts with known defects | `project` |
| [SH-GAP-12](#sh-gap-12) | Behavior over time | Not covered | A test system and a person who approves | None |
| [SH-GAP-13](#sh-gap-13) | Compliance with a style guide | Partly covered | Your tool and its results | None |
| [SH-GAP-14](#sh-gap-14) | Other AI models | Not tested | Access to the model | `model` |
| [SH-GAP-15](#sh-gap-15) | Real pull requests | Not tested | A private test repository | `github` |

## SH-GAP-01

**Windows PowerShell 1.0 to 5.1.** Built, but never run in this setting.

- **What is missing:** Nothing ran in Windows PowerShell. Its scripts are read, and proofs ran in PowerShell 6.2, 7.0, 7.2, 7.4, 7.5, 7.6 and 7.7 on Linux.
- **Why it is not in the skill:** Windows PowerShell exists only on Windows.
- **Why it matters:** Version 5.1 writes files with other bytes, has other cmdlets and other aliases, and is still the one that most plants use. A proof in version 7 can say "not reproduced" for a defect that 5.1 has.
- **What to add:** The same proofs on a Windows test computer.
- **How:**
  1. Run the step `windows-powershell` of the kit there. It needs Python 3.9 or later on that computer.
  2. For your own findings, set `"program": "5.1"` in the `build` entry, and run `prove.py` with `--test-computer`.
  3. Write each difference down as a sample and as a case in `proof_cases.py`.
- **Where:** `scripts/engines.py`, `evals/proof_cases.py`
- **Closed when:** The proofs of the step pass in 5.1

## SH-GAP-02

**Batch files on real Windows.** Built, but never run in this setting.

- **What is missing:** Proofs of batch files ran in the `cmd` of Wine 9.0. It is more forgiving than the one of Microsoft: a `)` in the text of `echo` does not end a block there.
- **Why it is not in the skill:** The original exists only in Windows, DOS and old Windows.
- **Why it matters:** For seven checks, a proof without an effect says nothing here. The prover then answers "inconclusive" and not "not reproduced".
- **What to add:** The same proofs on Windows.
- **How:**
  1. Run the step `windows-batch` of the kit on a Windows test computer.
  2. Add each new difference to `WINE` in `prove.py`, with a case in `proof_cases.py`.
  3. For DOS and Windows before 7, a person repeats the case by hand on the old system.
- **Where:** `scripts/prove.py`, `evals/proof_cases.py`
- **Closed when:** The proofs of the step pass in the `cmd` of Windows

## SH-GAP-03

**Parts of Windows around a script.** Nothing checks it yet.

- **What is missing:** Services, the registry, scheduled tasks, group policy, DSC, constrained endpoints (JEA), event logs, WMI and Active Directory are stand-ins in a proof. What a task, policy or endpoint really allows was never seen.
- **Why it is not in the skill:** They exist only on Windows, and changing them needs a computer that may be changed.
- **Why it matters:** An endpoint that looks closed in its file can still let too much through.
- **What to add:** A run on a Windows test computer or a test domain.
- **How:**
  1. Build the task, endpoint or configuration there from the files of the project.
  2. Sign in as the user it is meant for, and try each command that must be refused.
  3. Record the result as a manual finding, or as validation.
- **Where:** `SKILL.md`
- **Closed when:** Every command that must be refused was tried and refused

## SH-GAP-04

**Shells that were not here.** Some of it is checked.

- **What is missing:** Proofs ran in dash, Bash 5.2, ksh93u+m, mksh, Zsh 5.9, BusyBox 1.36, yash and posh on Linux. Not run: older Bash (2 to 4), ksh88, the shells of FreeBSD, Solaris, AIX, QNX, VxWorks and macOS, and Toybox of Android.
- **Why it is not in the skill:** They need their own system, or are not in current packages.
- **Why it matters:** The same line can do something else there, such as `08` in a calculation or `echo -n`.
- **What to add:** The program itself, or a machine that has it.
- **How:**
  1. Name another program in `PROOF_PROGRAMS`, and its name in `"program"` of the `build` entry.
  2. Run the step `shells` of the kit. It repeats three proofs in every shell it finds.
  3. For a system without Python, a person repeats the case by hand.
- **Where:** `scripts/engines.py`
- **Closed when:** Every shell that your scripts meet has run the proofs

## SH-GAP-05

**Shells of devices.** Built, but never run in this setting.

- **What is missing:** The BusyBox of a PLC, gateway, router, camera or drive is often old and has commands left out. No device was used here. Command lines of network devices and controllers that are no shell are not read.
- **Why it is not in the skill:** Devices belong to others, and a skill must not log in to one by itself.
- **Why it matters:** A script that works on a computer can stop in the middle on the device.
- **What to add:** The program file of the device, or a spare device.
- **How:**
  1. Take the BusyBox file out of a firmware image that you may open, and run it with an emulator for its processor. Name it in `PROOF_PROGRAMS`.
  2. Or repeat the case on a spare device with `dynamic-testing`, under a signed order.
  3. Compare the commands the script uses with `busybox --list` of the device.
- **Where:** `scripts/engines.py`, `references/language-surface.md`
- **Closed when:** The proofs ran with the shell of your device

## SH-GAP-06

**Deleting with everything below, and disks.** Some of it is checked.

- **What is missing:** A recursive delete, `find -delete`, `dd`, `mkfs` and similar commands are never carried out, also not on the private computer. The proof shows the exact words the command would get. The proof of a recursive delete with an empty value was run once, with Bash 5.2 on Linux: the command that would delete every folder at the top was written down, and nothing on the computer was gone or changed. It is not part of the automatic tests. The same proof with PowerShell and with batch files was not run.
- **Why it is not in the skill:** One mistake in the fence would empty the computer that runs the test.
- **Why it matters:** The proof shows what would be deleted, and not what the system would refuse.
- **What to add:** A person who tries one case on a computer that may be lost.
- **How:**
  1. Run the step `delete` of the kit. It shows a small script with a harmless name, and asks a person to try it with an empty value.
  2. Look at `t.calls("rm")` in your own proofs, and compare the path with what you expect.
- **Where:** `scripts/runner/step.py`
- **Closed when:** A person saw that the command was written down and nothing was gone

## SH-GAP-07

**Tests without the private computer.** Some of it is checked.

- **What is missing:** The private computer needs Linux with user namespaces. Where they are switched off, and on Windows and macOS, nothing runs until a person names a test computer. There the script can reach the real files and network of that computer.
- **Why it is not in the skill:** These systems give a normal user no such fence.
- **Why it matters:** A proof on a computer in use could change it.
- **What to add:** A Linux computer for tests, or a test computer that may be changed.
- **How:**
  1. Run the step `fence` of the kit. It says what is missing.
  2. Prefer a small Linux machine for proofs of shell scripts and PowerShell 7.
  3. On Windows, use a machine that is set back after each run.
- **Where:** `scripts/engines.py`, `scripts/runner/step.py`
- **Closed when:** The step passes, or a test computer is named in every record

## SH-GAP-08

**Languages inside of scripts.** Some of it is checked.

- **What is missing:** `awk` and `sed` programs, Perl, Python, Ruby and PHP lines and SQL inside of a script are read only for values that are placed in them. C shell scripts are read line by line. `.awk` and `.sed` files, fish, Nushell, Toybox scripts, and scripts that Jinja, Puppet, Chef or Helm fill in are not read.
- **Why it is not in the skill:** Each language needs a reader of its own.
- **Why it matters:** A defect can stand in the part that nobody read.
- **What to add:** The skill of the language, or a person.
- **How:**
  1. Look at `not_scanned` in every result.
  2. Save a long embedded program as a file and give it to its own skill.
  3. For templates, scan the text after the values are filled in.
- **Where:** `scripts/shfiles.py`
- **Closed when:** No part of your project is left out without a person who knows about it

## SH-GAP-09

**Functional safety.** Some of it is checked.

- **What is missing:** The checks see commands that reach a safety system, a bypass or a force, commands that start or move something, and values that count as good after a failed read, mostly by name. They do not see whether a protection is right, or what a safe state is for your process.
- **Why it is not in the skill:** That needs the hazard analysis, the safety requirements and the plant.
- **Why it matters:** A script that restarts a gateway or clears an alarm can hurt people. A clean scan proves very little about that.
- **What to add:** The names your scripts use, and a link from each command to its requirement and test.
- **How:**
  1. Add your own names to `SAFETY`, `BYPASS`, `MOVES` and `SERVICE` in `checks_plant.py`.
  2. For each command, add a proof in which the script ends in the middle, and one with a failed and an old value.
  3. Give each safety function to `safety-systems-testing`.
- **Where:** `scripts/checks_plant.py`
- **Closed when:** Each command is linked to a requirement and a test that a functional safety person accepted

## SH-GAP-10

**Vendor programs and protocols.** Built, but never run in this setting.

- **What is missing:** `mbpoll`, `mosquitto_pub`, `snmpset`, `bacwp`, OPC UA clients, loaders of controllers and command lines of HMI and historian products are known by their names and public documents. None was started, and no value was written.
- **Why it is not in the skill:** They need a device or license, and a skill must not write to a plant.
- **Why it matters:** A command of your vendor that has another name is not seen as a write.
- **What to add:** The names and options of your tools.
- **How:**
  1. Add your commands to `WRITERS`, `LOADERS` and `SERVICE` in `checks_plant.py`, with one sample each.
  2. Run the step `project` of the kit with real scripts of yours.
  3. Repeat a confirmed finding on a test system with `dynamic-testing`.
- **Where:** `scripts/checks_plant.py`, `references/language-surface.md`
- **Closed when:** Your commands are in the samples

## SH-GAP-11

**Defects the scanner misses.** Some of it is checked.

- **What is missing:** Most defects that developers really fix. In 98 small bug fixes of 16 public projects, about 24 repaired a general mistake that a rule could see, and the scan named 8 of them. Of 100 findings picked at random in 57 public projects, 96 are right, judged by an AI and not yet by a person.
- **Why it is not in the skill:** The reader does not know what a program prints or what your machine looks like.
- **Why it matters:** A clean scan can hide a serious defect.
- **What to add:** A measurement on your own scripts, a person who checks the numbers here, and reading by people and agents along the list in step 2 of `SKILL.md`.
- **How:**
  1. Take scripts with known defects, such as old findings of your own reviews. Run `scan.py`, and count what it finds and what it misses.
  2. Put each missed defect, and one correct look-alike, into the samples.
  3. Add ShellCheck and PSScriptAnalyzer with `--analyze`, and others with `--sarif`.
- **Where:** `evals/samples`, `scripts/checks_sh.py`, `scripts/checks_ps.py`
- **Closed when:** A measured rate on your own scripts, checked by a person, is in the README

## SH-GAP-12

**Behavior over time.** Nothing checks it yet.

- **What is missing:** Logs that fill a disk, jobs that overtake each other, a restart in the middle, a clock that changes, and a network that is away for an hour.
- **Why it is not in the skill:** A proof takes seconds and starts with an empty computer.
- **Why it matters:** A job that is right in a proof can stop a machine after three months.
- **What to add:** A run on a test system for a longer time, with a person who allows it.
- **How:**
  1. Write disk space, number of processes, run time and result of each job as measures into `operational-test-evaluation`, with limits agreed before the test.
  2. Set the clock of the test system to just before the change of summer time, and watch.
  3. Switch the power off in the middle of the job, and look at what is left.
- **Where:** `SKILL.md`
- **Closed when:** The long run and the three cases are recorded for your system

## SH-GAP-13

**Compliance with a style guide.** Some of it is checked.

- **What is missing:** `references/coding-standards.md` names the closest rules of ShellCheck, hadolint and PSScriptAnalyzer. Compliance with a rule set is not measured. We know of no edition of MISRA or SEI CERT for these languages.
- **Why it is not in the skill:** Compliance needs every rule, a plan and recorded exceptions.
- **Why it matters:** Contracts can ask for a rule set by name.
- **What to add:** Results of the tool that your contract names.
- **How:**
  1. Export the results of your tool as SARIF and pass them with `--sarif`.
  2. Keep approved exceptions in the file of dispositions, each with an end date.
- **Where:** `scripts/reports.py`, `references/coding-standards.md`
- **Closed when:** The report of your tool is part of the results

## SH-GAP-14

**Other AI models.** Built, but never run in this setting.

- **What is missing:** How well the language, multimodal and machine learning versions work on real models.
- **Why it is not in the skill:** They need accounts and models of others, and the result changes with each model version.
- **Why it matters:** A model that misses most defects looks as sure of itself as one that finds them.
- **What to add:** A measured score for each model and version you use.
- **How:**
  1. Run the `model` step to get the questions, and give them to your model with the single file.
  2. Run it again with `--answers`. Record model, version, date and score in the table of variants.
  3. For photos of a terminal or a crontab, prepare five examples whose answer you know, and score them the same way.
  4. Do not use a model below your limit without a person who reads the same code.
  5. Load the score into `quality-assurance` with `load models`. It says when the model may work alone.
- **Where:** `variants`
- **Closed when:** The table of variants has a score for your model

## SH-GAP-15

**Real pull requests.** Built, but never run in this setting.

- **What is missing:** Opening a pull request on the real GitHub service, and on GitLab, Bitbucket, Azure DevOps or Gerrit. Scripts that live in a scheduler, a policy or a device are changed there by a person.
- **Why it is not in the skill:** The tests use a stand-in so that nothing is sent. The other services have interfaces of their own.
- **Why it matters:** A difference in rights or settings can stop the approval step, which everything after it depends on.
- **What to add:** One real run for GitHub, and a sender for the service you use.
- **How:**
  1. Run the `github` step in a private test repository.
  2. For another service, use `fix_pr.py package` now. To add it, write a sender beside `open` in `fix_pr.py` with the same rules: private only, nothing merged, one per finding.
  3. Bring scripts that live outside of a repository into one before the first fix.
- **Where:** `scripts/fix_pr.py`
- **Closed when:** A person approved a real pull request that this skill opened

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit shell-powershell-security-defect-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close shell-powershell-security-defect-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
