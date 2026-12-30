# Shell and PowerShell security defect testing

Finds, proves and fixes defects in shell scripts, PowerShell, batch files, Tcl and Expect, and in the files that start them. Scripts hold every plant, server and device together: they start services, copy recipes, take backups, load firmware and send commands to controllers, mostly at night and with full rights. They rarely crash loudly. One missing pair of quotes can empty a folder, and a script that failed can still say that all is well.

It tests your scripts wherever they live: a folder, an archive or package, a repository on any host, or text pasted into a chat. Proofs run on a private computer inside of yours, with its own files, devices and network, which is gone afterwards. Tests on a real device, controller, server or interface go to [`dynamic-testing`](../../Verification_and_Validation/dynamic-testing), in an approved place and under an order that people sign.

## What it covers

- **Shells:** sh, Bash, dash, ksh, mksh, Zsh, BusyBox ash and the shells of small devices, old Bourne scripts, and C shell line by line.
- **PowerShell:** Windows PowerShell 1.0 to 5.1, PowerShell 6 and 7 up to 7.7, modules, DSC configurations and constrained endpoints (JEA).
- **Batch files** from DOS to Windows 11, and **Tcl and Expect**.
- **What starts a script:** cron, systemd, start scripts, scheduled tasks, sudoers, SSH settings, udev rules, install scripts of packages, Dockerfiles and compose files, Makefiles, pipelines of GitHub, GitLab, Azure and Jenkins, Ansible playbooks, and U-Boot scripts.
- **Values:** blanks, wildcards and empty values without quotes, numbers with a leading zero, lists with one item, comparisons that are always true.
- **Errors:** failures lost in a pipe, `local x=$(...)`, `|| true`, errors that never reach `catch`, programs whose result nobody reads, machines that stay in a changed state.
- **Deleting and overwriting:** paths that can be empty, the only copy, backups deleted too early, disks by name.
- **Text that becomes a command:** `eval`, `sh -c`, `ssh`, `awk` and `sed`, SQL, `Invoke-Expression`, `expr` in Tcl, texts of a pipeline.
- **Rights, files and time:** what root runs and others can write, names in `/tmp`, locks, jobs that start twice, full disks, summer time.
- **Network and secrets:** downloads without a check, certificates, keys that nobody checks, listeners, passwords in arguments, logs and images.
- **Plants:** commands to controllers, brokers, SNMP, BACnet and OPC UA, services of HMI and historian, restarts, clocks, network changes, backups, alarms that depend on a script, default logins.
- **Functional safety:** every script that can reach a safety system, a bypass or a force, or that is part of a protection, is always a finding.
- **Legacy backlog:** C shell, old Bash, PowerShell 2.0, removed commands such as `wmic`, telnet and rsh, systems without support.
- **362 checks made automatically,** with the closest rule of ShellCheck, hadolint or PSScriptAnalyzer. Results of ShellCheck and PSScriptAnalyzer come on top when they are on your computer, and results of other tools can be read in. 1,499 words, commands and programs are listed with the risk and what to test. A self-check compares the list with the shells, PowerShell, Tcl and Expect of your computer.

VBScript goes to [`visual-basic-security-defect-testing`](../visual-basic-security-defect-testing), and programs that a script starts go to the skill for their language.

## What you get

- Each finding with its own proof and exact fix. A proof is a small Python file with normal use, a harmless control and an attack. It runs the script in the real shell or PowerShell and looks at what it did. Commands that end, install, delete with everything below or change a system are written down, never carried out. Your files are not changed.
- A map of how findings connect, which script starts which, which share a cause, and how outside input reaches them.
- A fix order with reasons, and the next skill for deeper testing.
- One pull request per fix or shared cause, for a person to decide.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf) for step-by-step instructions. Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants). To try the tools yourself:

```
python3 scripts/intake.py YOUR_SCRIPTS --out work/code
python3 scripts/surface.py work/code
python3 scripts/scan.py work/code
python3 scripts/connect.py work/code --out work/results
```

They need Python 3.9 or later. Testing fixes needs git, and proofs need the program that runs the script:

| Script | Proofs run in |
|---|---|
| sh, Bash, ksh, Zsh, BusyBox | That shell, on Linux |
| PowerShell | PowerShell 6 or 7 on Linux, or Windows PowerShell on a Windows test computer |
| Batch files | Wine on Linux, or a Windows test computer |
| Tcl, Expect | `tclsh` and `expect`, on Linux |

## Measured results, version 1.0.0

- **Samples of this skill:** 394 planted defects in scripts, units, images, pipelines and rules, all found, with no false alarm. The samples were written together with the checks, so this shows that nothing broke. It does not show how much is found in your scripts.
- **Reading:** 57 public projects with 3,321 files and 291,389 commands, in a minute and a half. 8 files were read only partly, and each one is named in the result. The readers were compared with the real programs: they agree with Bash and dash on whether the grammar of 1,564 files is right, except for 3 that use Bash forms in a file for sh, and with the reader of PowerShell 7.6 on 563 of 564 files.
- **How many findings are right:** 96 of 100 findings picked at random in these projects. An AI judged them by reading, and no person has checked that yet. The wrong ones were a stage of a pipeline taken for an image, a program whose output is looked at instead of its result, a connection text without a password, and a number that cannot begin with `-`. Errors seen in earlier picks were repaired first, and this pick was new. Nine checks were added afterwards; their findings in these projects were read one by one.
- **How much is found:** a part. In 98 small bug fixes from the history of 16 of these projects, about 24 repaired a general mistake that a rule could see. The scan named 8 of them on the version before the fix. The other fixes changed product logic, versions or texts, which no rule can know.
- **Proofs:** 45 cases in 8 shells, 7 versions of PowerShell, Wine, Tcl and Expect, among them 7 that must be refused or must show no way out of the private computer. The copy with marks stays valid in 1,560 shell files and 564 of 565 PowerShell files of the public projects.
- **Not run:** Windows PowerShell, the `cmd` of Windows, older shells, macOS, FreeBSD and every device. The [`test_kit`](./test_kit) has a step for each.

## Limits

- The scanner finds candidates. It reads without starting anything, so it does not know what a program prints or what your machine looks like. The agent's own reading and your reviewers are still needed.
- Everything was tested on Linux. **No proof ran in Windows PowerShell or in the `cmd` of Windows.** Wine reads some batch files in another way. For the checks where this matters, a proof without an effect is never counted as "not reproduced".
- Without Linux there is no private computer. A proof then needs a computer that is there for tests, named by a person.
- Services, the registry, tasks, policies, endpoints, brokers and controllers are stand-ins in a proof.
- A recursive delete is never carried out. The proof shows what the command would get.
- Programs in `awk`, `sed`, Perl or SQL inside of a script are read only for values that are placed in them. Templates are read before their values are filled in.
- Safety and plant checks go by names. They do not show that a protection is right.
- Pull requests open on GitHub only, tested against a stand-in. For other hosts, or no repository, it writes a patch and a decision form.
- A clean result means nothing was found by these methods. It does not mean the scripts are free of defects.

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
