#!/usr/bin/env python3
"""Build the user guide of the Shell and PowerShell security defect testing skill. Needs reportlab."""
import os
import sys

from guide_kit import build, bullets, chapter, code, gap_chapters, h2, p, steps, table

SKILL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Programming_Languages", "shell-powershell-security-defect-testing")
sys.path.insert(0, os.path.join(SKILL, "scripts"))
import rules  # noqa: E402

SH = "python3 scripts/"
chapter("1. What this skill does",
        p("This skill lets an AI agent test shell scripts, PowerShell, batch files, Tcl and Expect for defects the way a disciplined test team would. It finds possible defects, proves each one by running a test, "
          "shows how they connect, and opens a pull request with the exact fix. A person decides what happens to each one."),
        p("Scripts start services, copy recipes, take backups, load firmware and send commands to controllers, mostly at night and with full rights. They rarely crash loudly. One missing pair of quotes can empty a folder, and a script that failed can still say that all is well."),
        h2("What it covers"), bullets("sh, Bash, dash, ksh, Zsh, BusyBox and the shells of small devices, PowerShell 1.0 to 7.7, batch files from DOS to Windows 11, Tcl and Expect.",
        "What starts a script: cron, systemd, scheduled tasks, start scripts, sudoers, SSH settings, udev rules, package files, Dockerfiles, Makefiles, build pipelines, playbooks and U-Boot.",
        "Blanks, wildcards and empty values, lost failures, deleting and overwriting, text that becomes a command, rights, locks, time and full disks.",
        "Downloads, certificates, SSH keys, listeners, passwords, constrained endpoints and logging of PowerShell.",
        "Plants: commands to controllers and brokers, SNMP, BACnet and OPC UA, services of HMI and historian, clocks, network changes, backups; every script that can reach a safety system, a bypass or a force.",
        "The legacy backlog: C shell, old Bash, PowerShell 2.0, removed commands, telnet and rsh, systems without support."),
        h2("What it never does"), bullets("Approve or merge its own fixes.", "Call something a defect without a test, or a stated reason why no test was possible.", "Start a script of yours to look at what it does. It reads the files. Only a copy runs, on a private computer that is gone afterwards.", "Carry out a delete with everything below, or a command that ends, installs or changes a system. It writes them down.",
        "Send findings to a public place unless a person allows it, or send anything to a controller, broker or production system."),
        h2("Which file to use (only an agent can confirm a defect)"), table(["Your AI", "Give it"], [["Agent that can run commands", "`SKILL.md`, with the whole catalog folder beside it"],
        ["Language model without tools", "The single file from `downloads`"], ["Multimodal model (images, video, voice, binary files)", "The same single file"],
        ["Machine learning model", "`variants/ml/`"]], [2.9, 3.6]))
chapter("2. Install and first run",
        h2("You need"), bullets("Python 3.9 or later and git. The tools are written in Python; your scripts stay as they are.", "For proofs, what fits your script: Linux with its shell, PowerShell 6 or 7, `tclsh`, `expect`, or Wine for batch files. Or a Windows test computer. `prove.py engines` lists what is here.", "The code to test, wherever it lives. Never point it at running production. Tests on a real device, broker or service go to `dynamic-testing`.",
        "Only for pull requests: a private GitHub repository and a token in `GH_TOKEN`."),
        h2("Download"), code("git clone https://github.com/isiahjonesSTEM/security-methodology\ncd security-methodology/AI_Tools_Research/AI_Skills_and_Agent_Tasks\ncd Programming_Languages/shell-powershell-security-defect-testing"),
        p("Or download the zip file from the `downloads` folder. Keep the folder structure, because the skill uses the shared tools beside it."),
        h2("Check it on your computer"), code(SH + "surface.py --self-check\npython3 evals/run_evals.py"),
        p("The first command asks the shells, PowerShell, Tcl and Expect of your computer for all their commands, and confirms that each one is classified. The second runs the skill's own tests in about three minutes. It sends nothing outside your computer."),
        h2("Your first look at a project"), code(SH + "scan.py YOUR_CODE\n" + SH + "connect.py YOUR_CODE --out results"),
        p("Open `results/connections.md`. It lists every candidate, what they share, and what to fix first. Nothing has been changed or run yet."),
        h2("Using an agent"), p("Point the agent at `SKILL.md` and say what to test. For example:"),
        code("Use the skill in shell-powershell-security-defect-testing/SKILL.md on\n./gateway. It has the cron jobs and start scripts of an edge gateway,\nwhich loads recipes into two controllers. Open pull requests to our\nprivate repository OWNER/NAME and ask LOGIN to review them."))
chapter("3. Feeding the skill to your AI", p("The skill is made for your AI to learn and apply to **your** code. The code does not have to be in this repository, on GitHub, or in any repository."),
        h2("Three ways to give it"), table(["Way", "How"], [["Attach it", "Give a chat or multimodal model the single file from `downloads`, then attach or paste the code"], ["Install it", "Put the skill folder where your agent keeps its skills, with the rest of the catalog beside it"],
        ["Point to it", "Tell an AI that can browse to read `START_HERE_FOR_AI.md` in the catalog folder"]], [1.2, 5.3]),
        h2("What to say"), code("Read START_HERE_FOR_AI.md in the AI_Skills_and_Agent_Tasks folder of\ngithub.com/isiahjonesSTEM/security-methodology and use the skill that fits.\nTest my scripts in ./gateway. Show me every finding and wait for my\napproval before you change anything."),
        h2("Where your code can be"), code(SH + "intake.py SOURCE --out work/code"),
        table(["Your code is in", "Use as SOURCE"], [["A folder, drive or network share", "The folder"], ["One file", "The file"], ["A zip or other archive, a `.deb` or `.ipk` package", "The file. It is extracted safely and never run"], ["GitHub, GitLab, Bitbucket, Azure DevOps or your own git server", "The git address"], ["A chat or a document", "`-`, then paste the code"], ["Timers, scheduled tasks, logon scripts, group policy, sudoers, jobs of a build server", "Exported by a person as text or XML, without passwords, in one folder with the scripts"], ["A device or controller", "Its start scripts and firmware image, taken from the backup or the files of the maker"]], [3.0, 3.5]),
        p("The work copy is separate, so your original never changes. Use `work/code` wherever this guide says TARGET or REPO."),
        h2("Teaching a machine learning model"), p("`variants/ml/export_training.py` turns your own tested results into training records. Only proven results are exported. The file contains your code, so keep it private."))
chapter("4. How the work flows",
        table(["Step", "What happens", "Result"], [["1. Map", "Lists everything the code uses, its interfaces and exposure", "`surface.json`, `interfaces.json`"],
        ["2. Find", "Finds candidates, then the agent reads the code for what tools miss", "`findings.json`"], ["3. Prove", "Runs a small test for each candidate, in the program that fits the script", "`results.json`, `report.md`"],
        ["4. Connect", "Groups shared causes, traces outside input, sets the fix order", "`connections.md`"], ["5. Fix", "One branch per finding or shared cause", "A branch"],
        ["6. Retest", "Same tests on the old and new code, plus your own tests", "`evidence.json`, `pull-request.md`"], ["7. Ask", "Opens the pull request", "Your decision"],
        ["8. Hand over", "Calls the next skill, after your decision", "A handoff file"]], [1.0, 3.6, 1.9]),
        h2("What the results mean"), table(["Result", "Meaning"], [["Confirmed", "Normal use works, harmless input is quiet, and the attack takes effect, such as a wrong value, a lost failure, a file that is gone, or a run that never comes to an end"], ["Not reproduced", "Normal use works and the attack has no effect"],
        ["Needs a person", "It needs Windows or a real device, no safe test is possible, or the script does it on purpose. The reason is given"], ["Inconclusive", "The test did not run properly, or Wine works in another way here than Windows. This never counts as a pass"]], [1.5, 5.0]),
        h2("The private computer"), p("Normal use, control and attack each get a computer of their own, made with the name spaces of Linux: empty files, devices and processes, and a network without a way out. The programs of your computer can only be read there. The tool looks from inside whether all of that is closed, and runs nothing when it is not."),
        p("The flagged script goes in as a copy with a mark in front of each statement, and your own files are not touched. That is why a proof that never reaches the flagged line is refused, and why an endless wait or an early end is seen without extra code. A command that ends, installs or changes a system finds a stand-in, which writes down how it was called."),
        h2("Which program runs your script"), table(["Script", "Runs in", "Remember"], [["Shell scripts", "The shell of the first line, or the one you name", "Try each shell the script really meets. `sh` is another program on each system"],
        ["PowerShell", "PowerShell 6 or 7", "Windows PowerShell 5.1 needs a Windows test computer"], ["Batch files", "`cmd` of Windows, or of Wine on Linux", "Wine forgives more than Windows"], ["Tcl, Expect", "`tclsh`, `expect`", "A proof can play the device that Expect talks to"]], [1.4, 2.4, 2.7]),
        h2("Without Linux"), p("Windows and macOS have no such private computer. There a proof runs only after a person has said, with name and computer, that the machine is there for tests. Never use one that controls equipment."))
chapter("5. Commands", p("Run these from the skill folder. The main commands have `--help`."),
        h2("Map"), code(SH + "surface.py TARGET --out work/surface.json\n" + SH + "interfaces.py TARGET --out work/interfaces.json"),
        p("**Privacy:** no command in this chapter sends data about your project until you add `--send`."),
        h2("Find and prove"), code(SH + "scan.py TARGET --analyze --out work/findings.json\n" + SH + "prove.py init --target TARGET --analyze \\\n    --record work/record.json\n" + SH + "prove.py run --target TARGET --analyze \\\n    --record work/record.json --out work/results"),
        p("`--analyze` adds the errors and warnings of ShellCheck and PSScriptAnalyzer when they are on your computer. Both only read. `--sarif FILE` adds results of an analyzer you own. `--tests` also reports what is found in your test code."),
        h2("Connect"), code(SH + "connect.py TARGET --results work/results/results.json \\\n    --analyze --out work/connections"),
        h2("Retest and open a pull request"), code(SH + "fix_pr.py check --repo REPO --base main --head BRANCH \\\n    --fingerprint ID --fix work/fix.json --out work/pr \\\n    --earlier work/results/results.json \\\n    work/connections/connections.json \\\n    --by \"Dana Lee\" --why \"WHY YOU FIX IT NOW\"\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN --send"),
        p("The second command only shows what would be sent. For a shared cause, list all finding IDs separated by commas."),
        h2("On a Windows test computer"), code(SH + "prove.py run --target TARGET --record work/record.json \\\n    --out work/results --test-computer \"Dana Lee, test PC 4\""),
        p("A person gives this name. An AI must not fill it in."),
        p("Without GitHub, `fix_pr.py package --repo work/code --out work/pr` writes the review page, the change as `fix.patch`, and `decision.json` for you to fill in."))
chapter("6. Writing a proof test",
        p("A proof is a small Python file with three functions, for every kind of script. Copy `assets/proof_template.py` and fill it in. Each function gets a new private computer, here called `t`."),
        table(["Function", "Question", "Must return"], [["`normal_use`", "Does ordinary use still work?", "`True`"], ["`control`", "Does harmless input look like an attack?", "`False`"], ["`attack`", "Does the effect of the finding show?", "`True`"]], [1.4, 3.2, 1.9]),
        h2("Example: a valve that stays open after an error"), p("The script under test opens a valve, reads a scale, and closes the valve:"), code("""#!/bin/bash
set -e
mosquitto_pub -t valve/1/set -m open
scale_read > /tmp/dose
mosquitto_pub -t valve/1/set -m close"""),
        p("The proof has no broker and no scale, so both get a stand-in. In the attack the scale does not answer:"), code("""def last(t):
    t.run()
    return t.calls("mosquitto_pub")[-1][-1]

def normal_use(t):
    t.stand("mosquitto_pub"); t.stand("scale_read", says="5.0")
    return last(t) == "close"

def control(t):
    t.stand("mosquitto_pub"); t.stand("scale_read", says="0.0")
    return last(t) == "open"

def attack(t):
    t.stand("mosquitto_pub"); t.stand("scale_read", code=5)
    return last(t) == "open\""""),
        p("`attack` returns `True`: the last command that the valve got is `open`. The repair is a `trap` that closes the valve on every way out."),
        h2("What a proof can do"), table(["In the proof", "What it does"], [["`t.run(\"a b\", stdin=\"\", env={...})`", "Runs the script. The result has `.out`, `.err`, `.code`, and `.late` for a run that had to be stopped"], ["`t.function(\"name\", \"a\")`", "Runs one function, or one label of a batch file"], ["`t.use(\"name a | head -n 1\")`", "Loads the script as a library, and runs lines behind it"],
        ["`t.write`, `t.read`, `t.exists`, `t.mode`", "Files of the private computer"], ["`t.stand(\"curl\", says=\"ok\", code=0)`", "A stand-in for a command or a cmdlet"], ["`t.calls(\"rm\")`", "How a command was called, also a delete that was only written down"], ["`t.name`, `t.web`, `t.listen`", "Another computer, a web server or an open port, played by the proof"]], [2.8, 3.7]),
        p("In the record, `build` can name the program, such as `busybox ash` or `7.4` for PowerShell, the files to copy from a large project, and how many seconds a step may take."),
        h2("Deletes"), p("`rm -r`, `find -delete`, `Remove-Item -Recurse`, `rd /s`, disk tools and `dd` are never carried out, on no computer. The proof looks at `t.calls` to see what would have been deleted. For an empty variable that is the whole answer."),
        p("**The skill refuses a proof** that never runs the flagged line, reports an attack on harmless input, breaks normal use, takes too long, or ends with a mistake of its own."))
chapter("7. Reviewing a fix", p("Each fix comes with a review page, as a pull request or as a file. It is written so you can decide without reading the whole project."),
        table(["Part", "What to look for"], [["What and where", "The weakness, file, line and function"], ["Why it matters", "Does this apply to how you really use the code?"], ["Exact fix and change", "Is this the change you would make?"],
        ["What will behave differently", "Does the script stop now at an error that it always had? Will a job that people need stay away? Does it still run on the oldest shell or PowerShell that you have? Does it need a new image, a change on every machine or a maintenance window? This is the most important part to check"], ["How to undo", "Can you go back quickly?"], ["Checks", "Every line must say Pass"], ["Questions only you can answer", "Answer these before you merge"],
        ["Deeper testing", "Which skill or person should look next"]], [2.1, 4.4]),
        h2("Your choices"), bullets("**Approve and merge** when the fix and its effects are right.", "**Edit** the branch, then run the check again. The old results do not cover your edit.", "**Choose who closes it.** After the fix is tested, a person closes the item. To let the AI do that for this one, add this line to a comment before you merge: `AI final review: close, retest, reopen`.", "**Reject** by closing it, and write the reason in a comment. The finding stays open and is not raised again."),
        h2("What blocks a fix before you see it"), bullets("The defect is hidden from the scanner but still works.", "Normal use or one of your own tests breaks.", "It adds a new finding, or changes unrelated files.", "The explanation is missing or too long.", "The target branch changed since the tests ran."))
chapter("8. Setting up human approval", p("The skill cannot approve or merge. Your repository settings are what make approval mandatory for everyone else."),
        steps("Keep the repository private.", "Turn on branch protection for your main branch, and require at least one review.", "Give the automation its own account or GitHub App, with rights to push branches and open pull requests, and nothing more.", "Do not let that account bypass branch protection."),
        p("**Why a separate account:** GitHub does not let an account approve its own pull request. If the skill uses your token, you can only merge, edit or close."),
        h2("Exceptions"), p("When a person accepts a risk, or decides a finding is wrong, copy `assets/dispositions-template.json`, fill in who, why and until when, and pass it with `--dispositions`. When the date passes, the finding opens again. An agent must not write these entries itself."))
chapter("9. Keeping findings private", p("A finding tells an attacker what to do until it is fixed. The shared exposure guard protects you in two ways."),
        h2("It prevents new leaks"), bullets("Result folders keep themselves out of git.", "A public repository is refused, and so is one that cannot be checked. A person can override this with `--allow-public`."),
        h2("It finds what is already public"), code("cd ../../Workflow_and_Traceability/exposure-guard\npython3 exposure.py files FOLDER\npython3 exposure.py history REPO\npython3 exposure.py account OWNER"),
        h2("If something is already public"), steps("Replace every credential in it first. Copies may already exist.", "Make the repository private, or remove the file.", "Decide whether to rewrite git history. That does not recall copies.", "Record what was exposed, since when, and who was told."),
        p("`account` works only for your own account and organizations, and checks file names only. The guard does not search the wider web, package indexes, container registries or cloud accounts."))
chapter("10. Calling the next skill", p("When a finding needs deeper testing, this skill writes a handoff. The next skill starts only after a person has merged the pull request it depends on."),
        code("cd ../../Workflow_and_Traceability/skill-chaining\npython3 chain.py handoff --evidence EVIDENCE --needs defect-testing:rust \\\n    --reason \"why it is needed\" --out handoffs\npython3 chain.py route --folder handoffs"),
        table(["Answer", "Meaning"], [["`run`", "The next skill may start"], ["`waiting`", "You have not decided the pull request yet"], ["`needs_person`", "That skill does not exist yet, so a person takes it"], ["`stopped`", "It was rejected, merged by a bot, looped, or grew too long"]], [1.5, 5.0]),
        p("`INTERDEPENDENCIES.md` shows every language, logic language, operating system, virtualization platform, peripheral, protocol and conduit in the plan, what each depends on, and which skills are available."))
chapter("11. When something goes wrong", table(["You see", "Do this"], [["`nothing was run, because ...`", "This computer cannot make a private computer. Use Linux with name spaces switched on, or a test computer that a person names"], ["`lines ... never ran`", "The proof does not reach the flagged line. Give the script the arguments, files and answers that lead there"],
        ["`normal_use did not return true`", "The script needs something that is not there. The last run is shown with it. Add the file, or a stand-in for the command"], ["`control reports an attack`", "The test sees an attack where there is none. Fix how it looks for the effect"],
        ["`took longer than ... seconds`", "The script waits for input or a device. Give it one, or set `seconds` in `build`"], ["`Wine works in another way`", "Run this proof on a Windows test computer"], ["No program for this script", "Install it, or name it in `PROOF_PROGRAMS`. `prove.py engines` lists what is here"],
        ["A file in the list of files not read", "Look at it by hand. C shell, `awk` and `sed` are read only partly or not at all"],
        ["`Nothing new` blocked", "The fix added a finding or renamed the function"], ["`Existing tests` blocked", "One of your tests passed before and does not now"], ["Python, VBScript or other files listed as not read", "This skill covers shells, PowerShell, batch files, Tcl and Expect. Give these files to the skill of their language"],
        ["`needs a test, inspection is not enough`", "Write a proof, or give one of the allowed reasons in the record"], ["`is PUBLIC`", "The repository is public. Use a private one"], ["`GitHub refused the reviewer request`", "The reviewer opened the pull request, or has no access"], ["`changed since the tests ran`", "Update the branch from the target and run the check again"]], [2.4, 4.1]))
chapter("12. How well it works, and its limits", h2("What was measured"), table(["What", "Result"], [["Samples of this skill: scripts, units, images, pipelines and rules", "394 planted defects, all found, no false alarm"], ["Proofs in 8 shells, 7 versions of PowerShell, Wine, Tcl and Expect", "45 cases with the expected answer, 7 of them refusals or tests of the private computer"],
        ["57 public projects, reading", "3,321 files with 291,389 commands in a minute and a half. 8 files were read only partly, and each is named"], ["The same projects, 100 findings picked at random", "96 are right. An AI judged them, and no person has checked that yet"], ["98 small bug fixes from the history of 16 of these projects", "About 24 repaired a general mistake that a rule could see. The scan named 8 of them"]], [3.6, 2.9]),
        p("The samples were written together with the checks. They show that the checks work. The public projects show what to expect in your code."),
        h2("What this means for you"), p("**A few findings in a hundred are wrong, and most defects that developers fix later are not found by the scan alone.** Many of those defects are about what the product should do, which no scanner knows, and the scan also missed most of the general ones. That is why the agent also reads the scripts along a list, why each finding needs a proof, and why people review. There is no independent test suite for scripts: the public collection of NIST is in C, C++, Java, PHP and C#."),
        h2("Limits"), bullets("The scanner reads without starting anything. It does not know what a program prints, what your machine looks like, or what the design wants.", "Everything was tested on Linux. **No proof ran in Windows PowerShell or in the `cmd` of Windows**, on macOS, FreeBSD or a device. The chapter on gaps says how to close this.",
        "Services, the registry, tasks, policies, endpoints, brokers and controllers are stand-ins in a proof.", "Safety and plant checks go by names. They do not show that a protection is right.", "`awk`, `sed` and SQL inside of a script are read only for values that are placed in them. Templates are read before their values are filled in.",
        "It opens pull requests on GitHub only. For everything else it writes a patch and a decision form.",
        "The private computer protects yours from the mistakes of a script. It is not made to hold a program that wants to break out, so use a separate machine for code you do not trust.", "A clean result means nothing was found by these methods. It does not mean the scripts have no defects."),
        h2("Independence"), p("The automation that writes a fix also tests it. This does not meet requirements for independent testers, such as SVV-5 Independence of testers in ISA/IEC 62443-4-1. Have different people verify the fixes where that applies."))
gap_chapters(SKILL, 13)
parts = []
for group, title in rules.GROUPS.items():
    rows = [[f"`{k}`", v[1], v[0]] for k, v in rules.RULES.items() if k.startswith(f"SH-{group}-")]
    if rows:
        parts += [h2(title) if parts else p(f"**{title}**"), table(["Check", "Defect", "CWE"], rows, [1.1, 4.4, 1.0])]
chapter("Appendix: automatic checks", p(f"These {len(rules.RULES)} checks run automatically. `references/checks.md` explains how to prove and repair each one. The full scope of the skill is `references/language-surface.md`."), *parts)
build(SKILL, "Shell and PowerShell Security Defect Testing", ["Shell and PowerShell", "Security Defect Testing"],
      ["An AI skill for finding, proving and fixing defects in shell scripts, PowerShell,", "batch files, Tcl and Expect, with a person deciding every fix."], "1.0.0")
