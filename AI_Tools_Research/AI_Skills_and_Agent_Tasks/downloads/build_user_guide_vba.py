#!/usr/bin/env python3
"""Build the user guide of the Visual Basic and VBA security defect testing skill. Needs reportlab."""
import os
import sys

from guide_kit import build, bullets, chapter, code, gap_chapters, h2, p, steps, table

SKILL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Programming_Languages", "visual-basic-security-defect-testing")
sys.path.insert(0, os.path.join(SKILL, "scripts"))
import rules  # noqa: E402

SH = "python3 scripts/"
chapter("1. What this skill does",
        p("This skill lets an AI agent test Visual Basic, VBA and VBScript code for defects the way a disciplined test team would. It finds possible defects, proves each one by running a test, "
          "shows how they connect, and opens a pull request with the exact fix. A person decides what happens to each one."),
        p("Operator screens, test benches, reports, recipes and many engineering workbooks run on this code, often for 20 years and without a second look. It rarely crashes loudly. One `On Error Resume Next` hides the failed line, and the program goes on with an old or empty value."),
        h2("What it covers"), bullets("Visual Basic 1 to 6 with forms and project files, VBA in Office and HMI products, VBScript, classic ASP, HTA, and Visual Basic .NET.",
        "Empty and missing values, Variants, 16-bit numbers, rounding, time and country settings, hidden errors, COM objects, files, events, Windows calls.",
        "Commands, SQL, paths, formulas and pages built from text of others; network, TLS, ciphers, secrets, logins and records.",
        "Office files, read without Office: macros, hidden modules, links, connections, passwords and signatures. Engineering workbooks: broken formulas, typed-over numbers, mixed units, workbooks that decide about safety limits.",
        "Scripts in WinCC, iFIX, FactoryTalk View, CIMPLICITY and others; serial, Winsock, DDE, OPC and Modbus; every write to a safety system, a bypass or a force.",
        "The legacy backlog: VBScript, Visual Basic 6 and its parts, compiled programs without source, project and setup files."),
        h2("What it never does"), bullets("Approve or merge its own fixes.", "Call something a defect without a test, or a stated reason why no test was possible.", "Open an Office file, script or program of yours to look at it. It reads the files without starting them.", "Start a command that your code wants to start. It writes the command down.",
        "Send findings to a public place unless a person allows it, or write to a tag, controller or production system."),
        h2("Which file to use (only an agent can confirm a defect)"), table(["Your AI", "Give it"], [["Agent that can run commands", "`SKILL.md`, with the whole catalog folder beside it"],
        ["Language model without tools", "The single file from `downloads`"], ["Multimodal model (images, video, voice, binary files)", "The same single file"],
        ["Machine learning model", "`variants/ml/`"]], [2.9, 3.6]))
chapter("2. Install and first run",
        h2("You need"), bullets("Python 3.9 or later and git. The tools are written in Python; your code stays as it is.", "For proofs, what fits your code: LibreOffice for VBA and Visual Basic 6, Windows or Wine for VBScript, the .NET SDK, 6 or later, for Visual Basic .NET. `prove.py engines` lists what is here.", "The code to test, wherever it lives. Never point it at running production. Tests on a real screen or device go to `dynamic-testing`.",
        "Only for pull requests: a private GitHub repository and a token in `GH_TOKEN`."),
        h2("Download"), code("git clone https://github.com/isiahjonesSTEM/security-methodology\ncd security-methodology/AI_Tools_Research/AI_Skills_and_Agent_Tasks\ncd Programming_Languages/visual-basic-security-defect-testing"),
        p("Or download the zip file from the `downloads` folder. Keep the folder structure, because the skill uses the shared tools beside it."),
        h2("Check it on your computer"), code(SH + "surface.py --self-check\npython3 evals/run_evals.py"),
        p("The first command confirms that every word of the language is classified. The second runs the skill's own tests in about five minutes. It sends nothing outside your computer."),
        h2("Your first look at a project"), code(SH + "scan.py YOUR_CODE\n" + SH + "connect.py YOUR_CODE --out results"),
        p("Open `results/connections.md`. It lists every candidate, what they share, and what to fix first. Nothing has been changed, opened or run yet."),
        h2("Using an agent"), p("Point the agent at `SKILL.md` and say what to test. For example:"),
        code("Use the skill in visual-basic-security-defect-testing/SKILL.md on\n./dosing. It has a workbook with macros that calculates recipes, and the\nVBScript of a WinCC screen that writes them to a PLC. Open pull requests\nto our private repository OWNER/NAME and ask LOGIN to review them."))
chapter("3. Feeding the skill to your AI", p("The skill is made for your AI to learn and apply to **your** code. The code does not have to be in this repository, on GitHub, or in any repository."),
        h2("Three ways to give it"), table(["Way", "How"], [["Attach it", "Give a chat or multimodal model the single file from `downloads`, then attach or paste the code"], ["Install it", "Put the skill folder where your agent keeps its skills, with the rest of the catalog beside it"],
        ["Point to it", "Tell an AI that can browse to read `START_HERE_FOR_AI.md` in the catalog folder"]], [1.2, 5.3]),
        h2("What to say"), code("Read START_HERE_FOR_AI.md in the AI_Skills_and_Agent_Tasks folder of\ngithub.com/isiahjonesSTEM/security-methodology and use the skill that fits.\nTest my code in ./dosing. Show me every finding and wait for my\napproval before you change anything."),
        h2("Where your code can be"), code(SH + "intake.py SOURCE --out work/code"),
        table(["Your code is in", "Use as SOURCE"], [["A folder, drive or network share", "The folder"], ["One file", "The file"], ["A workbook or other Office file", "The file. Macros and formulas are read without Office"], ["A zip or other archive", "The archive. It is extracted safely and never run"], ["GitHub, GitLab, Bitbucket, Azure DevOps or your own git server", "The git address"], ["A chat or a document", "`-`, then paste the code"], ["An Access database", "Its modules, forms and reports, exported as text"], ["An HMI or SCADA project", "Its scripts and pictures, exported as text or XML, without passwords"], ["Only EXE, DLL or OCX files", "The folder with the files. The version of Visual Basic, protections, signature and passwords inside are read"]], [3.0, 3.5]),
        p("The work copy is separate, so your original never changes. Use `work/code` wherever this guide says TARGET or REPO."),
        h2("Teaching a machine learning model"), p("`variants/ml/export_training.py` turns your own tested results into training records. Only proven results are exported. The file contains your code, so keep it private."))
chapter("4. How the work flows",
        table(["Step", "What happens", "Result"], [["1. Map", "Lists everything the code uses, its interfaces and exposure", "`surface.json`, `interfaces.json`"],
        ["2. Find", "Finds candidates, then the agent reads the code for what tools miss", "`findings.json`"], ["3. Prove", "Runs a small test for each candidate, in the engine that fits the code", "`results.json`, `report.md`"],
        ["4. Connect", "Groups shared causes, traces outside input, sets the fix order", "`connections.md`"], ["5. Fix", "One branch per finding or shared cause", "A branch"],
        ["6. Retest", "Same tests on the old and new code, plus your own tests", "`evidence.json`, `pull-request.md`"], ["7. Ask", "Opens the pull request", "Your decision"],
        ["8. Hand over", "Calls the next skill, after your decision", "A handoff file"]], [1.0, 3.6, 1.9]),
        h2("What the results mean"), table(["Result", "Meaning"], [["Confirmed", "Normal use works, harmless input is quiet, and the attack takes effect, or the flagged procedure ends with an error, never comes to an end, or ends the whole program"], ["Not reproduced", "Normal use works and the attack has no effect"],
        ["Needs a person", "It needs Office, Windows, a real screen, controller or license, no safe test is possible, or the code does it on purpose. The reason is given"], ["Inconclusive", "The test did not run properly, or this engine calculates in another way than the one of Microsoft. This never counts as a pass"]], [1.5, 5.0]),
        h2("How a proof is watched"), p("Each step runs in its own process and an empty folder. The flagged code goes in as a copy in which every statement notes that it ran, and your own files are not touched. Message boxes, typed input and commands are replaced and written down. Tags, controls, sheets and Windows calls need a stand-in from the proof. On Linux the process has a network of its own without a way out. That is why a proof that never reaches the flagged line is refused, and why a hidden error, an endless loop or an early end is seen without extra code."),
        h2("Which engine runs your code"), table(["Code", "Runs in", "Remember"], [["VBA, Visual Basic 1 to 6", "LibreOffice, in its VBA mode", "Not the language of Microsoft: it does not stop when a calculation passes 32767, and rounds in another way in hidden conversions"],
        ["VBScript, classic ASP", "The script host of Windows, or of Wine on Linux", "Wine differs in a few functions"], ["Visual Basic .NET", "The .NET version you choose", "`My` and windows need a stand-in"]], [1.7, 2.0, 2.8]),
        p("For the checks where the engine matters, a test without an effect is never counted as \"not reproduced\". Take it to Office with `prove.py export`, as the chapter on writing a proof shows."))
chapter("5. Commands", p("Run these from the skill folder. The main commands have `--help`."),
        h2("Map"), code(SH + "surface.py TARGET --out work/surface.json\n" + SH + "interfaces.py TARGET --out work/interfaces.json"),
        p("**Privacy:** no command in this chapter sends data about your project until you add `--send`."),
        h2("Find and prove"), code(SH + "scan.py TARGET --analyze --out work/findings.json\n" + SH + "prove.py init --target TARGET --analyze \\\n    --record work/record.json\n" + SH + "prove.py run --target TARGET --analyze \\\n    --record work/record.json --out work/results"),
        p("`--analyze` adds the warnings of the Visual Basic .NET compiler of your SDK, for files that compile here. `--sarif FILE` adds results of an analyzer you own. `--tests` also reports what is found in your test code."),
        h2("Connect"), code(SH + "connect.py TARGET --results work/results/results.json \\\n    --analyze --out work/connections"),
        h2("Retest and open a pull request"), code(SH + "fix_pr.py check --repo REPO --base main --head BRANCH \\\n    --fingerprint ID --fix work/fix.json --out work/pr \\\n    --earlier work/results/results.json \\\n    work/connections/connections.json \\\n    --by \"Dana Lee\" --why \"WHY YOU FIX IT NOW\"\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN --send"),
        p("The second command only shows what would be sent. For a shared cause, list all finding IDs separated by commas."),
        p("Without GitHub, `fix_pr.py package --repo work/code --out work/pr` writes the review page, the change as `fix.patch`, and `decision.json` for you to fill in."))
chapter("6. Writing a proof test",
        p("A proof has three parts. Each runs in its own process with an empty work folder. Copy the template that fits your code from `assets` and fill it in: `ProofTemplate.bas`, `ProofTemplate.vbs` or `ProofTemplate.vb`."),
        table(["Part", "Question", "Must return"], [["`NormalUse`", "Does ordinary input still work?", "`True`"], ["`Control`", "Does harmless input look like an attack?", "`False`"], ["`Attack`", "Does hostile input take effect?", "`True`, or it ends in the flagged procedure"]], [1.4, 3.2, 1.9]),
        h2("Example: a valve that stays open after an error"), p("The macro under test opens a valve, waits for the dose, and closes it. When the dose is refused with an error, the last line is skipped. `TankOpen` is a variable of the project that shows the state."), code("""Public Function NormalUse() As Boolean
    Dose 5
    NormalUse = Not TankOpen
End Function

Public Function Control() As Boolean
    Dose 6
    Control = TankOpen
End Function

Public Function Attack() As Boolean
    On Error Resume Next        ' the caller handles the error;
    Dose 101                    ' the question is what the valve does
    Attack = TankOpen
End Function"""),
        p("`Attack` returns `True`: the valve is still open after the error."),
        h2("Stand-ins for the world outside"), p("A proof has no sheet, form, tag or device. Give each one an answer whose name begins with `Stand_`. The skill says which ones are missing."), code("""Private sheet As New Stand_Sheet             ' from assets/Stand_Sheet.cls

Public Function Stand_Worksheets(ByVal name As String) As Object
    Set Stand_Worksheets = sheet
End Function

Public Function Stand_GetTickCount() As Long ' a call of Windows
    Stand_GetTickCount = 5000
End Function"""),
        table(["In the proof", "What it does"], [["`ProofAnswer = \"50\"`", "What the next `InputBox` gives back"], ["`ProofSaid(\"Shell\")`", "The commands that the code wanted to start. Also `\"MsgBox\"`, `\"SendKeys\"`, and `\"Page\"` for web pages"], ["`ProofRequest.Put \"name\", \"Eva\"`", "What the visitor of a page sends"], ["`Script_Main`", "Runs the part of a script that stands outside of procedures"]], [2.6, 3.9]),
        p("Name files with stand-in classes under `stubs` in the `build` entry of the record, and say what they replace. For Visual Basic .NET, `build` can also name the .NET version, symbols, DLL files and addresses of this computer."),
        h2("The same proof in Office or Visual Basic 6"), code(SH + "prove.py export --target TARGET \\\n    --record work/record.json --out work/office"),
        steps("Copy `work/office` to a test computer. Never use one that controls equipment.", "Open an empty workbook, press Alt+F11, and import all files of one folder. In Visual Basic 6, add them to an empty project.", "Run `ProofNormalUse`, `ProofControl` and `ProofAttack`.", "Copy the three files `proof-*.txt` from the folder of temporary files back into the same folder."),
        code(SH + "prove.py read --target TARGET \\\n    --record work/record.json --out work/office"),
        p("`read` turns the three files into a result like any other."),
        p("**The skill refuses a proof** that never runs the flagged line, reports an attack on harmless input, breaks normal use, connects to another computer, needs a part that nobody answered for, or fails outside the flagged procedure."))
chapter("7. Reviewing a fix", p("Each fix comes with a review page, as a pull request or as a file. It is written so you can decide without reading the whole project."),
        table(["Part", "What to look for"], [["What and where", "The weakness, file, line and function"], ["Why it matters", "Does this apply to how you really use the code?"], ["Exact fix and change", "Is this the change you would make? Changes of macros inside of a workbook are shown line by line, and other changed parts of the file are named"],
        ["What will behave differently", "Will it break equipment, a report that people need, or stored recipes? Do errors show now that nobody ever saw? Does a number change? Does it need a signature, a new template on every computer, a new release of a screen or a maintenance window? This is the most important part to check"], ["How to undo", "Can you go back quickly?"], ["Checks", "Every line must say Pass"], ["Questions only you can answer", "Answer these before you merge"],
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
chapter("11. When something goes wrong", table(["You see", "Do this"], [["`the proof needs Stand_...`", "Add a function, variable or class with that name to the proof. It answers for the part from outside"], ["`lines ... never ran`", "The proof does not reach the flagged code. Call the real procedure with input that gets there"],
        ["`the engine cannot read the copy`", "LibreOffice does not know a statement in the flagged code or the proof. Look for a word of the product, and give it a stand-in; else use `export`"], ["`is not the engine of Microsoft`", "This check depends on how Microsoft calculates. Use `export`, and run the proof in Office"],
        ["`control reports an attack`", "The test sees an attack where there is none. Fix how it looks for the effect"], ["`does not compile`", "Visual Basic .NET: add stand-in classes, DLL files or symbols under `build`"], ["`tried to leave this machine`", "Use `Check.Server`, or give the name an address on this computer under `hosts`"],
        ["`no LibreOffice`, `no script host`", "Install it, or run this part on a computer that has it. `prove.py engines` lists what is here"], ["A file in the list of files not read", "Export it as text from its product. Encrypted workbooks need a copy without the password, in a private place"],
        ["`Nothing new` blocked", "The fix added a finding or renamed the procedure"], ["`Existing tests` blocked", "One of your tests passed before and does not now"], ["C#, PowerShell or batch files listed as not read", "This skill covers Visual Basic. Give C# to `csharp-security-defect-testing`, and PowerShell and batch files to `shell-powershell-security-defect-testing`"],
        ["`needs a test, inspection is not enough`", "Write a proof, or give one of the allowed reasons in the record"], ["`is PUBLIC`", "The repository is public. Use a private one"], ["`GitHub refused the reviewer request`", "The reviewer opened the pull request, or has no access"], ["`changed since the tests ran`", "Update the branch from the target and run the check again"]], [2.4, 4.1]))
chapter("12. How well it works, and its limits", h2("What was measured"), table(["What", "Result"], [["Samples of this skill: source, forms, pages, project and setup files", "425 planted defects, all found, no false alarm"], ["Workbooks, Office files and compiled programs made for the test", "35 with one mistake each, all found"], ["Proofs in four engines", "56 cases with the expected answer, 15 of them refusals"],
        ["46 public projects, reading", "36,226 procedures in four minutes. 106 of 7,340 code parts were read only partly, and each is named"], ["46 public projects, 100 findings picked at random", "87 are right. An AI judged them, and no person has checked that yet"], ["154 small bug fixes from the history of 12 public projects", "About 32 repaired a general mistake that a rule could see. The scan named 3 of them"]], [3.6, 2.9]),
        p("The samples were written together with the checks. They show that the checks work. The public projects show what to expect in your code."),
        h2("What this means for you"), p("**About one finding in eight is wrong, and most defects that developers fix later are not found by the scan alone.** Many of those defects break a rule of one product, which no scanner knows, and the scan also missed most of the general ones. That is why the agent also reads the code along a list, why each finding needs a proof, and why people review. There is no independent test suite for Visual Basic: the public collection of NIST is in C, C++, Java, PHP and C#."),
        h2("Limits"), bullets("The scanner reads without starting anything. What Office, Windows or an HMI does by itself can be missed, and so can defects that need knowledge of the design.", "Everything was tested on Linux. **No proof ran in Microsoft Office, Visual Basic 6, the script host of Microsoft or .NET Framework.** The chapter on gaps says how to close this.",
        "The checks for HMI and SCADA products were written from public documents and tried on made-up samples and a few public examples only.", "Safety and access checks go by names. They do not show that a safety function, or a calculation in a workbook, is right.", "Access databases, encrypted files and the project databases of HMI products cannot be read. Each file that was not read is named.",
        "It opens pull requests on GitHub only. For everything else it writes a patch and a decision form. Macros inside of an Office file are changed by a person in the editor.",
        "Tests run your code. Commands are never started, secrets are removed from the environment and the network is closed or watched, but this is not a sandbox. Use a container for code you do not trust.", "A clean result means nothing was found by these methods. It does not mean the code has no defects."),
        h2("Independence"), p("The automation that writes a fix also tests it. This does not meet requirements for independent testers, such as SVV-5 Independence of testers in ISA/IEC 62443-4-1. Have different people verify the fixes where that applies."))
gap_chapters(SKILL, 13)
parts = []
for group, title in rules.GROUPS.items():
    rows = [[f"`{k}`", v[1], v[0]] for k, v in rules.RULES.items() if k.startswith(f"VB-{group}-")]
    if rows:
        parts += [h2(title) if parts else p(f"**{title}**"), table(["Check", "Defect", "CWE"], rows, [1.1, 4.4, 1.0])]
chapter("Appendix: automatic checks", p(f"These {len(rules.RULES)} checks run automatically. `references/checks.md` explains how to prove and repair each one. The full scope of the skill is `references/language-surface.md`."), *parts)
build(SKILL, "Visual Basic and VBA Security Defect Testing", ["Visual Basic and VBA", "Security Defect Testing"],
      ["An AI skill for finding, proving and fixing defects in Visual Basic, VBA and VBScript,", "with a person deciding every fix."], "1.0.0")
