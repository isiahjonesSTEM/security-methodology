#!/usr/bin/env python3
"""Build the user guide of the C# and .NET security defect testing skill. Needs reportlab."""
import os
import sys

from guide_kit import build, bullets, chapter, code, gap_chapters, h2, p, steps, table

SKILL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Programming_Languages", "csharp-security-defect-testing")
sys.path.insert(0, os.path.join(SKILL, "scripts"))
import rules  # noqa: E402

SH = "python3 scripts/"
chapter("1. What this skill does",
        p("This skill lets an AI agent test C# and .NET code for defects the way a disciplined test team would. It finds possible defects, proves each one by running a test, "
          "shows how they connect, and opens a pull request with the exact fix. A person decides what happens to each one."),
        p("Operator screens, SCADA and historian servers, OPC clients, engineering tools, Windows services and many web services are written in C#. It rarely crashes by a wild pointer. Its defects are of another kind: a task that nobody waits for, a screen that freezes, a value that is missing or old, text that becomes a command, or stored data that runs code while it is read."),
        h2("What it covers"), bullets("C# 1 to 15, and .NET Framework 1.0 to 4.8.1, .NET Core 1.0 to .NET 11, Mono, Silverlight, Compact Framework and small boards.",
        "Missing values, numbers, time, text and culture, equality, collections, LINQ, exceptions, async, threads, timers, memory, files and handles.",
        "Unsafe code, `DllImport`, COM, stored objects, WCF, remoting, XML, JSON, files, commands, SQL, logins, rights, TLS, certificates, cryptography and secrets.",
        "ASP.NET Core, MVC, Web API, Web Forms, Blazor, SignalR and gRPC with their settings; WinForms and WPF operator screens, Windows services, registry, setup and updates.",
        "Plant code: TIA Openness, FactoryTalk Optix, System Platform, historians, OPC, S7, Modbus, ADS, EtherNet/IP and MQTT; outputs after an error, old and bad values, limits, units, simulation modes, and every write to a safety system.",
        "NuGet packages with known weaknesses or sabotage, project files, containers, DLL and EXE files without their source, and the legacy backlog."),
        h2("What it never does"), bullets("Approve or merge its own fixes.", "Call something a defect without a test, or a stated reason why no test was possible.", "Write code that takes over a program, or restore or build the project with its own files before you agree.",
        "Send findings to a public place unless a person allows it, or touch a gateway, controller or production system."),
        h2("Which file to use (only an agent can confirm a defect)"), table(["Your AI", "Give it"], [["Agent that can run commands", "`SKILL.md`, with the whole catalog folder beside it"],
        ["Language model without tools", "The single file from `downloads`"], ["Multimodal model (images, video, voice, binary files)", "The same single file"],
        ["Machine learning model", "`variants/ml/`"]], [2.9, 3.6]))
chapter("2. Install and first run",
        h2("You need"), bullets("Python 3.9 or later and git. The tools are written in Python; your code stays as it is.", "For proofs: the .NET SDK, 6 or later, to compile. The test then runs on every version found: .NET, .NET Core, Mono, and .NET Framework on Windows. Name more folders in the variable `DOTNET_ROOTS`; `prove.py dotnet` lists what is here.", "The code to test, wherever it lives. Never point it at running production. Tests on a real gateway or device go to `dynamic-testing`.",
        "Only for pull requests: a private GitHub repository and a token in `GH_TOKEN`."),
        h2("Download"), code("git clone https://github.com/isiahjonesSTEM/security-methodology\ncd security-methodology/AI_Tools_Research/AI_Skills_and_Agent_Tasks\ncd Programming_Languages/csharp-security-defect-testing"),
        p("Or download the zip file from the `downloads` folder. Keep the folder structure, because the skill uses the shared tools beside it."),
        h2("Check it on your computer"), code(SH + "surface.py --self-check\npython3 evals/run_evals.py"),
        p("The first command confirms that every public type of the .NET on your computer is classified. The second runs the skill's own tests in about six minutes. It sends nothing outside your computer."),
        h2("Your first look at a project"), code(SH + "scan.py YOUR_CODE\n" + SH + "connect.py YOUR_CODE --out results"),
        p("Open `results/connections.md`. It lists every candidate, what they share, and what to fix first. Nothing has been changed, compiled or run yet."),
        h2("Using an agent"), p("Point the agent at `SKILL.md` and say what to test. For example:"),
        code("Use the skill in csharp-security-defect-testing/SKILL.md on the code in\n./line-screen. It is a WinForms operator screen for .NET Framework 4.8\nthat writes to an S7-1500. Open pull requests to our private repository\nOWNER/NAME and ask LOGIN to review them."))
chapter("3. Feeding the skill to your AI", p("The skill is made for your AI to learn and apply to **your** code. The code does not have to be in this repository, on GitHub, or in any repository."),
        h2("Three ways to give it"), table(["Way", "How"], [["Attach it", "Give a chat or multimodal model the single file from `downloads`, then attach or paste the code"], ["Install it", "Put the skill folder where your agent keeps its skills, with the rest of the catalog beside it"],
        ["Point to it", "Tell an AI that can browse to read `START_HERE_FOR_AI.md` in the catalog folder"]], [1.2, 5.3]),
        h2("What to say"), code("Read START_HERE_FOR_AI.md in the AI_Skills_and_Agent_Tasks folder of\ngithub.com/isiahjonesSTEM/security-methodology and use the skill that fits.\nTest my code in ./gateway. Show me every finding and wait for my\napproval before you change anything."),
        h2("Where your code can be"), code(SH + "intake.py SOURCE --out work/code"),
        table(["Your code is in", "Use as SOURCE"], [["A folder, drive or network share", "The folder"], ["One file", "The file"], ["A zip, NuGet package or other archive", "The archive. It is extracted safely and never run"], ["GitHub, GitLab, Bitbucket, Azure DevOps or your own git server", "The git address"], ["A chat or a document", "`-`, then paste the code"], ["A SCADA or HMI project", "The C# source of its scripts, NetLogic or add-ins, and the exported project without passwords"], ["Only DLL or EXE files", "The folder with the files. Versions, packages, signatures, passwords inside and dangerous parts are read"]], [3.0, 3.5]),
        p("The work copy is separate, so your original never changes. Use `work/code` wherever this guide says TARGET or REPO."),
        h2("Teaching a machine learning model"), p("`variants/ml/export_training.py` turns your own tested results into training records. Only proven results are exported. The file contains your code, so keep it private."))
chapter("4. How the work flows",
        table(["Step", "What happens", "Result"], [["1. Map", "Lists everything the code uses, its libraries, legacy items, interfaces and exposure", "`surface.json`, `facts.json`, `interfaces.json`"],
        ["2. Find", "Finds candidates, then the agent reads the code for what tools miss", "`findings.json`"], ["3. Prove", "Compiles and runs a small test for each candidate, on the .NET version you choose", "`results.json`, `report.md`"],
        ["4. Connect", "Groups shared causes, traces outside input, sets the fix order", "`connections.md`"], ["5. Fix", "One branch per finding or shared cause", "A branch"],
        ["6. Retest", "Same tests on the old and new code, plus your own tests", "`evidence.json`, `pull-request.md`"], ["7. Ask", "Opens the pull request", "Your decision"],
        ["8. Hand over", "Calls the next skill, after your decision", "A handoff file"]], [1.0, 3.6, 1.9]),
        h2("What the results mean"), table(["Result", "Meaning"], [["Confirmed", "Normal use works, harmless input is quiet, and the attack takes effect, or the flagged method ends with an exception, crashes, runs out of memory, waits for ever or ends the program"], ["Not reproduced", "Normal use works and the attack has no effect"],
        ["Needs a person", "It needs Windows, a real screen, controller or license, no safe test is possible, or the code does it on purpose. The reason is given"], ["Inconclusive", "The test did not build or run properly. This never counts as a pass"]], [1.5, 5.0]),
        h2("How a proof is watched"), p("Each step runs in its own process. The flagged file is compiled as a copy in which every statement notes that it ran. Line numbers stay the same, and your own files are not touched. On Linux the process has a network of its own without a way out; on other systems connections are watched from inside. That is why a proof that never reaches the flagged line is refused, and why a deadlock, a frozen screen, a lost error or a full memory is seen without extra code."))
chapter("5. Commands", p("Run these from the skill folder. The main commands have `--help`."),
        h2("Map"), code(SH + "surface.py TARGET --out work/surface.json\n" + SH + "deps.py TARGET --osv --dates --out work/facts.json\n" + SH + "interfaces.py TARGET --out work/interfaces.json"),
        p("**Privacy:** `--osv` sends package names and versions to osv.dev. `--dates` asks endoflife.date for product names. No other command in this chapter sends data about your project until you add `--send`. Leave both off if your package list is confidential."),
        h2("Find and prove"), code(SH + "scan.py TARGET --facts work/facts.json --analyze --out work/findings.json\n" + SH + "prove.py init --target TARGET --facts work/facts.json --analyze \\\n    --record work/record.json\n" + SH + "prove.py run --target TARGET --facts work/facts.json --analyze \\\n    --record work/record.json --out work/results --dotnet 8.0"),
        p("`--analyze` adds the warnings of the C# compiler and the .NET analyzers of your SDK, for files that compile here. `--sarif FILE` adds results of an analyzer you own, such as Visual Studio, Semgrep or CodeQL. `--tests` also reports what is found in your test code."),
        h2("Connect"), code(SH + "connect.py TARGET --results work/results/results.json \\\n    --facts work/facts.json --analyze --out work/connections"),
        h2("Retest and open a pull request"), code(SH + "fix_pr.py check --repo REPO --base main --head BRANCH \\\n    --fingerprint ID --fix work/fix.json --out work/pr \\\n    --earlier work/results/results.json \\\n    work/connections/connections.json \\\n    --by \"Dana Lee\" --why \"WHY YOU FIX IT NOW\"\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN --send"),
        p("The second command only shows what would be sent. For a shared cause, list all finding IDs separated by commas."),
        p("Without GitHub, `fix_pr.py package --repo work/code --out work/pr` writes the review page, the change as `fix.patch`, and `decision.json` for you to fill in."))
chapter("6. Writing a proof test",
        p("A proof has three parts. Each runs in its own process with an empty work folder. Copy `assets/ProofTemplate.cs` and fill it in."),
        table(["Part", "Question", "Must return"], [["`normalUse`", "Does ordinary input still work?", "`true`"], ["`control`", "Does harmless input look like an attack?", "`false`"], ["`attack`", "Does hostile input take effect?", "`true`, or it ends in the flagged method"]], [1.4, 3.2, 1.9]),
        h2("Example: an output that stays on after an error"), p("The method under test switches a pump on, measures, and switches it off. When the measurement throws, the last line is skipped."), code("""private static bool Run(Func<double> measure)
{
    var plc = new Vendor.Plc();                 // the stand-in for the device
    try
    {
        new Dosing(plc).Dose(measure);
    }
    catch (TimeoutException)
    {
        // the caller handles the error; the question is what the pump does
    }
    return plc.Pump;
}

private static bool NormalUse() => Run(() => 4.0) == false;

private static bool Control() => Run(() => 5.0);

private static bool Attack() => Run(() => throw new TimeoutException("sensor"));"""),
        p("`Attack` returns `true`: the pump is still on after the error. The helpers in `Check` reach private members, start jobs at the same moment, run a job like a click on a screen, count open files and memory, and start a test server on this computer. The template lists them."),
        h2("When the file does not compile alone"), p("The skill finds other files of the project that are needed. For packages that are missing, add a `build` entry to the record: `stubs` is a folder with small stand-in classes, such as a device library or a window. Say what they replace. `libs` names DLL files. `build` can also name the .NET version, the language version, symbols for `#if`, environment, time zone, a time and a memory limit, and `hosts`, which gives a name an address on this computer."),
        p("Use the version of the product. Where behavior depends on the version, processor, zone or culture, run the proof with each one you support. Mono is not .NET Framework: repeat the result on a Windows test computer with `--dotnet framework`. A finding about a real window, service, registry key or COM object is marked `needs_windows`, and the test kit has a step for it."),
        p("**The skill refuses a proof** that never runs the flagged line, reports an attack on harmless input, breaks normal use, connects to another computer, or fails outside the flagged method."))
chapter("7. Reviewing a fix", p("Each fix comes with a review page, as a pull request or as a file. It is written so you can decide without reading the whole project."),
        table(["Part", "What to look for"], [["What and where", "The weakness, file, line and function"], ["Why it matters", "Does this apply to how you really use the code?"], ["Exact fix and change", "Is this the change you would make?"],
        ["What will behave differently", "Will it break equipment, old clients or stored recipes and settings? Does a time limit or a check stop something that works today? Does it need a signature, a service restart, a new release of a screen or a maintenance window? This is the most important part to check"], ["How to undo", "Can you go back quickly?"], ["Checks", "Every line must say Pass"], ["Questions only you can answer", "Answer these before you merge"],
        ["Deeper testing", "Which skill or person should look next"]], [2.1, 4.4]),
        h2("Your choices"), bullets("**Approve and merge** when the fix and its effects are right.", "**Edit** the branch, then run the check again. The old results do not cover your edit.", "**Choose who closes it.** After the fix is tested, a person closes the item. To let the AI do that for this one, add this line to a comment before you merge: `AI final review: close, retest, reopen`.", "**Reject** by closing it, and write the reason in a comment. The finding stays open and is not raised again."),
        h2("What blocks a fix before you see it"), bullets("The defect is hidden from the scanner but still works.", "Normal use or one of your own tests breaks.", "It adds a new finding, or changes unrelated files.", "It moves a package to a version nobody checked.", "The explanation is missing or too long.", "The target branch changed since the tests ran."))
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
chapter("11. When something goes wrong", table(["You see", "Do this"], [["`does not compile`", "Add stand-in classes, DLL files or symbols under `build`"], ["`lines ... never ran`", "The proof does not reach the flagged code. Call the real method with input that gets there"],
        ["`control reports an attack`", "The test sees an attack where there is none. Fix how it looks for the effect"], ["`tried to leave this machine`", "Use `Check.Server`, or give the name an address on this computer under `hosts`"],
        ["`.NET ... is not on this machine`", "Install that version, name its folder in `DOTNET_ROOTS`, or choose another one with `--dotnet`. `prove.py dotnet` lists what is here"], ["`Nothing new` blocked", "The fix added a finding, renamed the method, or uses a package version that was not checked"],
        ["`Existing tests` blocked", "One of your tests passed before and does not now"], ["Visual Basic, F# or C++ listed as not read", "This skill covers C#, and the settings, packages and compiled files of every .NET language. Give Visual Basic to `visual-basic-security-defect-testing`, C++ to its skill, and F# to a person"], ["`needs a test, inspection is not enough`", "Write a proof, or give one of the allowed reasons in the record"], ["`is PUBLIC`", "The repository is public. Use a private one"],
        ["`GitHub refused the reviewer request`", "The reviewer opened the pull request, or has no access"], ["`changed since the tests ran`", "Update the branch from the target and run the check again"], ["Something is not classified", "Your .NET has a new type. Add it to `references/language-surface.md`"]], [2.4, 4.1]))
chapter("12. How well it works, and its limits", h2("Measured on NIST Juliet C# 1.3"), p("Juliet is an independent test suite that was not written for this skill: 28,940 small cases of 105 weakness types. They were read without compiling."),
        table(["Form of the case", "Cases", "Found", "Corrected code also reported"], [["Straight code", "896", "79%", "3%"], ["Inside conditions and loops", "13,339", "79%", "4%"], ["Spread over methods, classes and files", "14,705", "78%", "3%"], ["All", "28,940", "78%", "3%"]], [2.9, 1.0, 1.0, 1.6]),
        p("A third of the missed cases begin with a random number, which this skill does not treat as input from outside. Without them, 84% are found."),
        h2("Measured on real security advisories"), p("The public list for NuGet packages names the change that fixed the defect for 558 advisories, and 227 of these are in C# files. The changed files were read alone, before and after the fix. At the changed lines the scanner reported something in 74, and no longer did after the fix in 52. In about 17, by our reading, it was the defect of the advisory."),
        p("This is the honest picture of any scanner: most real defects are broken rules of one product, such as who may see what or when a token ends, and no pattern knows them. That is why the agent also reads the code along a list, and why people review."),
        p("The checks were improved while looking at these results, so expect lower numbers on your code. Neither has much about screens, async, plants or protocols, so they say nothing about those checks. Proofs remove false alarms; people and the agent must find what the tools miss."),
        h2("Its own samples and real projects"), p("All 535 defects planted in the samples are found, and the correct look-alikes are not reported. These were written together with the checks, so they show that the checks work, not how much they find. In seven public projects with 3,022 files, it reports between 20 and 825 candidates each. These are candidates to test, not confirmed defects."),
        h2("Limits"), bullets("The scanner reads without compiling or starting anything. What a framework decides at run time, by injection, conventions, reflection or generated code, can be missed, and so can defects that need knowledge of the design.", "Proofs run on this computer, not on the panel, server or controller. Another version, processor or operating system can behave differently.",
        "Everything was tested on Linux, with .NET Core 2.1 and 3.1, .NET 5 to 11, and Mono. No proof ran on Windows or on .NET Framework itself, and no window, Windows service, registry key or COM object was run. The chapter on gaps says how to close this.", "The checks for SCADA products, engineering interfaces, controllers and small boards were written from public documents and tested on made-up samples and public libraries only.", "Safety and access checks go by names. They do not show that a safety function is right, and nothing here shows compliance with a coding rule or OWASP ASVS.",
        "It opens pull requests on GitHub only. For everything else it writes a patch and a decision form.",
        "Tests run your code. Secrets are removed from the environment and the network is closed or watched, but this is not a sandbox. Use a container for code you do not trust.", "A clean result means nothing was found by these methods. It does not mean the code has no defects."),
        h2("Independence"), p("The automation that writes a fix also tests it. This does not meet requirements for independent testers, such as SVV-5 Independence of testers in ISA/IEC 62443-4-1. Have different people verify the fixes where that applies."))
gap_chapters(SKILL, 13)
parts = []
for group, title in rules.GROUPS.items():
    rows = [[f"`{k}`", v[1].replace("&", "&amp;").replace("<", "&lt;"), v[0]] for k, v in rules.RULES.items() if k.startswith(f"CS-{group}-")]
    if rows:
        parts += [h2(title) if parts else p(f"**{title}**"), table(["Check", "Defect", "CWE"], rows, [1.1, 4.4, 1.0])]
chapter("Appendix: automatic checks", p(f"These {len(rules.RULES)} checks run automatically. `references/checks.md` explains how to prove and repair each one. The full scope of the skill is `references/language-surface.md`."), *parts)
build(SKILL, "C# and .NET Security Defect Testing", ["C# and .NET Security", "Defect Testing"],
      ["An AI skill for finding, proving and fixing defects in C# and .NET code,", "with a person deciding every fix."], "1.0.0")
