#!/usr/bin/env python3
"""Build the user guide of the Go security defect testing skill. Needs reportlab."""
import os
import sys

from guide_kit import build, bullets, chapter, code, gap_chapters, h2, p, steps, table

SKILL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Programming_Languages", "go-security-defect-testing")
sys.path.insert(0, os.path.join(SKILL, "scripts"))
import rules  # noqa: E402

SH = "python3 scripts/"
chapter("1. What this skill does",
        p("This skill lets an AI agent test Go code for defects the way a disciplined test team would. It finds possible defects, proves each one by running a test, "
          "shows how they connect, and opens a pull request with the exact fix. A person decides what happens to each one."),
        p("Protocol gateways, message brokers, edge and cloud agents, SCADA servers, historians and many tools around a plant are written in Go. The language keeps memory safe, so its defects are of another kind: an error that nobody reads, one panic that ends every connection at once, a goroutine that never ends, two goroutines that change one value, or a missing field that looks like a real zero."),
        h2("What it covers"), bullets("Go 1.0 to 1.27 with every package of the standard library, TinyGo and small devices, and Go that calls C.",
        "Lost errors, panics, nil, numbers, text, time, slices and maps, methods and `defer`, JSON and other stored data.",
        "Goroutines, channels, locks, context, files, connections, memory, unsafe code, reflection and plugins.",
        "Paths, archives, commands, SQL, web servers, gRPC, WebSocket, logins, rights, TLS, SSH, cryptography, secrets and logs.",
        "Plant code: Modbus, OPC UA, S7, BACnet, EtherNet/IP, IEC 104, DNP3, MQTT, SNMP, serial and CAN; quality, age, units and limits of values; what the outputs do after a panic or a lost connection; every write to a safety system, a bypass or a force.",
        "Modules with known weaknesses or sabotage, replaced and taken back versions, builds, containers, services, compiled programs without their source, and the legacy backlog."),
        h2("What it never does"), bullets("Approve or merge its own fixes.", "Call something a defect without a test, or a stated reason why no test was possible.", "Write code that takes over a program, or run the project, its tests or its `go generate` lines before you agree.",
        "Send findings to a public place unless a person allows it, or touch a gateway, broker, controller or production system."),
        h2("Which file to use (only an agent can confirm a defect)"), table(["Your AI", "Give it"], [["Agent that can run commands", "`SKILL.md`, with the whole catalog folder beside it"],
        ["Language model without tools", "The single file from `downloads`"], ["Multimodal model (images, video, voice, binary files)", "The same single file"],
        ["Machine learning model", "`variants/ml/`"]], [2.9, 3.6]))
chapter("2. Install and first run",
        h2("You need"), bullets("Python 3.9 or later and git. The tools are written in Python; your code stays as it is.", "For proofs: Go, any version from 1.6 on. Name folders with more versions in the variable `GO_VERSIONS`; `prove.py go` lists what is here. The race detector also needs a C compiler.", "The code to test, wherever it lives. Never point it at running production. Tests on a real gateway or device go to `dynamic-testing`.",
        "Only for pull requests: a private GitHub repository and a token in `GH_TOKEN`."),
        h2("Download"), code("git clone https://github.com/isiahjonesSTEM/security-methodology\ncd security-methodology/AI_Tools_Research/AI_Skills_and_Agent_Tasks\ncd Programming_Languages/go-security-defect-testing"),
        p("Or download the zip file from the `downloads` folder. Keep the folder structure, because the skill uses the shared tools beside it."),
        h2("Check it on your computer"), code(SH + "surface.py --self-check\npython3 evals/run_evals.py"),
        p("The first command compares every keyword, package, function and setting of the Go versions on your computer with the lists of the skill. The second runs the skill's own tests in about five minutes. It sends nothing outside your computer."),
        h2("Your first look at a project"), code(SH + "scan.py YOUR_CODE\n" + SH + "connect.py YOUR_CODE --out results"),
        p("Open `results/connections.md`. It lists every candidate, what they share, and what to fix first. Nothing has been changed, compiled or run yet."),
        h2("Using an agent"), p("Point the agent at `SKILL.md` and say what to test. For example:"),
        code("Use the skill in go-security-defect-testing/SKILL.md on the code in\n./gateway. It is an edge gateway for 32-bit ARM, built with Go 1.21, that\nreads Modbus and publishes to an MQTT broker. Open pull requests to our\nprivate repository OWNER/NAME and ask LOGIN to review them."))
chapter("3. Feeding the skill to your AI", p("The skill is made for your AI to learn and apply to **your** code. The code does not have to be in this repository, on GitHub, or in any repository."),
        h2("Three ways to give it"), table(["Way", "How"], [["Attach it", "Give a chat or multimodal model the single file from `downloads`, then attach or paste the code"], ["Install it", "Put the skill folder where your agent keeps its skills, with the rest of the catalog beside it"],
        ["Point to it", "Tell an AI that can browse to read `START_HERE_FOR_AI.md` in the catalog folder"]], [1.2, 5.3]),
        h2("What to say"), code("Read START_HERE_FOR_AI.md in the AI_Skills_and_Agent_Tasks folder of\ngithub.com/isiahjonesSTEM/security-methodology and use the skill that fits.\nTest my code in ./gateway. Show me every finding and wait for my\napproval before you change anything."),
        h2("Where your code can be"), code(SH + "intake.py SOURCE --out work/code"),
        table(["Your code is in", "Use as SOURCE"], [["A folder, drive or network share", "The folder"], ["One file", "The file"], ["A zip, a module zip or other archive", "The archive. It is extracted safely and never run"], ["GitHub, GitLab, Bitbucket, Azure DevOps or your own git server", "The git address"], ["A chat or a document", "`-`, then paste the code"], ["A very large project", "One folder at a time, when the memory of your computer is not enough. About 2.5 GB are needed for each million lines"], ["Only a compiled program", "The folder with the file. Its Go version, modules, build settings and paths are read, and it is never started"]], [3.0, 3.5]),
        p("The work copy is separate, so your original never changes. Use `work/code` wherever this guide says TARGET or REPO."),
        h2("Teaching a machine learning model"), p("`variants/ml/export_training.py` turns your own tested results into training records. Only proven results are exported. The file contains your code, so keep it private."))
chapter("4. How the work flows",
        table(["Step", "What happens", "Result"], [["1. Map", "Lists everything the code uses, its libraries, legacy items, interfaces and exposure", "`surface.json`, `facts.json`, `interfaces.json`"],
        ["2. Find", "Finds candidates, then the agent reads the code for what tools miss", "`findings.json`"], ["3. Prove", "Compiles and runs a small test for each candidate, on the Go version you choose", "`results.json`, `report.md`"],
        ["4. Connect", "Groups shared causes, traces outside input, sets the fix order", "`connections.md`"], ["5. Fix", "One branch per finding or shared cause", "A branch"],
        ["6. Retest", "Same tests on the old and new code, plus your own tests", "`evidence.json`, `pull-request.md`"], ["7. Ask", "Opens the pull request", "Your decision"],
        ["8. Hand over", "Calls the next skill, after your decision", "A handoff file"]], [1.0, 3.6, 1.9]),
        h2("What the results mean"), table(["Result", "Meaning"], [["Confirmed", "Normal use works, harmless input is quiet, and the attack takes effect, or the flagged function panics, crashes, runs out of memory, waits for ever, has a data race or ends the program"], ["Not reproduced", "Normal use works and the attack has no effect"],
        ["Needs a person", "It needs another system, processor, broker or controller, no safe test is possible, or the code does it on purpose. The reason is given"], ["Inconclusive", "The test did not build or run properly. This never counts as a pass"]], [1.5, 5.0]),
        h2("The private computer"), p("On Linux, normal use, control and attack each get a computer of their own, made with the name spaces of Linux: an empty folder, its own devices and processes, and a network without a way out. The programs of your computer can only be read there. The tool looks from inside whether all of that is closed, and runs nothing when it is not. Windows and macOS have no such fence. There a proof runs only after a person has said, with name and computer, that the machine is there for tests."),
        p("The flagged file is compiled as a copy in which every statement notes that it ran. Line numbers stay the same, and your own files are not touched. That is why a proof that never reaches the flagged line is refused, and why a deadlock, a panic in another goroutine or a full memory is seen without extra code."),
        h2("The version matters"), p("The same line means different things in different versions: loop variables changed in Go 1.22, timers in 1.23, and `crypto/rand` in 1.24. The `go` line of the module decides as well, and `int` has 32 bits on many controllers. Run a proof with the version of your product, and on the oldest and newest one you support."))
chapter("5. Commands", p("Run these from the skill folder. The main commands have `--help`."),
        h2("Map"), code(SH + "surface.py TARGET --out work/surface.json\n" + SH + "deps.py TARGET --osv --proxy --dates --out work/facts.json\n" + SH + "interfaces.py TARGET --out work/interfaces.json"),
        p("**Privacy:** `--osv` sends module names and versions to osv.dev, `--proxy` asks proxy.golang.org for modules that were given up or taken back, and `--dates` asks endoflife.date for product names. In a proof, Go itself fetches missing modules from the proxy you have configured, unless the record says `\"offline\": true`. Nothing else in this chapter sends data about your project until you add `--send`. Leave these off if your module list is confidential."),
        h2("Find and prove"), code(SH + "scan.py TARGET --facts work/facts.json --analyze --out work/findings.json\n" + SH + "prove.py init --target TARGET --facts work/facts.json --analyze \\\n    --record work/record.json\n" + SH + "prove.py run --target TARGET --facts work/facts.json --analyze \\\n    --record work/record.json --out work/results --go 1.21"),
        p("`--analyze` adds go vet, staticcheck, gosec, errcheck and govulncheck, as far as they are installed and the project compiles here. `--sarif FILE` adds results of an analyzer you own, such as golangci-lint, Semgrep or CodeQL. `--tests` also reports what is found in your test code."),
        h2("Connect"), code(SH + "connect.py TARGET --results work/results/results.json \\\n    --facts work/facts.json --analyze --out work/connections"),
        h2("Retest and open a pull request"), code(SH + "fix_pr.py check --repo REPO --base main --head BRANCH \\\n    --fingerprint ID --fix work/fix.json --out work/pr \\\n    --earlier work/results/results.json \\\n    work/connections/connections.json \\\n    --by \"Dana Lee\" --why \"WHY YOU FIX IT NOW\"\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN --send"),
        p("The second command only shows what would be sent. For a shared cause, list all finding IDs separated by commas."),
        p("Without GitHub, `fix_pr.py package --repo work/code --out work/pr` writes the review page, the change as `fix.patch`, and `decision.json` for you to fill in."))
chapter("6. Writing a proof test",
        p("A proof has three parts. Each runs in its own process with an empty folder. Copy `assets/proof_template.go` and fill it in. It becomes part of the package under test, so it can use everything in it."),
        table(["Part", "Question", "Must return"], [["`normalUse`", "Does ordinary input still work?", "`true`"], ["`control`", "Does harmless input look like an attack?", "`false`"], ["`attack`", "Does hostile input take effect?", "`true`, or it ends in the flagged function"]], [1.4, 3.2, 1.9]),
        h2("Example: a pump that keeps running after a panic"), p("The function under test switches a pump on, measures, and switches it off. When the measurement panics, the last line is skipped, and the web server around it catches the panic and goes on."), code("""func (s *Station) Dose(measure func()) {
    s.pump = true
    measure()
    s.pump = false
}

func normalUse(p *Proof) bool {
    s := &Station{}
    s.Dose(func() {})
    return !s.pump
}

func control(p *Proof) bool {
    s := &Station{}
    s.Dose(func() {})
    return s.pump
}

func attack(p *Proof) bool {
    s := &Station{}
    p.Panics(func() { s.Dose(func() { panic("sensor") }) })
    return s.pump
}"""),
        p("`attack` returns `true`: the pump is still on after the panic. The fix is `defer func() { s.pump = false }()` before the measurement, and a functional safety person decides whether that is the right safe state. `p` also gives a small web server, a TCP server that plays a slow controller, a stand-in for a program, a wait with a time limit, and counts of goroutines, open files and memory. The template lists them."),
        h2("When the package does not compile alone"), p("Add a `build` entry to the record. `stubs` replaces a missing module, such as a vendor SDK, by a small folder beside the proof. Say what it replaces. `alone` takes only the flagged file, or also the files you list. `tags`, `env`, `gopath`, `go_line`, `race`, `offline`, a time and a memory limit can be set, and `names` gives a host name an address on this computer."),
        p("A finding that needs Windows, macOS, a C library, another processor or TinyGo is marked `needs_other_system`, and the test kit has a step for it. One that needs a controller, a board or a broker with its real rights is marked `needs_equipment`."),
        p("A race or a deadlock that does not show in one run is not disproven. Give the goroutines more rounds, or run the proof with `race`."),
        p("**The skill refuses a proof** that never runs the flagged line, reports an attack on harmless input, breaks normal use, connects to another computer, or fails outside the flagged function."))
chapter("7. Reviewing a fix", p("Each fix comes with a review page, as a pull request or as a file. It is written so you can decide without reading the whole project."),
        table(["Part", "What to look for"], [["What and where", "The weakness, file, line and function"], ["Why it matters", "Does this apply to how you really use the code?"], ["Exact fix and change", "Is this the change you would make?"],
        ["What will behave differently", "Will it break equipment, old clients or stored settings? Does a time limit, a check or a returned error stop something that works today? Does it need a restart of a gateway, a new release for each processor or a maintenance window? This is the most important part to check"], ["How to undo", "Can you go back quickly?"], ["Checks", "Every line must say Pass"], ["Questions only you can answer", "Answer these before you merge"],
        ["Deeper testing", "Which skill or person should look next"]], [2.1, 4.4]),
        h2("Your choices"), bullets("**Approve and merge** when the fix and its effects are right.", "**Edit** the branch, then run the check again. The old results do not cover your edit.", "**Choose who closes it.** After the fix is tested, a person closes the item. To let the AI do that for this one, add this line to a comment before you merge: `AI final review: close, retest, reopen`.", "**Reject** by closing it, and write the reason in a comment. The finding stays open and is not raised again."),
        h2("What blocks a fix before you see it"), bullets("The defect is hidden from the scanner but still works.", "Normal use or one of your own tests breaks.", "It adds a new finding, or changes unrelated files.", "It moves a module to a version nobody checked.", "The explanation is missing or too long.", "The target branch changed since the tests ran."))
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
chapter("11. When something goes wrong", table(["You see", "Do this"], [["`does not compile`", "Add stand-in modules, tags or files under `build`, or take the flagged file `alone`"], ["`lines ... never ran`", "The proof does not reach the flagged code. Call the real function with input that gets there"],
        ["`control reports an attack`", "The test sees an attack where there is none. Fix how it looks for the effect"], ["`the attack ended outside the flagged function`", "Another function panicked first. Record it, because it can be a second defect, and give the flagged one input that reaches it"],
        ["`there is none` for a network or name", "Nothing outside can be reached. Use `p.Web` or `p.Listen`, or give the name an address on this computer under `names`"], ["`the private computer is not closed`", "Your system does not allow name spaces for users. Ask the person who runs it, or use another Linux. Nothing was run"],
        ["`Go ... is not on this computer`", "Install that version, name its folder in `GO_VERSIONS`, or choose another one with `--go`. `prove.py go` lists what is here"], ["The scan runs out of memory", "Scan the project folder by folder"], ["`Nothing new` blocked", "The fix added a finding, renamed the function, or uses a module version that was not checked"],
        ["`Existing tests` blocked", "One of your tests passed before and does not now"], ["C, assembly, scripts or pages listed as not read", "This skill covers Go. Give C and C++, scripts and pages to their own skills, and assembly to a person"], ["`needs a test, inspection is not enough`", "Write a proof, or give one of the allowed reasons in the record"], ["`is PUBLIC`", "The repository is public. Use a private one"],
        ["`GitHub refused the reviewer request`", "The reviewer opened the pull request, or has no access"], ["`changed since the tests ran`", "Update the branch from the target and run the check again"], ["Something is not classified", "Your Go has a new name. Add it to `scripts/std.txt` and `references/language-surface.md`"]], [2.4, 4.1]))
chapter("12. How well it works, and its limits", h2("Its own samples"), p("All 433 defects planted in the samples are found, and the correct look-alikes are not reported. The samples were written together with the checks, so this shows that nothing broke. It does not show how much is found in your code."),
        h2("Public projects"), table(["Question", "Result"], [["Does it read real code?", "The reader was compared with the parser of Go itself on 62,493 files of 77 public projects. They agree on functions, calls and calculations in 62,351 of 62,358 valid files; Go itself refuses the other 135"],
        ["How fast is it?", "538,000 lines in about a minute and a half, with 1.2 GB of memory. About 2.5 GB for each million lines in large projects"], ["How many findings are right?", "84 of 100, picked at random in 24 projects and judged by an AI that read the code. No person has checked that yet. The kinds of error seen in this pick were repaired afterwards"],
        ["How much is found?", "A part. The history of the 77 projects holds 4,239 changes whose text names a repair. Of 1,200 that were drawn, 553 were small enough to be read. The scan reported something at the repaired lines in 77 of them, and no longer after the repair in 53. In 50 picked at random and read by an AI, about 20 repaired a general mistake that a rule could see, and the scan named 6. The others changed the logic of one product"]], [1.8, 4.7]),
        p("This is the honest picture of any scanner. Most real defects are broken rules of one product, and no pattern knows them. That is why the agent reads the code along a list, why each candidate gets a test, and why people review."),
        h2("Proofs"), p("30 cases were run: 20 kinds of defect that must be confirmed, 2 correct uses, and 8 weak proofs or ways out of the private computer that must be refused. All of them ran with Go 1.27, and 11 of them with 15 versions from Go 1.6 to the release candidate of 1.28. A copy with marks stayed valid Go in all 1,556 files that were picked at random from the public projects."),
        h2("Limits"), bullets("The scanner reads without compiling. What a framework, a setting or generated code decides when the program runs can be missed, and so can defects that need knowledge of the design.", "Everything was run on Linux, on a processor with 64 bits. No proof ran on Windows, macOS, ARM or with TinyGo. The chapter on gaps says how to close this.",
        "A proof runs for seconds. A race or a leak that shows once a week can stay hidden. The answer is then \"not reproduced\", which is no proof that the code is right.", "Modules for industrial protocols, small boards and SCADA products were known from their public source only. No controller, broker or device was used.", "Safety and access checks go mostly by names. They do not show that a safety function is right, or that the right person has the right.",
        "It opens pull requests on GitHub only. For everything else it writes a patch and a decision form.",
        "The private computer protects yours from the mistakes of a program. It is not made to hold a program that wants to break out, so use a separate machine for code you do not trust.", "A clean result means nothing was found by these methods. It does not mean the code has no defects."),
        h2("Independence"), p("The automation that writes a fix also tests it. This does not meet requirements for independent testers, such as SVV-5 Independence of testers in ISA/IEC 62443-4-1. Have different people verify the fixes where that applies."))
gap_chapters(SKILL, 13)
parts = []
for group, title in rules.GROUPS.items():
    rows = [[f"`{k}`", v[1], v[0]] for k, v in rules.RULES.items() if k.startswith(f"GO-{group}-")]
    if rows:
        parts += [h2(title) if parts else p(f"**{title}**"), table(["Check", "Defect", "CWE"], rows, [1.1, 4.4, 1.0])]
chapter("Appendix: automatic checks", p(f"These {len(rules.RULES)} checks run automatically. `references/checks.md` explains how to prove and repair each one. The full scope of the skill is `references/language-surface.md`."), *parts)
build(SKILL, "Go Security Defect Testing", ["Go Security", "Defect Testing"],
      ["An AI skill for finding, proving and fixing defects in Go code,", "with a person deciding every fix."], "1.0.0")
