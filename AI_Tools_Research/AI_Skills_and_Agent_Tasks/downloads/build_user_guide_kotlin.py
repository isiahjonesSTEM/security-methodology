#!/usr/bin/env python3
"""Build the user guide of the Kotlin security defect testing skill. Needs reportlab."""
import os
import sys

from guide_kit import build, bullets, chapter, code, gap_chapters, h2, p, steps, table

SKILL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Programming_Languages", "kotlin-security-defect-testing")
sys.path.insert(0, os.path.join(SKILL, "scripts"))
import rules  # noqa: E402

SH = "python3 scripts/"
chapter("1. What this skill does",
        p("This skill lets an AI agent test Kotlin code for defects the way a disciplined test team would. It finds possible defects, proves each one by running a test, "
          "shows how they connect, and opens a pull request with the exact fix. A person decides what happens to each one."),
        p("Android apps for operators, commissioning and maintenance, handhelds, services and gateways are written in Kotlin. The language catches many missing values when it is compiled, so its defects sit elsewhere: at the border to Java, in a coroutine that dies or lives on without anybody seeing it, on a screen that shows an old value as if it were live, in a part of the app that every other app may start, and on a phone that gets lost."),
        h2("What it covers"), bullets("Kotlin 1.0 to 2.5, old coroutines included, for Android, services, iOS, desktop, browser and native, and scripts and Gradle builds.",
        "Null and the border to Java, errors, numbers, text, time, lists, classes, JSON and other stored data.",
        "Coroutines, flows, channels, threads, locks, files, connections and memory.",
        "Android: open parts, links, web views, permissions, storage, keys, backups, screens and their life, work in the background, Bluetooth, NFC, USB and serial.",
        "Services: Ktor, Spring, SQL, Room, commands, files, logins, rights, TLS, cryptography, secrets and logs.",
        "Plant code: apps that write over Modbus, OPC UA, MQTT, BACnet or Bluetooth; old values shown as live, a command sent twice, a lost connection, the wrong device; tools that an AI can call; every write to a safety system, a bypass or a force.",
        "Libraries with known weaknesses, versions that change by themselves, Gradle files and plugins, shrinking, signing, finished APK, AAB, AAR and JAR files without their source, and the legacy backlog."),
        h2("What it never does"), bullets("Approve or merge its own fixes.", "Call something a defect without a test, or a stated reason why no test was possible.", "Write code that takes over a program, or run the project's own Gradle build or tests before you agree.",
        "Send findings to a public place unless a person allows it, or install an app, pair with a device, or touch a gateway, controller or production system."),
        h2("Which file to use (only an agent can confirm a defect)"), table(["Your AI", "Give it"], [["Agent that can run commands", "`SKILL.md`, with the whole catalog folder beside it"],
        ["Language model without tools", "The single file from `downloads`"], ["Multimodal model (images, video, voice, binary files)", "The same single file"],
        ["Machine learning model", "`variants/ml/`"]], [2.9, 3.6]))
chapter("2. Install and first run",
        h2("You need"), bullets("Python 3.9 or later and git. The tools are written in Python; your code stays as it is.", "For proofs: a Kotlin compiler from the Kotlin releases on GitHub, and a Java development kit. Best are the versions your product uses. Name folders with more compilers in the variable `KOTLIN_VERSIONS`; `prove.py versions` lists what is here. Compilers before 1.2 need Java 8, and 2.5 needs Java 17 or later.", "The code to test, wherever it lives. Never point it at running production. Tests on a real phone, gateway or device go to `dynamic-testing`.",
        "Only for pull requests: a private GitHub repository and a token in `GH_TOKEN`."),
        h2("Download"), code("git clone https://github.com/isiahjonesSTEM/security-methodology\ncd security-methodology/AI_Tools_Research/AI_Skills_and_Agent_Tasks\ncd Programming_Languages/kotlin-security-defect-testing"),
        p("Or download the zip file from the `downloads` folder. Keep the folder structure, because the skill uses the shared tools beside it."),
        h2("Check it on your computer"), code(SH + "surface.py --self-check\npython3 evals/run_evals.py"),
        p("The first command compares every keyword and package of the Kotlin versions on your computer with the lists of the skill. The second runs the skill's own tests in about 11 minutes. It sends nothing outside your computer."),
        h2("Your first look at a project"), code(SH + "scan.py YOUR_CODE\n" + SH + "connect.py YOUR_CODE --out results"),
        p("Open `results/connections.md`. It lists every candidate, what they share, and what to fix first. Nothing has been changed, compiled or run yet."),
        h2("Using an agent"), p("Point the agent at `SKILL.md` and say what to test. For example:"),
        code("Use the skill in kotlin-security-defect-testing/SKILL.md on the code in\n./pump-app. It is a commissioning app for Android 10 to 17, built with\nKotlin 2.4, that writes to drives over Bluetooth and Modbus. Open pull\nrequests to our private repository OWNER/NAME and ask LOGIN to review them."))
chapter("3. Feeding the skill to your AI", p("The skill is made for your AI to learn and apply to **your** code. The code does not have to be in this repository, on GitHub, or in any repository."),
        h2("Three ways to give it"), table(["Way", "How"], [["Attach it", "Give a chat or multimodal model the single file from `downloads`, then attach or paste the code"], ["Install it", "Put the skill folder where your agent keeps its skills, with the rest of the catalog beside it"],
        ["Point to it", "Tell an AI that can browse to read `START_HERE_FOR_AI.md` in the catalog folder"]], [1.2, 5.3]),
        h2("What to say"), code("Read START_HERE_FOR_AI.md in the AI_Skills_and_Agent_Tasks folder of\ngithub.com/isiahjonesSTEM/security-methodology and use the skill that fits.\nTest my code in ./gateway. Show me every finding and wait for my\napproval before you change anything."),
        h2("Where your code can be"), code(SH + "intake.py SOURCE --out work/code"),
        table(["Your code is in", "Use as SOURCE"], [["A folder, drive or network share", "The folder"], ["One file", "The file"], ["A zip or other archive", "The archive. It is extracted safely and never run"], ["GitHub, GitLab, Bitbucket, Azure DevOps or your own git server", "The git address"], ["A chat or a document", "`-`, then paste the code"], ["A very large project", "One module at a time, with the shared modules it uses, when the memory of your computer is not enough. About 4 GB are needed for each million lines"], ["Only a finished app or library", "The APK, AAB, AAR or JAR. Its manifest, signature, libraries, addresses, keys and dangerous calls are read, and it is never installed or started"]], [3.0, 3.5]),
        p("The work copy is separate, so your original never changes. Use `work/code` wherever this guide says TARGET or REPO."),
        h2("Teaching a machine learning model"), p("`variants/ml/export_training.py` turns your own tested results into training records. Only proven results are exported. The file contains your code, so keep it private."))
chapter("4. How the work flows",
        table(["Step", "What happens", "Result"], [["1. Map", "Lists everything the code uses, its libraries, legacy items, interfaces and exposure", "`surface.json`, `facts.json`, `interfaces.json`"],
        ["2. Find", "Finds candidates, then the agent reads the code for what tools miss", "`findings.json`"], ["3. Prove", "Compiles and runs a small test for each candidate, on the Kotlin and Java versions you choose", "`results.json`, `report.md`"],
        ["4. Connect", "Groups shared causes, traces outside input, sets the fix order", "`connections.md`"], ["5. Fix", "One branch per finding or shared cause", "A branch"],
        ["6. Retest", "Same tests on the old and new code, plus your own tests", "`evidence.json`, `pull-request.md`"], ["7. Ask", "Opens the pull request", "Your decision"],
        ["8. Hand over", "Calls the next skill, after your decision", "A handoff file"]], [1.0, 3.6, 1.9]),
        h2("What the results mean"), table(["Result", "Meaning"], [["Confirmed", "Normal use works, harmless input is quiet, and the attack takes effect, or the flagged function ends with an exception, runs out of memory, waits for ever or ends the program"], ["Not reproduced", "Normal use works and the attack has no effect"],
        ["Needs a person", "It needs a phone, a Mac, a gateway or a controller, no safe test is possible, or the code does it on purpose. The reason is given"], ["Inconclusive", "The test did not build or run properly. This never counts as a pass"]], [1.5, 5.0]),
        h2("How a proof is watched"), p("Each step runs in its own virtual machine with an empty folder and a limit for time and memory. A small debugger looks at it from outside, so your code is not changed. It notes which lines ran, also inside of inline functions, and it ends the run when something would leave this computer. That is why a proof that never reaches the flagged line is refused, and why a deadlock, a loop without end or a full memory is seen without extra code."),
        h2("What is proven here, and what needs a phone"), p("Logic in plain Kotlin is proven on your computer, with small stand-ins for missing classes. What a screen shows after the phone was turned, what Android ends in the background, the key store, permissions, Bluetooth, NFC, USB and a finished app need an emulator or a test phone, and iOS needs a Mac. These findings are marked `needs_equipment`. The test kit and `dynamic-testing` take them on, with your approval."),
        h2("The version matters"), p("The same line means different things in different versions: before Kotlin 1.7 a `when` that forgets a state passes without an error, coroutines before 1.3 were an experiment, before Android 12 a part with a filter is open to every other app, and before Android 9 HTTP without encryption is allowed. Run a proof with the version of your product, and on the oldest and newest one you support."))
chapter("5. Commands", p("Run these from the skill folder. The main commands have `--help`."),
        h2("Map"), code(SH + "surface.py TARGET --out work/surface.json\n" + SH + "deps.py TARGET --osv --dates --out work/facts.json\n" + SH + "interfaces.py TARGET --out work/interfaces.json"),
        p("**Privacy:** `--osv` sends library names and versions to osv.dev. `--dates` asks endoflife.date for product names. No other command in this chapter sends data about your project until you add `--send`. Leave both off if your library list is confidential."),
        h2("Find and prove"), code(SH + "scan.py TARGET --facts work/facts.json --analyze --out work/findings.json\n" + SH + "prove.py init --target TARGET --facts work/facts.json --analyze \\\n    --record work/record.json\n" + SH + "prove.py run --target TARGET --facts work/facts.json --analyze \\\n    --record work/record.json --out work/results --kotlin 2.4 --java 17"),
        p("`--analyze` adds the warnings of the Kotlin compiler, also when libraries are missing, and the results of detekt when it is installed; `KOTLIN_TOOLS` names its folder. `--sarif FILE` adds results of an analyzer you own, such as Semgrep, CodeQL or Qodana, or the XML report of Android lint. `--tests` also reports what is found in your test code."),
        h2("Connect"), code(SH + "connect.py TARGET --results work/results/results.json \\\n    --facts work/facts.json --analyze --out work/connections"),
        h2("Retest and open a pull request"), code(SH + "fix_pr.py check --repo REPO --base main --head BRANCH \\\n    --fingerprint ID --fix work/fix.json --out work/pr \\\n    --earlier work/results/results.json \\\n    work/connections/connections.json \\\n    --by \"Dana Lee\" --why \"WHY YOU FIX IT NOW\"\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN --send"),
        p("The second command only shows what would be sent. For a shared cause, list all finding IDs separated by commas."),
        p("Without GitHub, `fix_pr.py package --repo work/code --out work/pr` writes the review page, the change as `fix.patch`, and `decision.json` for you to fill in."))
chapter("6. Writing a proof test",
        p("A proof has three parts. Each runs in its own virtual machine with an empty work folder. Copy `assets/ProofTemplate.kt` and fill it in. Write the package of the function under test, so that the proof can use what is not public."),
        table(["Part", "Question", "Must return"], [["`normalUse`", "Does ordinary input still work?", "`true`"], ["`control`", "Does harmless input look like an attack?", "`false`"], ["`attack`", "Does hostile input take effect?", "`true`, or it ends in the flagged function"]], [1.4, 3.2, 1.9]),
        h2("Example: a pump that keeps running after an exception"), p("The function under test switches a pump on, measures, and switches it off. When the measurement throws, the last line is skipped."), code("""package plant

import proof.Check

val s = Station()

fun normalUse(): Boolean {
    s.dose { }
    return Check.get(s, "pump") == false
}

fun control(): Boolean {
    s.dose { }
    return Check.get(s, "pump") == true
}

fun attack(): Boolean {
    try {
        s.dose { throw IllegalStateException("sensor") }
    } catch (e: IllegalStateException) {
        return Check.get(s, "pump") == true
    }
    return false
}"""),
        p("`attack` returns `true`: the pump is still on after the exception. The fix puts the last line into `finally`, and a functional safety person decides whether that is the right safe state. `Check.get` reads a private field, so nothing has to be added to your code. `proof.Check` also helps with races, open files, memory, and a small test server. Wrap suspend functions in `runBlocking` with a time limit."),
        h2("When the file does not compile alone"), p("The tool finds the project files that the flagged file needs, also Java files. When that is not enough, add a `build` entry to the record. `stubs` is a folder of small stand-in classes, in Kotlin or Java, for what is missing: an Android class, a servlet, a device. Say what they replace. `libs` names JAR files, `plugins` turns on parts of the compiler such as serialization, and versions, more sources, start options, a time and a memory limit can be set. `hosts` gives a name an address on this computer."),
        p("A race that does not show in one run is not disproven. Give it more rounds with `Check.race`. With `-Xint` under `java_flags` the program runs slower, and many races show earlier."),
        p("**The skill refuses a proof** that never runs the flagged line, reports an attack on harmless input, breaks normal use, connects to another computer, or fails outside the flagged function."))
chapter("7. Reviewing a fix", p("Each fix comes with a review page, as a pull request or as a file. It is written so you can decide without reading the whole project."),
        table(["Part", "What to look for"], [["What and where", "The weakness, file, line and function"], ["Why it matters", "Does this apply to how you really use the code?"], ["Exact fix and change", "Is this the change you would make?"],
        ["What will behave differently", "Will it break equipment, old clients or stored settings? Does a time limit, a check or a returned error stop something that works today? Does it need a signed release, a store review, a visit to devices without a network, or a restart of a gateway? This is the most important part to check"], ["How to undo", "Can you go back quickly?"], ["Checks", "Every line must say Pass"], ["Questions only you can answer", "Answer these before you merge"],
        ["Deeper testing", "Which skill or person should look next"]], [2.1, 4.4]),
        h2("Your choices"), bullets("**Approve and merge** when the fix and its effects are right.", "**Edit** the branch, then run the check again. The old results do not cover your edit.", "**Choose who closes it.** After the fix is tested, a person closes the item. To let the AI do that for this one, add this line to a comment before you merge: `AI final review: close, retest, reopen`.", "**Reject** by closing it, and write the reason in a comment. The finding stays open and is not raised again."),
        h2("What blocks a fix before you see it"), bullets("The defect is hidden from the scanner but still works.", "Normal use or one of your own tests breaks.", "It adds a new finding, or changes unrelated files.", "It moves a library to a version nobody checked.", "The explanation is missing or too long.", "The target branch changed since the tests ran."))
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
        code("cd ../../Workflow_and_Traceability/skill-chaining\npython3 chain.py handoff --evidence EVIDENCE --needs defect-testing:swift \\\n    --reason \"why it is needed\" --out handoffs\npython3 chain.py route --folder handoffs"),
        table(["Answer", "Meaning"], [["`run`", "The next skill may start"], ["`waiting`", "You have not decided the pull request yet"], ["`needs_person`", "That skill does not exist yet, so a person takes it"], ["`stopped`", "It was rejected, merged by a bot, looped, or grew too long"]], [1.5, 5.0]),
        p("`INTERDEPENDENCIES.md` shows every language, logic language, operating system, virtualization platform, peripheral, protocol and conduit in the plan, what each depends on, and which skills are available."))
chapter("11. When something goes wrong", table(["You see", "Do this"], [["`does not compile`", "Add stand-in classes, sources or JAR files under `build`, or another version of Kotlin"], ["`lines ... never ran`", "The proof does not reach the flagged code. Call the real function with input that gets there"],
        ["`control reports an attack`", "The test sees an attack where there is none. Fix how it looks for the effect"], ["`the attack ended outside the flagged function`", "Another function failed first. Record it, because it can be a second defect, and give the flagged one input that reaches it"],
        ["`leave this machine`", "A proof may use this computer only. Use `Check.server`, or give the name an address under `hosts`"], ["`took too long`", "The test itself waits. Do not start threads or coroutines in a `val` outside of the functions, and give each wait a limit"],
        ["No compiler of Kotlin is found", "Install that version, name its folder in `KOTLIN_VERSIONS`, or choose another one with `--kotlin`. `prove.py versions` lists what is here"], ["The scan runs out of memory", "Scan the project module by module"], ["`Nothing new` blocked", "The fix added a finding, renamed the function, or uses a library version that was not checked"],
        ["`Existing tests` blocked", "One of your tests passed before and does not now"], ["Java, Swift, C or pages listed as not read", "This skill covers Kotlin. Give Java, C and C++, scripts and pages to their own skills, and Swift to a person"], ["`needs a test, inspection is not enough`", "Write a proof, or give one of the allowed reasons in the record"], ["`is PUBLIC`", "The repository is public. Use a private one"],
        ["`GitHub refused the reviewer request`", "The reviewer opened the pull request, or has no access"], ["`changed since the tests ran`", "Update the branch from the target and run the check again"], ["Something is not classified", "Your Kotlin has a new name. Add it to `references/language-surface.md`"]], [2.4, 4.1]))
chapter("12. How well it works, and its limits", h2("Its own samples"), p("All 496 defects planted in the samples are found, and the correct look-alikes are not reported. The samples were written together with the checks, so this shows that nothing broke. It does not show how much is found in your code."),
        h2("Public projects"), table(["Question", "Result"], [["Does it read real code?", "The reader was compared with the parser of the Kotlin compiler on 65,079 files of 72 public projects. In 61,930 both count the same functions, calls, branches and calculations. In 2,951 both read the file, and count joined texts or properties in another way. The compiler itself refuses the other 198"],
        ["How fast is it?", "777,000 lines in about two minutes, with 3 GB of memory. All 72 projects together, 7.6 million lines, were read without a failure"], ["How many findings are right?", "83 of 100, picked at random in 42 projects and judged by an AI that read the code. No person has checked that yet. The kinds of error seen in this pick were repaired afterwards"],
        ["How much is found?", "A small part. The history of the 72 projects holds 7,683 changes whose text names a repair. Of 1,200 that were drawn for the last count, 382 were small enough to be read. The scan reported something at the repaired lines in 29 of them, and no longer after the repair in 14. In 50 of an earlier draw, picked at random and read by an AI, about 18 repaired a general mistake that a rule could see, and the scan named 2. Checks for values that Android and Java leave out, and for work that is started twice, were added after that. The other changes corrected the logic of one product"]], [1.8, 4.7]),
        p("This is the honest picture of any scanner. Most real defects are broken rules of one product, and no pattern knows them. That is why the agent reads the code along a list, why each candidate gets a test, and why people review."),
        h2("Proofs"), p("23 cases were run on Kotlin 2.5.0: 15 kinds of defect that must be confirmed, 2 correct uses, and 6 weak proofs or ways out of the computer that must be refused. Two of the cases, one of them with an inline function, also ran on all 17 compilers from Kotlin 1.0.7 to the preview of 2.5.20, each on a version of Java that it can use."),
        h2("Limits"), bullets("The scanner reads without compiling. What injection, a plugin of the compiler or generated code adds can be missed, and so can defects that need knowledge of the design.", "**No app was installed or started.** Screens, the life of an app, permissions, the key store, Bluetooth, NFC and USB are read only. iOS, browser and native code are read only, too. The chapter on gaps says how to close this.",
        "A proof runs for seconds. A race or a leak that shows once a week can stay hidden. The answer is then \"not reproduced\", which is no proof that the code is right.", "Libraries for industrial protocols and SCADA products were known from their public source only. No controller, broker or device was used.", "Safety and access checks go mostly by names. They do not show that a safety function is right, or that the right person has the right.",
        "It opens pull requests on GitHub only. For everything else it writes a patch and a decision form.",
        "The virtual machine of a proof is not a sandbox. Programs that a proof starts, and your own tests, are outside of its guard. Use a container for code you do not trust.", "A clean result means nothing was found by these methods. It does not mean the code has no defects."),
        h2("Independence"), p("The automation that writes a fix also tests it. This does not meet requirements for independent testers, such as SVV-5 Independence of testers in ISA/IEC 62443-4-1. Have different people verify the fixes where that applies."))

gap_chapters(SKILL, 13)
parts = []
for group, title in rules.GROUPS.items():
    rows = [[f"`{k}`", v[1], v[0]] for k, v in rules.RULES.items() if k.startswith(f"KT-{group}-")]
    if rows:
        parts += [h2(title) if parts else p(f"**{title}**"), table(["Check", "Defect", "CWE"], rows, [1.1, 4.4, 1.0])]
chapter("Appendix: automatic checks", p(f"These {len(rules.RULES)} checks run automatically. `references/checks.md` explains how to prove and repair each one. The full scope of the skill is `references/language-surface.md`."), *parts)
build(SKILL, "Kotlin Security Defect Testing", ["Kotlin Security", "Defect Testing"],
      ["An AI skill for finding, proving and fixing defects in Kotlin code,", "with a person deciding every fix."], "1.0.0")
