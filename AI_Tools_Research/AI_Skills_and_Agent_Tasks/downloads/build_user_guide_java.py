#!/usr/bin/env python3
"""Build the user guide of the Java security defect testing skill. Needs reportlab."""
import os
import sys

from guide_kit import build, bullets, chapter, code, gap_chapters, h2, p, steps, table

SKILL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Programming_Languages", "java-security-defect-testing")
sys.path.insert(0, os.path.join(SKILL, "scripts"))
import rules  # noqa: E402

SH = "python3 scripts/"
chapter("1. What this skill does",
        p("This skill lets an AI agent test Java code for defects the way a disciplined test team would. It finds possible defects, proves each one by running a test, "
          "shows how they connect, and opens a pull request with the exact fix. A person decides what happens to each one."),
        p("Java runs SCADA and building automation servers, gateways, historians, message brokers, web services, operator screens and phone apps. It has no wild pointers, so its defects are of another kind: an error that nobody sees, a value that is missing or old, two threads that change the same thing, text that becomes a command, and an object from a stranger that runs code while it is read."),
        h2("What it covers"), bullets("The whole language from Java 1.0 to Java 25: every keyword, language feature and public library class.",
        "Missing values, numbers, time, text, equality, collections, streams, exceptions, threads, memory and files.",
        "Everything that takes input: web, messages, network, serial, files, stored objects, RMI, JMX, JNDI, XML, JSON, YAML, archives, commands, expressions, scripts and databases, with logins, rights, secrets, TLS and cryptography.",
        "Plant code: Ignition and Niagara modules, OSGi gateways, protocol libraries, outputs after an exception, old and bad values, units, limits and bypasses. Also Android apps in Java, Java ME, Java Card and real-time Java.",
        "Spring, Jakarta EE and other frameworks and servers; Maven, Gradle and Ant; settings, start commands and containers; and JAR, WAR and class files without source.",
        "The legacy backlog: old Java versions, applets, Web Start, old servers, products and libraries with their known vulnerabilities."),
        h2("What it never does"), bullets("Approve or merge its own fixes.", "Call something a defect without a test, or a stated reason why no test was possible.", "Write code that takes over a program, or build the project with its own build files before you agree.",
        "Send findings to a public place unless a person allows it, or touch a gateway, controller or production system."),
        h2("Which file to use (only an agent can confirm a defect)"), table(["Your AI", "Give it"], [["Agent that can run commands", "`SKILL.md`, with the whole catalog folder beside it"],
        ["Language model without tools", "The single file from `downloads`"], ["Multimodal model (images, video, voice, binary files)", "The same single file"],
        ["Machine learning model", "`variants/ml/`"]], [2.9, 3.6]))
chapter("2. Install and first run",
        h2("You need"), bullets("Python 3.9 or later and git. The tools are written in Python; your code stays Java.", "For proofs: a Java development kit, 8 or later. Best is the version your product runs on. Several versions can be installed side by side, and `prove.py java` lists them.", "The code to test, wherever it lives. Never point it at running production. Tests on a real gateway or device go to `dynamic-testing`.",
        "Only for pull requests: a private GitHub repository and a token in `GH_TOKEN`."),
        h2("Download"), code("git clone https://github.com/isiahjonesSTEM/security-methodology\ncd security-methodology/AI_Tools_Research/AI_Skills_and_Agent_Tasks\ncd Programming_Languages/java-security-defect-testing"),
        p("Or download the zip file from the `downloads` folder. Keep the folder structure, because the skill uses the shared tools beside it."),
        h2("Check it on your computer"), code(SH + "surface.py --self-check\npython3 evals/run_evals.py"),
        p("The first command confirms that every public class of the Java on your computer is classified. The second runs the skill's own tests in about four minutes. It sends nothing outside your computer."),
        h2("Your first look at a project"), code(SH + "scan.py YOUR_CODE\n" + SH + "connect.py YOUR_CODE --out results"),
        p("Open `results/connections.md`. It lists every candidate, what they share, and what to fix first. Nothing has been changed, compiled or run yet."),
        h2("Using an agent"), p("Point the agent at `SKILL.md` and say what to test. For example:"),
        code("Use the skill in java-security-defect-testing/SKILL.md on the code in\n./tank-module. It is a gateway module for Ignition 8.1 and runs on\nJava 17. Open pull requests to our private repository OWNER/NAME\nand ask LOGIN to review them."))
chapter("3. Feeding the skill to your AI", p("The skill is made for your AI to learn and apply to **your** code. The code does not have to be in this repository, on GitHub, or in any repository."),
        h2("Three ways to give it"), table(["Way", "How"], [["Attach it", "Give a chat or multimodal model the single file from `downloads`, then attach or paste the code"], ["Install it", "Put the skill folder where your agent keeps its skills, with the rest of the catalog beside it"],
        ["Point to it", "Tell an AI that can browse to read `START_HERE_FOR_AI.md` in the catalog folder"]], [1.2, 5.3]),
        h2("What to say"), code("Read START_HERE_FOR_AI.md in the AI_Skills_and_Agent_Tasks folder of\ngithub.com/isiahjonesSTEM/security-methodology and use the skill that fits.\nTest my code in ./gateway. Show me every finding and wait for my\napproval before you change anything."),
        h2("Where your code can be"), code(SH + "intake.py SOURCE --out work/code"),
        table(["Your code is in", "Use as SOURCE"], [["A folder, drive or network share", "The folder"], ["One Java file", "The file"], ["A zip, JAR, WAR or other archive", "The archive. It is extracted safely and never run"], ["GitHub, GitLab, Bitbucket, Azure DevOps or your own git server", "The git address"], ["A chat or a document", "`-`, then paste the code"], ["A SCADA or gateway project", "The module source, and the exported project without passwords. Its scripts go to the Python skill"], ["Only JAR or class files", "The folder with the files. Versions, libraries inside, signatures and dangerous calls are read"]], [3.0, 3.5]),
        p("The work copy is separate, so your original never changes. Use `work/code` wherever this guide says TARGET or REPO."),
        h2("Teaching a machine learning model"), p("`variants/ml/export_training.py` turns your own tested results into training records. Only proven results are exported. The file contains your code, so keep it private."))
chapter("4. How the work flows",
        table(["Step", "What happens", "Result"], [["1. Map", "Lists everything the code uses, its libraries, legacy items, interfaces and exposure", "`surface.json`, `facts.json`, `interfaces.json`"],
        ["2. Find", "Finds candidates, then the agent reads the code for what tools miss", "`findings.json`"], ["3. Prove", "Compiles and runs a small test for each candidate, on the Java version you choose", "`results.json`, `report.md`"],
        ["4. Connect", "Groups shared causes, traces outside input, sets the fix order", "`connections.md`"], ["5. Fix", "One branch per finding or shared cause", "A branch"],
        ["6. Retest", "Same tests on the old and new code, plus your own tests", "`evidence.json`, `pull-request.md`"], ["7. Ask", "Opens the pull request", "Your decision"],
        ["8. Hand over", "Calls the next skill, after your decision", "A handoff file"]], [1.0, 3.6, 1.9]),
        h2("What the results mean"), table(["Result", "Meaning"], [["Confirmed", "Normal use works, harmless input is quiet, and the attack takes effect, or the flagged method ends with an exception, runs out of memory, waits for ever or ends the program"], ["Not reproduced", "Normal use works and the attack has no effect"],
        ["Needs a person", "It needs the real gateway, server, phone or card, no safe test is possible, or the code does it on purpose. The reason is given"], ["Inconclusive", "The test did not build or run properly. This never counts as a pass"]], [1.5, 5.0]),
        h2("How a proof is watched"), p("Each step runs in its own virtual machine. A small debugger looks at it from outside, so your code is not changed. It notes which lines ran, and it ends the run when something would leave this computer. That is why a proof that never reaches the flagged line is refused, and why a deadlock, a loop without end or a full memory is seen without extra code."))
chapter("5. Commands", p("Run these from the skill folder. The main commands have `--help`."),
        h2("Map"), code(SH + "surface.py TARGET --out work/surface.json\n" + SH + "deps.py TARGET --osv --dates --out work/facts.json\n" + SH + "interfaces.py TARGET --out work/interfaces.json"),
        p("**Privacy:** `--osv` sends library names and versions to osv.dev. `--dates` asks endoflife.date for product names. No other command in this chapter sends data about your project until you add `--send`. Leave both off if your library list is confidential."),
        h2("Find and prove"), code(SH + "scan.py TARGET --facts work/facts.json --analyze --out work/findings.json\n" + SH + "prove.py init --target TARGET --facts work/facts.json --analyze \\\n    --record work/record.json\n" + SH + "prove.py run --target TARGET --facts work/facts.json --analyze \\\n    --record work/record.json --out work/results --java 17"),
        p("`--analyze` adds the warnings of `javac -Xlint:all` for files that compile here. `--sarif FILE` adds results of an analyzer you own, such as SpotBugs or CodeQL. `--tests` also reports what is found in your test code."),
        h2("Connect"), code(SH + "connect.py TARGET --results work/results/results.json \\\n    --facts work/facts.json --analyze --out work/connections"),
        h2("Retest and open a pull request"), code(SH + "fix_pr.py check --repo REPO --base main --head BRANCH \\\n    --fingerprint ID --fix work/fix.json --out work/pr \\\n    --earlier work/results/results.json \\\n    work/connections/connections.json \\\n    --by \"Dana Lee\" --why \"WHY YOU FIX IT NOW\"\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN --send"),
        p("The second command only shows what would be sent. For a shared cause, list all finding IDs separated by commas."),
        p("Without GitHub, `fix_pr.py package --repo work/code --out work/pr` writes the review page, the change as `fix.patch`, and `decision.json` for you to fill in."))
chapter("6. Writing a proof test",
        p("A proof has three parts. Each runs in its own virtual machine with an empty work folder. Copy `assets/ProofTemplate.java` and fill it in."),
        table(["Part", "Question", "Must return"], [["`normalUse`", "Does ordinary input still work?", "`true`"], ["`control`", "Does harmless input look like an attack?", "`false`"], ["`attack`", "Does hostile input take effect?", "`true`, or it ends in the flagged method"]], [1.4, 3.2, 1.9]),
        h2("Example: an output that stays on after an exception"), p("The class under test switches a pump on, measures, and switches it off. When the measurement throws, the last line is skipped."), code("""package plant;

import proof.Check;

public class PumpProof {
    static final Station s = new Station();

    static boolean normalUse() throws Exception {
        s.dose(() -> { });
        return !(Boolean) Check.get(s, "pump");
    }

    static boolean control() throws Exception {
        s.dose(() -> { });
        return (Boolean) Check.get(s, "pump");
    }

    static boolean attack() throws Exception {
        try {
            s.dose(() -> { throw new IllegalStateException("sensor"); });
        } catch (IllegalStateException e) {
            return (Boolean) Check.get(s, "pump");
        }
        return false;
    }
}"""),
        p("`attack` returns `true`: the pump is still on after the exception. `Check.get` reads a private field, so nothing has to be added to your code. `proof.Check` also helps with races, open files, memory, and a small test server."),
        h2("When the file does not compile alone"), p("Add a `build` entry to the record. It can name the Java version, more source folders, JAR files of the project, start options, a time and a memory limit, and `hosts`, which gives a name an address on this computer. `stubs` is a folder of small stand-in classes for libraries that are missing, such as a vendor SDK. Say what they replace."),
        p("Use the Java version of the product. Where behavior depends on the version, zone or language setting, run the proof with each one you support."),
        p("**The skill refuses a proof** that never runs the flagged line, reports an attack on harmless input, breaks normal use, connects to another computer, or fails outside the flagged method."))
chapter("7. Reviewing a fix", p("Each fix comes with a review page, as a pull request or as a file. It is written so you can decide without reading the whole project."),
        table(["Part", "What to look for"], [["What and where", "The weakness, file, line and function"], ["Why it matters", "Does this apply to how you really use the code?"], ["Exact fix and change", "Is this the change you would make?"],
        ["What will behave differently", "Will it break equipment, old clients or stored files? Does a time limit or a check stop something that works today? Does it need a signed module, a gateway restart, a maintenance window or a recertification? This is the most important part to check"], ["How to undo", "Can you go back quickly?"], ["Checks", "Every line must say Pass"], ["Questions only you can answer", "Answer these before you merge"],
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
        code("cd ../../Workflow_and_Traceability/skill-chaining\npython3 chain.py handoff --evidence EVIDENCE --needs defect-testing:dotnet \\\n    --reason \"why it is needed\" --out handoffs\npython3 chain.py route --folder handoffs"),
        table(["Answer", "Meaning"], [["`run`", "The next skill may start"], ["`waiting`", "You have not decided the pull request yet"], ["`needs_person`", "That skill does not exist yet, so a person takes it"], ["`stopped`", "It was rejected, merged by a bot, looped, or grew too long"]], [1.5, 5.0]),
        p("`INTERDEPENDENCIES.md` shows every language, logic language, operating system, virtualization platform, peripheral, protocol and conduit in the plan, what each depends on, and which skills are available."))
chapter("11. When something goes wrong", table(["You see", "Do this"], [["`does not compile`", "Add source folders, JAR files or stand-in classes under `build`"], ["`lines ... never ran`", "The proof does not reach the flagged code. Call the real method with input that gets there"],
        ["`control reports an attack`", "The test sees an attack where there is none. Fix how it looks for the effect"], ["`tried to leave this machine`", "Use `Check.server`, or give the name an address on this computer under `hosts`"],
        ["`no Java ... development kit`", "Install that version, or choose another one with `--java`. `prove.py java` lists what is here"], ["`Nothing new` blocked", "The fix added a finding, renamed the method, or uses a library version that was not checked"],
        ["`Existing tests` blocked", "One of your tests passed before and does not now"], ["Kotlin, Groovy or Scala listed as not read", "This skill covers Java. Give the files to their own skill or to a person"], ["`needs a test, inspection is not enough`", "Write a proof, or give one of the allowed reasons in the record"], ["`is PUBLIC`", "The repository is public. Use a private one"],
        ["`GitHub refused the reviewer request`", "The reviewer opened the pull request, or has no access"], ["`changed since the tests ran`", "Update the branch from the target and run the check again"], ["Something is not classified", "Your Java has a new class. Add it to `references/language-surface.md`"]], [2.4, 4.1]))
chapter("12. How well it works, and its limits", h2("Measured on NIST Juliet Java 1.3"), p("Juliet is an independent test suite with one deliberate defect per case and corrected versions of the same code. All 25,477 cases of 112 weakness types were read without compiling."),
        table(["Form of the case", "Cases", "Defect found", "Corrected code also reported"], [["Straight code", "841", "88%", "2%"], ["Inside conditions and loops", "11,929", "90%", "2%"], ["Spread over methods, classes and files", "12,707", "93%", "2%"], ["All", "25,477", "91%", "2%"]], [2.9, 0.9, 1.1, 1.6]),
        p("Two thirds of the missed cases, 1,517, begin with the property `user.home`, which Java sets itself and which this skill does not treat as input from outside. Without them, 97% are found. Others are left out on purpose, because they would flood a report: ordinary comments such as TODO, random numbers without a security use, and catching a general exception."),
        h2("Measured on the OWASP Benchmark 1.2"), p("The benchmark has 2,740 small web pages of 11 kinds of weakness, about half of them safe. The scanner found all 1,415 pages with a defect and reported none of the 1,325 safe ones."),
        p("The checks were improved while looking at these results, so expect lower numbers on your code. Proofs remove false alarms; people and the agent must find what the tools miss."),
        h2("Limits"), bullets("The scanner reads without compiling or starting anything. What a framework wires together at run time, by injection, reflection, proxies or generated code, can be missed, and so can defects that need knowledge of the design.", "Proofs run on this computer, not on the gateway or server. Another Java version, vendor or operating system can behave differently.",
        "Tested on Linux with OpenJDK 8, 11, 17, 21 and 25. The checks for Ignition, Niagara, OSGi, Android, Java ME, Java Card and real-time Java were written from public documents and tested on made-up samples and public example projects only. The chapter on gaps says why, and how to close this.", "Safety and access checks go by names. They do not show that a safety function is right, and nothing here shows compliance with CERT Java or OWASP ASVS.",
        "It opens pull requests on GitHub only. For everything else it writes a patch and a decision form.",
        "Tests run your code. Secrets are removed from its environment, but this is not a sandbox. Use a container for code you do not trust.", "A clean result means nothing was found by these methods. It does not mean the code has no defects."),
        h2("Independence"), p("The automation that writes a fix also tests it. This does not meet requirements for independent testers, such as SVV-5 Independence of testers in ISA/IEC 62443-4-1. Have different people verify the fixes where that applies."))
gap_chapters(SKILL, 13)
parts = []
for group, title in rules.GROUPS.items():
    rows = [[f"`{k}`", v[1].replace("&", "&amp;").replace("<", "&lt;"), v[0]] for k, v in rules.RULES.items() if k.startswith(f"JAVA-{group}-")]
    if rows:
        parts += [h2(title) if parts else p(f"**{title}**"), table(["Check", "Defect", "CWE"], rows, [1.1, 4.4, 1.0])]
chapter("Appendix: automatic checks", p(f"These {len(rules.RULES)} checks run automatically. `references/checks.md` explains how to prove and repair each one. The full scope of the skill is `references/language-surface.md`."), *parts)
build(SKILL, "Java Security Defect Testing", ["Java Security", "Defect Testing"],
      ["An AI skill for finding, proving and fixing defects in Java code,", "with a person deciding every fix."], "1.0.0")
