#!/usr/bin/env python3
"""Build the user guide of the C security defect testing skill. Needs reportlab."""
import os
import sys

from guide_kit import build, bullets, chapter, code, gap_chapters, h2, p, steps, table

SKILL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Programming_Languages", "c-security-defect-testing")
sys.path.insert(0, os.path.join(SKILL, "scripts"))
import rules  # noqa: E402

SH = "python3 scripts/"
chapter("1. What this skill does",
        p("This skill lets an AI agent test C code for defects the way a disciplined test team would. It finds possible defects, proves each one by running a test, "
          "shows how they connect, and opens a pull request with the exact fix. A person decides what happens to each one."),
        p("C deserves its own depth. It does not protect memory, and it sits under most other languages, operating systems, protocol stacks, controllers and devices, so one defect in it can reach all of them."),
        h2("What it covers"), bullets("The whole language from K&R code to C23, with every ISO C and POSIX header, and every `#if` branch.", "Applications, libraries, drivers, embedded and RTOS firmware, interrupts and protocol handlers.",
        "The C under other languages, and Windows, macOS and embedded compiler projects.", "Security, functional safety, access and code quality.",
        "The legacy backlog: old compilers, C libraries, operating systems and build images, obsolete functions, and copied-in libraries with their known vulnerabilities.",
        "The build, interfaces, secrets and exposure."),
        h2("What it never does"), bullets("Approve or merge its own fixes.", "Call something a defect without a test, or a stated reason why no test was possible.", "Write code that takes over a program. A sanitizer report at the flagged line is the proof.",
        "Send findings to a public repository unless a person allows it, or touch a device or production system."),
        h2("Which file to use"), p("Only an agent can confirm a defect, because only it can run the tests."), table(["Your AI", "Give it"], [["Agent that can run commands", "`SKILL.md`, with the whole catalog folder beside it"],
        ["Language model without tools", "The single file from `downloads`"], ["Multimodal model (images, video, voice, binary files)", "The same single file"],
        ["Machine learning model", "`variants/ml/`"]], [2.9, 3.6]))
chapter("2. Install and first run",
        h2("You need"), bullets("Python 3.9 or later and git. The tools are written in Python; your code stays C.", "For proofs: gcc with its sanitizer libraries, or clang with its own. On Debian or Ubuntu, `build-essential` has what gcc needs.", "The code to test, wherever it lives. Never point it at running production. Tests on a real device go to `dynamic-testing`.",
        "Only for pull requests: a private GitHub repository and a token in `GH_TOKEN`."),
        h2("Download"), code("git clone https://github.com/isiahjonesSTEM/security-methodology\ncd security-methodology/AI_Tools_Research/AI_Skills_and_Agent_Tasks\ncd Programming_Languages/c-security-defect-testing"),
        p("Or download the zip file from the `downloads` folder. Keep the folder structure, because the skill uses the shared tools beside it."),
        h2("Check it on your computer"), code(SH + "surface.py --self-check\npython3 evals/run_evals.py"),
        p("The first command confirms that every function in your C headers is classified. The second runs the skill's own tests in about half a minute. It sends nothing outside your computer."),
        h2("Your first look at a project"), code(SH + "scan.py YOUR_CODE\n" + SH + "connect.py YOUR_CODE --out results"),
        p("Open `results/connections.md`. It lists every candidate, what they share, and what to fix first. Nothing has been changed, compiled or run yet."),
        h2("Using an agent"), p("Point the agent at `SKILL.md` and say what to test. For example:"),
        code("Use the skill in c-security-defect-testing/SKILL.md on the code in\n./gateway. It builds with make and runs on 32-bit ARM. Open pull\nrequests to our private repository OWNER/NAME and ask LOGIN to\nreview them."))
chapter("3. Feeding the skill to your AI", p("The skill is made for your AI to learn and apply to **your** code. The code does not have to be in this repository, on GitHub, or in any repository."),
        h2("Three ways to give it"), table(["Way", "How"], [["Attach it", "Give a chat or multimodal model the single file from `downloads`, then attach or paste the code"], ["Install it", "Put the skill folder where your agent keeps its skills, with the rest of the catalog beside it"],
        ["Point to it", "Tell an AI that can browse to read `START_HERE_FOR_AI.md` in the catalog folder"]], [1.2, 5.3]),
        h2("What to say"), code("Read START_HERE_FOR_AI.md in the AI_Skills_and_Agent_Tasks folder of\ngithub.com/isiahjonesSTEM/security-methodology and use the skill that fits.\nTest my code in ./gateway. Show me every finding and wait for my\napproval before you change anything."),
        h2("Where your code can be"), code(SH + "intake.py SOURCE --out work/code"),
        table(["Your code is in", "Use as SOURCE"], [["A folder, drive or network share", "The folder"], ["One C file", "The file"], ["A zip or tar archive", "The archive. It is extracted safely and never run"], ["GitHub, GitLab, Bitbucket, Azure DevOps or your own git server", "The git address"], ["A chat or a document", "`-`, then paste the code"], ["A vendor or embedded tool project", "The project folder, with its settings files"], ["Only a compiled file or firmware image", "The folder with the file. The build checks read it; for its content use the multimodal variant"]], [3.0, 3.5]),
        p("The work copy is separate, so your original never changes. Use `work/code` wherever this guide says TARGET or REPO."),
        h2("Teaching a machine learning model"), p("`variants/ml/export_training.py` turns your own tested results into training records. Only proven results are exported. The file contains your code, so keep it private."))
chapter("4. How the work flows",
        table(["Step", "What happens", "Result"], [["1. Map", "Lists everything the code uses, its libraries, legacy items, interfaces and exposure", "`surface.json`, `facts.json`, `interfaces.json`"],
        ["2. Find", "Finds candidates, then the agent reads the code for what tools miss", "`findings.json`"], ["3. Prove", "Builds and runs a small test for each candidate, with sanitizers", "`results.json`, `report.md`"],
        ["4. Connect", "Groups shared causes, traces outside input, sets the fix order", "`connections.md`"], ["5. Fix", "One branch per finding or shared cause", "A branch"],
        ["6. Retest", "Same tests on the old and new code, plus your own tests", "`evidence.json`, `pull-request.md`"], ["7. Ask", "Opens the pull request", "Your decision"],
        ["8. Hand over", "Calls the next skill, after your decision", "A handoff file"]], [1.0, 3.6, 1.9]),
        h2("What the results mean"), table(["Result", "Meaning"], [["Confirmed", "Normal use works, harmless input is quiet, and the attack takes effect or a sanitizer reports it in the flagged function"], ["Not reproduced", "Normal use works and the attack has no effect"],
        ["Needs a person", "It needs the real hardware, no safe test is possible, or the code does it on purpose. The reason is given"], ["Inconclusive", "The test did not build or run properly. This never counts as a pass"]], [1.5, 5.0]),
        h2("What a sanitizer is"), p("A sanitizer is a part of the compiler that watches a program while it runs and stops it at the first bad memory access, race or undefined step. C often keeps running after such a mistake, so without it a test can pass while memory is already damaged."))
chapter("5. Commands", p("Run these from the skill folder. The main commands have `--help`."),
        h2("Map"), code(SH + "surface.py TARGET --out work/surface.json\n" + SH + "deps.py TARGET --osv --dates --out work/facts.json\n" + SH + "interfaces.py TARGET --out work/interfaces.json"),
        p("**Privacy:** `--osv` sends library names, versions and submodule commits to osv.dev. `--dates` asks endoflife.date for product names. No other command in this chapter sends data about your project until you add `--send`. Leave both off if your library list is confidential."),
        h2("Find and prove"), code(SH + "scan.py TARGET --facts work/facts.json --analyze --out work/findings.json\n" + SH + "prove.py init --target TARGET --facts work/facts.json --analyze \\\n    --record work/record.json\n" + SH + "prove.py run --target TARGET --facts work/facts.json --analyze \\\n    --record work/record.json --out work/results --cc gcc"),
        p("`--analyze` adds the compiler's own analyzer for files that compile here. The scan works without it, and without your headers."),
        h2("Connect"), code(SH + "connect.py TARGET --results work/results/results.json \\\n    --facts work/facts.json --analyze --out work/connections"),
        h2("Retest and open a pull request"), code(SH + "fix_pr.py check --repo REPO --base main --head BRANCH \\\n    --fingerprint ID --fix work/fix.json --out work/pr \\\n    --earlier work/results/results.json \\\n    work/connections/connections.json \\\n    --by \"Dana Lee\" --why \"WHY YOU FIX IT NOW\"\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN --send"),
        p("The second command only shows what would be sent. Add `--send` to open the pull request. For a shared cause, list all finding IDs separated by commas."),
        h2("Without GitHub"), code(SH + "fix_pr.py package --repo work/code --out work/pr"),
        p("This writes the review page, the change as `fix.patch`, and `decision.json` for you to fill in. Use them in the review tool, ticket or email you already have."))
chapter("6. Writing a proof test",
        p("A proof has three parts. Each runs in its own process with an empty work folder. Copy `assets/proof-template.c` and fill it in."),
        table(["Part", "Question", "Must return"], [["`normal_use`", "Does ordinary input still work?", "1"], ["`control`", "Does harmless input look like an attack?", "0"], ["`attack`", "Does hostile input take effect?", "1, or a sanitizer report"]], [1.4, 3.4, 1.7]),
        h2("Example: a length field that is trusted"), p("The code under test copies as many bytes as the message says into a buffer of 32."), code("""#include <stdint.h>
#include <string.h>
#include TARGET_FILE

static int ask(int length) {
    uint8_t frame[40] = {0, (uint8_t)length, 7};
    return handle_request(frame, sizeof frame);
}
int normal_use(void) { return ask(4) == 7; }
int control(void)    { return ask(32) != 7; }
int attack(void)     { ask(200); return 0; }"""),
        p("`attack` returns 0 and is still confirmed, because the sanitizer reports the write past the buffer inside `handle_request`."),
        h2("When the file does not compile alone"), p("Add a `build` entry to the record. It can name more source files, include folders, macro values, compiler flags, a time limit and the checker. `stubs` is a folder of small stand-in headers for hardware or vendor code. Say what they replace."),
        table(["Checker", "Use it for"], [["`address`", "Memory and undefined behavior. This is the default"], ["`thread`", "Races between threads"], ["`memory`", "Values read before they are set. Needs clang"], ["`none`", "Code that cannot run under a sanitizer"]], [1.4, 5.1]),
        p("**The skill refuses a proof** that never runs the flagged line, reports an attack on harmless input, breaks normal use, connects to another computer, or gets its report from another function."))
chapter("7. Reviewing a fix", p("Each fix comes with a review page, as a pull request or as a file. It is written so you can decide without reading the whole project."),
        table(["Part", "What to look for"], [["What and where", "The weakness, file, line and function"], ["Why it matters", "Does this apply to how you really use the code?"], ["Exact fix and change", "Is this the change you would make?"],
        ["What will behave differently", "Will it break equipment, timing, memory use or old devices? Does it need a hardware test, a download window or a recertification? This is the most important part to check"], ["How to undo", "Can you go back quickly?"], ["Checks", "Every line must say Pass"], ["Questions only you can answer", "Answer these before you merge"],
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
        code("cd ../../Workflow_and_Traceability/skill-chaining\npython3 chain.py handoff --evidence EVIDENCE --needs defect-testing:rust \\\n    --reason \"why it is needed\" --out handoffs\npython3 chain.py route --folder handoffs"),
        table(["Answer", "Meaning"], [["`run`", "The next skill may start"], ["`waiting`", "You have not decided the pull request yet"], ["`needs_person`", "That skill does not exist yet, so a person takes it"], ["`stopped`", "It was rejected, merged by a bot, looped, or grew too long"]], [1.5, 5.0]),
        p("`INTERDEPENDENCIES.md` shows every language, logic language, operating system, virtualization platform, peripheral, protocol and conduit in the plan, what each depends on, and which skills are available."))
chapter("11. When something goes wrong", table(["You see", "Do this"], [["`does not compile`", "Add the missing sources, include folders, macros or stand-in headers under `build`"], ["`lines ... never ran`", "The proof does not reach the flagged code. Call the real function with input that gets there"],
        ["`control returned 1`", "The test sees an attack where there is none. Fix how it looks for the effect"], ["`leaves this machine`", "The test tried to reach another computer. Use a local stand-in"],
        ["No sanitizer library", "Install the sanitizer package of your compiler, or use the other compiler with `--cc`"], ["`Nothing new` blocked", "The fix added a finding, renamed the function, or uses a library version that was not checked"],
        ["`Existing tests` blocked", "One of your tests passed before and does not now"], ["C++ listed as not read", "Test them with the C++ skill, and put both results on the POA&M"], ["`is PUBLIC`", "The repository is public. Use a private one"],
        ["`GitHub refused the reviewer request`", "The reviewer opened the pull request, or has no access"], ["`changed since the tests ran`", "Update the branch from the target and run the check again"], ["Something is not classified", "Your headers have a new function. Add it to `references/language-surface.md`"]], [2.4, 4.1]))
chapter("12. How well it works, and its limits", h2("Measured on NIST Juliet 1.3"), p("Juliet is an independent test suite with one deliberate defect per case and corrected versions of the same code. All 32,136 C cases of 28 weakness types were read without compiling."),
        table(["Form of the case", "Cases", "Defect found", "Corrected code also reported"], [["Straight code", "934", "68%", "5%"], ["Inside conditions and loops", "15,878", "66%", "5%"], ["Spread over functions, pointers and files", "15,324", "38%", "15%"], ["All", "32,136", "53%", "10%"]], [2.9, 0.9, 1.1, 1.6]),
        p("The checks were improved while looking at these results, so expect lower numbers on your code. Proofs remove false alarms; people and the agent must find what the tools miss."),
        h2("Limits"), bullets("Values passed through structures, function pointers and complex macros can be missed, and so can defects that need knowledge of the design.", "Proofs run on this computer, not on the target. Another processor, compiler or operating system can behave differently.",
        "Proofs were tested with gcc on Linux. The checks for Windows, macOS and embedded compilers were tested on made-up samples only. Chapter 14 says why, and how to close this.", "Safety and access checks go by names. They do not show that a safety function is right, and nothing here shows compliance with MISRA C or CERT C.", 
        "It opens pull requests on GitHub only. For everything else it writes a patch and a decision form.",
        "Tests run your code. Secrets are removed from its environment, but this is not a sandbox. Use a container for code you do not trust.", "A clean result means nothing was found by these methods. It does not mean the code has no defects."),
        h2("Independence"), p("The automation that writes a fix also tests it. This does not meet requirements for independent testers, such as SVV-5 Independence of testers in ISA/IEC 62443-4-1. Have different people verify the fixes where that applies."))
gap_chapters(SKILL, 13)
parts = []
for group, title in rules.GROUPS.items():
    rows = [[f"`{k}`", v[1], v[0]] for k, v in rules.RULES.items() if k.startswith(f"C-{group}-")]
    parts += [h2(title) if parts else p(f"**{title}**"), table(["Check", "Defect", "CWE"], rows, [1.1, 4.4, 1.0])]
chapter("Appendix: automatic checks", p(f"These {len(rules.RULES)} checks run automatically. `references/checks.md` explains how to prove and repair each one. The full scope of the skill is `references/language-surface.md`."), *parts)
build(SKILL, "C Security Defect Testing", ["C Security", "Defect Testing"],
      ["An AI skill for finding, proving and fixing defects in C code,", "with a person deciding every fix."], "1.0.0")
