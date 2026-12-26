#!/usr/bin/env python3
"""Build User_Guide.pdf for the Python security defect testing skill. Needs reportlab."""
import os
import re
import sys

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (BaseDocTemplate, Frame, KeepTogether, PageBreak, PageTemplate, Paragraph, Preformatted,
                                Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SKILL = os.path.join(ROOT, "Programming_Languages", "python-security-defect-testing")
sys.path.insert(0, os.path.join(SKILL, "scripts"))
import scan  # noqa: E402

NAVY, LINE, FILL = colors.HexColor("#14365c"), colors.HexColor("#c5ced9"), colors.HexColor("#f1f4f8")
T = "Python Security Defect Testing: User Guide"
S = {"b": ParagraphStyle("b", fontName="Helvetica", fontSize=11, leading=15.5, spaceAfter=8),
     "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=19, leading=23, textColor=NAVY, spaceAfter=10),
     "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=13, leading=17, textColor=NAVY, spaceBefore=10, spaceAfter=5, keepWithNext=1),
     "c": ParagraphStyle("c", fontName="Helvetica", fontSize=9.5, leading=12.5), "ch": ParagraphStyle("ch", fontName="Helvetica-Bold", fontSize=9.5, leading=12.5, textColor=colors.white),
     "code": ParagraphStyle("code", fontName="Courier", fontSize=8.6, leading=11.8, backColor=FILL, borderPadding=6, leftIndent=6, rightIndent=6, spaceBefore=6, spaceAfter=13),
     "l": ParagraphStyle("l", fontName="Helvetica", fontSize=11, leading=15, leftIndent=16, bulletIndent=3, spaceAfter=4)}


def fmt(t):
    t = t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    t = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", t)
    return re.sub(r"`(.+?)`", r'<font face="Courier" size="9">\1</font>', t)


p = lambda t: Paragraph(fmt(t), S["b"])
h2 = lambda t: Paragraph(fmt(t), S["h2"])
code = lambda t: Preformatted(t.strip("\n"), S["code"])
bullets = lambda *x: [Paragraph(fmt(t), S["l"], bulletText="\u2022") for t in x] + [Spacer(1, 6)]
steps = lambda *x: [Paragraph(fmt(t), S["l"], bulletText=f"{n}.") for n, t in enumerate(x, 1)] + [Spacer(1, 6)]


def table(head, rows, widths):
    t = Table([[Paragraph(fmt(c), S["ch"]) for c in head]] + [[Paragraph(fmt(c), S["c"]) for c in r] for r in rows],
              colWidths=[w * inch for w in widths], repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), NAVY), ("GRID", (0, 0), (-1, -1), 0.5, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, FILL]), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
    return [t, Spacer(1, 12)]


class Doc(BaseDocTemplate):
    def afterFlowable(self, f):
        if isinstance(f, Paragraph) and f.style.name == "h1" and f.getPlainText() != "Contents":
            key = f"s{self.seq.nextf('s')}"
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(f.getPlainText(), key)
            self.notify("TOCEntry", (0, f.getPlainText(), self.page, key))


def footer(c, d):
    c.setFont("Helvetica", 9)
    c.setFillColor(colors.HexColor("#5a6675"))
    c.drawString(inch, 0.6 * inch, T)
    c.drawRightString(7.5 * inch, 0.6 * inch, f"Page {d.page}")


def cover(c, d):
    c.setFillColor(NAVY)
    c.rect(0, 0, *letter, stroke=0, fill=1)
    c.setFillColor(colors.white)
    c.setFont("Helvetica-Bold", 32)
    c.drawString(inch, 7.4 * inch, "Python Security")
    c.drawString(inch, 6.9 * inch, "Defect Testing")
    c.setFont("Helvetica", 17)
    c.drawString(inch, 6.4 * inch, "User Guide")
    c.setFont("Helvetica", 12)
    for n, t in enumerate(("Version 1.0.0", "An AI skill for finding, proving and fixing defects in Python code,", "with a person deciding every fix.")):
        c.drawString(inch, (5.6 - n * 0.27) * inch, t)
    c.drawString(inch, 1.25 * inch, "Isiah Jones")
    c.drawString(inch, 1.0 * inch, "Licensed under GPL-3.0")


toc = TableOfContents(levelStyles=[ParagraphStyle("t", fontName="Helvetica", fontSize=11.5, leading=21)])
story = [Spacer(1, 1), PageBreak(), Paragraph("Contents", S["h1"]), toc]


def chapter(title, *parts):
    story.extend([PageBreak(), Paragraph(fmt(title), S["h1"])])
    for x in parts:
        story.extend(x if isinstance(x, list) else [x])


SH = "python3 scripts/"
chapter("1. What this skill does",
        p("This skill lets an AI agent test Python code for defects the way a disciplined test team would. It finds possible defects, proves each one by running a test, "
          "shows how they connect, and opens a pull request with the exact fix. A person decides what happens to each one."),
        h2("What it covers"), bullets("The whole Python language: every public standard library module, builtin and syntax element.",
        "Installed packages and the C, C++, Rust, Fortran, Go or Java code inside them.",
        "The legacy backlog: old Python versions, Python 2 code, removed features and outdated packages.",
        "Every API, message handler, AI agent tool and command line input.", "Exposure: sensitive files, credentials, open cloud and network settings, and third-party build actions."),
        h2("What it never does"), bullets("Approve or merge its own fixes.", "Call something a defect without a test, or a stated reason why no test was possible.",
        "Send findings to a public repository unless a person allows it.", "Test live or production systems."),
        h2("Which file to use"), table(["Your AI", "Give it"], [["Agent that can run commands", "`SKILL.md`, with the whole catalog folder beside it"],
        ["Language model without tools", "The single file from `downloads`"], ["Multimodal model (images, video, voice, binary files)", "The same single file"],
        ["Machine learning model", "`variants/ml/`"]], [2.9, 3.6]),
        p("Only an agent can confirm a defect, because only an agent can run the tests. The others produce candidates in the same format for an agent to test."))
chapter("2. Install and first run",
        h2("You need"), bullets("Python 3.9 or later, git and openssl.", "The code to test, wherever it lives. Never point it at a live control system.",
        "Only for pull requests: a private GitHub repository and a token in `GH_TOKEN`."),
        h2("Download"), code("git clone https://github.com/isiahjonesSTEM/security-methodology\ncd security-methodology/AI_Tools_Research/AI_Skills_and_Agent_Tasks\ncd Programming_Languages/python-security-defect-testing"),
        p("Or download the zip file from the `downloads` folder. Keep the folder structure, because the skill uses the shared tools beside it."),
        h2("Check it on your computer"), code(SH + "surface.py --self-check\npython3 evals/run_evals.py"),
        p("The first command confirms that your Python version is fully classified. The second runs the skill's own tests in about a minute. It needs the `pytest` and `requests` packages and sends nothing outside your computer."),
        h2("Your first look at a project"), code(SH + "scan.py YOUR_CODE\n" + SH + "connect.py YOUR_CODE --out results"),
        p("Open `results/connections.md`. It lists every candidate, what they share, and what to fix first. Nothing has been changed or run yet."),
        h2("Using an agent"), p("Point the agent at `SKILL.md` and say what to test. For example:"),
        code("Use the skill in python-security-defect-testing/SKILL.md on the code in\n./plantlink. Our Python is ./venv/bin/python. Open pull requests to\nour private repository OWNER/NAME and ask LOGIN to review them."))
chapter("3. Feeding the skill to your AI", p("The skill is made for your AI to learn and apply to **your** code. The code does not have to be in this repository, on GitHub, or in any repository."),
        h2("Three ways to give it"), table(["Way", "How"], [["Attach it", "Give a chat or multimodal model the single file from `downloads`, then attach or paste the code"], ["Install it", "Put the skill folder where your agent keeps its skills, with the rest of the catalog beside it"],
        ["Point to it", "Tell an AI that can browse to read `START_HERE_FOR_AI.md` in the catalog folder"]], [1.2, 5.3]),
        h2("What to say"), code("Read START_HERE_FOR_AI.md in the AI_Skills_and_Agent_Tasks folder of\ngithub.com/isiahjonesSTEM/security-methodology and use the skill that fits.\nTest my code in ./plantlink. Show me every finding and wait for my\napproval before you change anything."),
        h2("Where your code can be"), code(SH + "intake.py SOURCE --out work/code"),
        table(["Your code is in", "Use as SOURCE"], [["A folder, drive or network share", "The folder"], ["One script", "The file"], ["A zip, wheel or tar archive", "The archive. It is extracted safely and never run"], ["A Jupyter notebook", "The notebook. Findings point back to the cell"],
        ["GitHub, GitLab, Bitbucket, Azure DevOps or your own git server", "The git address"], ["A chat or a document", "`-`, then paste the code"], ["A device or controller", "Export the files first, then use the folder"]], [3.0, 3.5]),
        p("The work copy is separate, so your original never changes. Use `work/code` wherever this guide says TARGET or REPO."),
        h2("Teaching a machine learning model"), p("`variants/ml/export_training.py` turns your own tested results into training records. Only proven results are exported. The file contains your code, so keep it private."))
chapter("4. How the work flows",
        table(["Step", "What happens", "Result"], [["1. Map", "Lists everything the code uses, its packages, legacy items, interfaces and exposure", "`surface.json`, `deps.json`, `facts.json`, `interfaces.json`"],
        ["2. Find", "Finds candidates, then the agent reads the code for what tools miss", "`findings.json`"], ["3. Prove", "Runs a test for each candidate", "`results.json`, `report.md`"],
        ["4. Connect", "Groups shared causes, traces outside input, sets the fix order", "`connections.md`"], ["5. Fix", "One branch per finding or shared cause", "A branch"],
        ["6. Retest", "Same tests on the old and new code, plus your own tests", "`evidence.json`, `pull-request.md`"], ["7. Ask", "Opens the pull request", "Your decision"],
        ["8. Hand over", "Calls the next skill, after your decision", "A handoff file"]], [1.0, 3.6, 1.9]),
        h2("What the results mean"), table(["Result", "Meaning"], [["Confirmed", "Normal use works, harmless input is quiet, and the attack takes effect"], ["Not reproduced", "Normal use works and the attack has no effect"],
        ["Needs a person", "No safe test is possible, or the code does it on purpose. The reason is given"], ["Inconclusive", "The test did not run properly. This never counts as a pass"]], [1.5, 5.0]))
chapter("5. Commands", p("Run these from the skill folder. Every command has `--help`."),
        h2("Map"), code(SH + "surface.py TARGET --out work/surface.json\n" + SH + "deps.py --python TARGET_PYTHON --project TARGET --out work/deps.json\n" + SH + "legacy.py TARGET --collect work/facts.json --osv\n" + SH + "legacy.py TARGET --facts work/facts.json\n"
        + SH + "legacy.py --interpreter TARGET_PYTHON\n" + SH + "interfaces.py TARGET --out work/interfaces.json"),
        p("**Privacy:** `--collect` sends package names to pypi.org. `--osv` sends package names and versions to osv.dev. No other command in this chapter sends data about your project until you add `--send`. Leave both off if your package list is confidential."),
        h2("Find and prove"), code(SH + "scan.py TARGET --facts work/facts.json --out work/findings.json\n" + SH + "prove.py init --target TARGET --facts work/facts.json \\\n    --record work/record.json\n" + SH + "prove.py run --target TARGET --facts work/facts.json \\\n    --record work/record.json --out work/results --python TARGET_PYTHON"),
        h2("Connect"), code(SH + "connect.py TARGET --results work/results/results.json \\\n    --deps work/deps.json --facts work/facts.json --out work/connections"),
        h2("Retest and open a pull request"), code(SH + "fix_pr.py check --repo REPO --base main --head BRANCH \\\n    --fingerprint ID --fix work/fix.json --out work/pr\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN --send"),
        p("The second command only shows what would be sent. Add `--send` to open the pull request. For a shared cause, list all finding IDs separated by commas."),
        h2("Without GitHub"), code(SH + "fix_pr.py package --repo work/code --out work/pr"),
        p("This writes the review page, the change as `fix.patch`, and `decision.json` for you to fill in. Use them in the review tool, ticket or email you already have."))
chapter("6. Writing a proof test",
        p("A proof has three parts. Each runs in its own process with an empty work folder. Copy `assets/proof-template.py` and fill it in."),
        table(["Part", "Question", "Must return"], [["`normal_use`", "Does ordinary input still work?", "True"], ["`control`", "Does harmless input look like an attack?", "False"], ["`attack`", "Does hostile input take effect?", "True if it does"]], [1.4, 3.6, 1.5]),
        h2("Example: a shell command built from a folder name"), code('''import os
from plant.tools import list_folder

def check(work, extra):
    marker = os.path.join(work, "marker")
    list_folder(work + extra.format(marker))
    return os.path.exists(marker)

def normal_use(target, work):
    open(os.path.join(work, "a.txt"), "w").close()
    return "a.txt" in list_folder(work)

def control(target, work):
    return check(work, "")

def attack(target, work):
    return check(work, "; touch {}")'''),
        h2("The skill refuses a proof that"), bullets("never runs the flagged line", "reports an attack on harmless input", "tries to connect to another computer", "breaks normal use"),
        p("For TLS findings, copy `assets/tls-adapter-template.py` instead. The skill starts its own test servers with good, self-signed, untrusted, wrong-name and expired certificates, and judges the result from the server side."))
chapter("7. Reviewing a fix", p("Each fix comes with a review page, as a pull request or as a file. It is written so you can decide without reading the whole project."),
        table(["Part", "What to look for"], [["What and where", "The weakness, file, line and function"], ["Why it matters", "Does this apply to how you really use the code?"], ["Exact fix and change", "Is this the change you would make?"],
        ["What will behave differently", "Will it break equipment, users or other systems? This is the most important part to check"], ["How to undo", "Can you go back quickly?"], ["Checks", "Every line must say Pass"], ["Questions only you can answer", "Answer these before you merge"],
        ["Deeper testing", "Which skill or person should look next"]], [2.1, 4.4]),
        h2("Your choices"), bullets("**Approve and merge** when the fix and its effects are right.", "**Edit** the branch, then run the check again. The old results do not cover your edit.", "**Reject** by closing it, and write the reason in a comment. The finding stays open and is not raised again."),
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
        code("cd ../../Workflow_and_Traceability/skill-chaining\npython3 chain.py handoff --evidence EVIDENCE --needs defect-testing:sql \\\n    --reason \"why it is needed\" --out handoffs\npython3 chain.py route --folder handoffs"),
        table(["Answer", "Meaning"], [["`run`", "The next skill may start"], ["`waiting`", "You have not decided the pull request yet"], ["`needs_person`", "That skill does not exist yet, so a person takes it"], ["`stopped`", "It was rejected, merged by a bot, looped, or grew too long"]], [1.5, 5.0]),
        p("`INTERDEPENDENCIES.md` shows every language, logic language, protocol, conduit and peripheral in the plan, what each depends on, and which skills are available."))
chapter("11. When something goes wrong", table(["You see", "Do this"], [["`lines ... never ran`", "The proof does not reach the flagged code. Call the real function with input that gets there"], ["`control returned True`", "The test sees an attack where there is none. Fix how it looks for the effect"],
        ["`leaves this machine`", "The test tried to reach another computer. Use a local stand-in"], ["`Nothing new` blocked", "The fix added a finding, renamed the function, or uses a package version that was not checked"], ["`Existing tests` blocked", "One of your tests passed before and does not now. Look at the name shown"],
        ["`NOT SCANNED`", "The file is not valid Python 3. It may be Python 2, which is a finding too"], ["`is PUBLIC`", "The repository is public. Use a private one"], ["`GitHub refused the reviewer request`", "The reviewer opened the pull request, or has no access"],
        ["`changed since the tests ran`", "Update the branch from the target and run the check again"], ["`NOT CLASSIFIED`", "Your Python version has something new. Add a row to `references/language-surface.md`"]], [2.4, 4.1]))
chapter("12. Limits", *[bullets("The scanner finds candidates by pattern. It misses values that arrive through settings, other files or `**options`. The agent's own reading and your reviewers are still needed.",
        "On its own labeled samples it finds 73 of 80 defects with no false alarms. The samples were written for this skill, so expect lower results on real code.", "It cannot test native code. It finds it and hands it over.",
        "The language and multimodal variants have not been measured across models.", "It checks only exact `==` package versions, not ranges or lock files.", "It opens pull requests on GitHub only. For everything else it writes a patch and a decision form.",
        "Tests run your code. Secrets are removed from its environment, but this is not a sandbox. Use a container for code you do not trust.", "A clean result means nothing was found by these methods. It does not mean the code has no defects."),
        h2("Independence"), p("The automation that writes a fix also tests it. This does not meet requirements for independent testers, such as SVV-5 in ISA/IEC 62443-4-1. Have different people verify the fixes where that applies. `references/standards.md` shows what each step supports and what it does not.")])
rows = [[f"`{k}`", v[1], v[0]] for k, v in scan.RULES.items()]
chapter("Appendix: automatic checks", p(f"These {len(rows)} checks run automatically. `references/checks.md` explains how to prove and repair each one. The full scope of the skill is `references/language-surface.md`."), table(["Check", "Defect", "CWE"], rows, [1.1, 4.4, 1.0]))

out = os.path.join(SKILL, "User_Guide.pdf")
doc = Doc(out, pagesize=letter, title=T, author="Isiah Jones", leftMargin=inch, rightMargin=inch, topMargin=0.9 * inch, bottomMargin=0.95 * inch)
frame = Frame(inch, 0.95 * inch, 6.5 * inch, 9.15 * inch, leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
doc.addPageTemplates([PageTemplate("cover", [frame], onPage=cover, autoNextPageTemplate="body"), PageTemplate("body", [frame], onPage=footer)])
doc.multiBuild(story)
print(out)
