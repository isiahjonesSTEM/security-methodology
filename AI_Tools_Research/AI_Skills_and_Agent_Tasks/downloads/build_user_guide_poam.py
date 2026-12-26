#!/usr/bin/env python3
"""Build the user guide of the POA&M and traceability skill. Needs reportlab."""
import os

from reportlab.platypus import PageBreak
from guide_kit import build, bullets, chapter, code, gap_chapters, h2, p, picture, steps, table

SKILL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Workflow_and_Traceability", "poam-and-traceability")
T, R = "python3 scripts/tracker.py --db poam.db ", "python3 scripts/report.py --db poam.db "

chapter("1. What this skill does",
        p("This skill keeps one record of every finding until it is fixed, tested and closed. It is your POA&M and punch list, with a full history of who decided what, when and why."),
        h2("What it does for you"), bullets("Fills in the list from the results of the other skills.", "Asks people for what only people can give: owners, dates, severity, decisions and reasons.",
        "Holds a final review before anything is officially closed, by you or by the AI if you allow it.", "Shows progress on a live dashboard, and exports to Excel, CSV, PDF, Word, JSON and HTML.", "Keeps trackers and dashboards you already have up to date."),
        h2("What it never does"), bullets("Decide for you, or let an AI agent approve, reject or accept a risk, or close an item you did not let it close.", "Drop an item because a scan no longer shows it.", "Write issues to a public repository."),
        h2("Which file to give your AI"), table(["Your AI", "Give it"], [["Agent that can run commands", "`SKILL.md`, with the whole catalog folder beside it"], ["Language model without tools", "`variants/llm.md`"],
        ["Multimodal model, for photos, scans and recordings", "`variants/llm.md` and `variants/lmm.md`"], ["Machine learning model", "`variants/ml.md`"]], [3.2, 3.3]))
chapter("2. The life of an item", table(["Status", "What it waits for", "Who moves it on"], [["Open", "A fix or a decision", "A skill proposes a fix, or a person decides"], ["Awaiting decision", "Your decision on a proposed fix", "A person"],
        ["Approved", "The fix to be applied", "The AI or the person you chose"], ["Fixed", "A test", "A person or an agent"], ["Final review", "A choice: close, retest or open again", "A person, or the AI if you allowed it"], ["Closed", "Nothing. It opens again if the finding returns", ""],
        ["Deferred or risk accepted", "Its end date, then it opens again", "A person sets the date"]], [1.5, 2.4, 2.6]),
        h2("What needs a person"), p("A person approves every fix before it is applied. With that decision, you also choose who does the final review after the fix is tested: a person, or the AI. If you say nothing, it stays with a person."),
        h2("The final review"), p("When a fix passes its test, the item stops for a final review. There are three choices:"),
        table(["Choice", "Use it when", "What happens"], [["Close", "You are satisfied with the fix and the test", "The item is officially closed"], ["Retest", "Something changed, or the test missed something", "It is tested again and comes back for another final review"], ["Open again", "The fix is wrong or incomplete", "It needs a new or changed fix, and a new approval"]], [1.1, 2.8, 2.6]),
        PageBreak(), h2("Let the AI do the final review"), p("With many findings, you can hand this step to the AI when you approve a fix. You choose what it may do: close, retest, reopen, or all three."),
        table(["Where you decide", "How to allow it"], [["Pull request", "Before you merge, add this line to a comment or review: `AI final review: close, retest, reopen`"], ["Decision form", "Set `ai_final_review` to `close, retest, reopen`"], ["Command", "Add `--ai-final close,retest,reopen` to the approval, or use `delegate` for one or many items you already approved"]], [1.4, 5.1]),
        p("It covers only the items you name, and it ends if an item opens again. You can take it back at any time. The history shows who allowed it, and whether a person or an AI did each step."),
        p("If a contract or standard asks for independent testing, have someone else do the test and record it under their name."))
chapter("3. Set up", h2("You need"), bullets("Python 3.9 or later. Nothing else to install.", "A private place for the record: your computer, a shared drive or a private repository."),
        h2("Create the record"), code(T + "init --project \"My project\"\n" + T + "policy \\\n    critical=7 high=30 medium=90 low=180 --by \"Your Name\""),
        p("The second command sets how many days each severity gets. The numbers are only an example, so use your own policy."),
        h2("Your changes are saved by themselves"), p("Every command is saved at once in `poam.db`. There is nothing to save by hand. Include this file in your backups."),
        h2("Using an agent"), code("Use the skill in poam-and-traceability/SKILL.md. Keep the record in\n~/private/plantlink/poam.db. Import the results in ./work, then tell me\nwhat needs a decision from me."))
chapter("4. Everyday use", h2("Bring in findings"), code(T + "import work/connections/connections.json \\\n    work/pr/evidence.json --by python-skill --agent"),
        p("Run this after every scan. New findings are added, known ones are updated, and closed ones that came back are opened again."),
        h2("See the list"), code(T + "list\n" + T + "list --overdue\n" + T + "show PL-0003"),
        h2("Give items an owner, a date and a severity"), code(T + "assign PL-0003 --owner \"Sam Ortiz\" \\\n    --due 2027-01-25 --severity high --by \"Dana Lee\""),
        p("Severity starts as a suggestion. It counts as confirmed only after a person sets it."),
        h2("Choose who makes each fix, and where"), code(T + "plan PL-0005 --fix-by ai \\\n    --found-in test,production --fix-in test,production --by \"Dana Lee\""), p("Choose `ai` or `person`. The Approved Fix Remediation guide explains this step."), h2("Fix, test and close"), code(T + "fixed PL-0005 --evidence evidence.json \\\n    --by python-skill --agent\n" + T + "verify PL-0005 pass --evidence evidence.json \\\n    --reason \"Repeated the attack on a clean copy\" --by python-skill --agent\n" + T + "applied PL-0005 production --by \"Dana Lee\""), h2("Do the final review"), code(T + "list --status final_review\n" + T + "final PL-0005 close --by \"Dana Lee\"\n" + T + "final PL-0011 retest --by \"Dana Lee\" \\\n    --reason \"Repeat it with the new gateway\""), h2("Hand it to the AI"), code(T + "decide PL-0012 approve --by \"Dana Lee\" \\\n    --ai-final close,retest\n" + T + "delegate PL-0003 PL-0004 \\\n    --allow close,retest --by \"Dana Lee\"\n" + T + "delegate PL-0004 --stop --by \"Dana Lee\""))
chapter("5. Recording decisions", table(["You decided by", "The tracker learns it from"], [["Merging, approving or closing a GitHub pull request", "`tracker.py --db poam.db sync-github`"], ["Filling in a decision form", "`tracker.py --db poam.db decide --form decision.json`"], ["Telling your AI or the team", "`tracker.py --db poam.db decide ID ...`"]], [3.1, 3.4]),
        h2("Your choices"), table(["Choice", "Effect", "Needs"], [["approve", "The fix may be applied", "Your name"], ["edit", "Approved with your changes", "Your name"], ["reject", "The fix is dropped and the finding stays open", "A reason"], ["defer", "Postponed", "A reason and an end date"], ["accept-risk", "Left as it is for now", "A reason and an end date"]], [1.2, 3.3, 2.0]),
        h2("Examples"), code(T + "decide PL-0004 reject --by \"Dana Lee\" \\\n    --reason \"Two gateways use self-signed certificates\"\n" + T + "decide PL-0007 accept-risk \\\n    --by \"Dana Lee\" --reason \"Offline tool, one user\" --until 2027-06-30"),
        h2("From GitHub"), p("The tracker records who approved, who merged and who closed, with GitHub's own times. A merge or close by a bot does not count. Set `GH_TOKEN` so it can read your repository. If someone closes a pull request without a comment, the tracker marks it \"no reason given\" so you can ask."))
chapter("6. Live dashboard", code(R + "serve"), p("Open the address it prints. The page refreshes every five seconds. It is read only, and only your computer can open it."),
        picture(os.path.join(SKILL, "assets", "dashboard_example.png"), 5.9))
chapter("7. Exports", code(R + "export reports\n" + R + "export reports --formats xlsx,pdf"),
        table(["Format", "Best for"], [["Excel (`xlsx`)", "Working lists. It has sheets for the POA&M, metrics and full history"], ["CSV", "Loading into other tools"], ["PDF", "A fixed copy for a meeting or a record"], ["Word (`docx`)", "Adding to a report"], ["JSON", "Everything, for dashboards, AI tools and backups"], ["HTML", "The dashboard as a snapshot in one file"]], [1.5, 5.0]),
        p("Changes made in an exported file do not flow back. Make changes in the tracker and export again."), p("Exports list weaknesses that are not fixed yet. The folder keeps itself out of git. Share the files with care."))
chapter("8. Trackers and dashboards you already have", h2("Find them"), code(R + "detect PROJECT_FOLDER"), h2("Allow each one, once"),
        code(R + "connect sheet csv lists/tracking.csv --by \"Dana Lee\"\n" + R + "connect grafana metrics \\\n    /srv/metrics --by \"Dana Lee\"\n" + R + "connect issues github-issues \\\n    OWNER/NAME --by \"Dana Lee\"\n" + R + "connect jira feed PROJECT --by \"Dana Lee\""),
        h2("Keep them up to date"), code(R + "update --send"),
        table(["Kind", "What happens"], [["`csv`", "Your table is updated in place. Your column names, extra columns and own rows stay"], ["`metrics`", "Writes a JSON file and a Prometheus text file for Grafana, Power BI and similar"], ["`github-issues`", "One issue per item, in private repositories only"],
        ["`feed`", "For Jira, Azure DevOps, ServiceNow, Monday or an Excel workbook. The tracker lists what changed, and your AI applies it with its own connection"]], [1.4, 5.1]),
        p("After you connect a target, your agent runs the update after every change without asking again. Only a person can connect one."))
chapter("9. Who approved what, and when", code(T + "history PL-0005\n" + T + "audit"),
        p("The history holds the item, time, name, person or agent, source, action, reason and evidence. Each evidence file is stored by name with a SHA-256 value, so you can show later that it is the same file."),
        p("`audit` checks that no entry was changed or removed and that every item matches its history. Run it before you hand over a report. If it finds a problem, stop and find out what happened."),
        h2("How far you can trust it"), bullets("A name is what someone typed, unless it came from GitHub. The tool does not check identity.", "The history shows tampering. It cannot stop someone who can replace the whole file. Keep dated exports or backups where that person cannot reach them."))
chapter("10. When something goes wrong", table(["You see", "Do this"], [["`has no proposed fix to approve`", "Import the evidence file of the fix first"], ["`has no plan`", "Say who makes the fix and which environments it goes to"], ["`is not in production yet`", "Apply it there and record it, or give a reason to close anyway"], ["`is not approved`", "Only approved fixes may be applied. Record the decision first"], ["`needs a fix approved by a person and a passed test`", "It is not ready for final review. Record the missing step first"],
        ["`no person handed the final review`", "A person does the final review, or allows the AI to do it for that item"], ["`no approval by a person on record`", "A person has to review and approve the fix"], ["`give a future end date`", "Add `--until` with a date after today"], ["`the form has no name or date`", "The person who decided has to fill in the form"], ["`is PUBLIC`", "Use a private repository"],
        ["`has no ID column`", "Add an ID or Finding ID column to your table, so rows can be matched"], ["The dashboard says history was changed", "Run `audit`, and do not send reports until you know why"], ["`database is locked`", "Something else is writing. Wait and try again"]], [2.7, 3.8]))
chapter("11. Limits", bullets("Decisions were read from real GitHub pull requests. Writing GitHub issues was tested only against a stand-in.", "Connections to Jira, ServiceNow, Azure DevOps and Excel workbooks depend on your AI, and were not tested here.",
        "The language and multimodal variants have not been measured across models.", "One person or automation should write at a time.", "The PDF shows characters outside the Latin alphabet as a question mark. Use Word or Excel for those.",
        "It supports a POA&M process. It does not make a system compliant with any standard or contract."))
gap_chapters(SKILL, 12)
build(SKILL, "POA&M and Traceability", ["POA&M, Punch List", "and Traceability"], ["An AI skill that tracks every finding from discovery to closure,", "with a person approving every fix."], "1.0.0")
