#!/usr/bin/env python3
"""Build the user guide of the approved fix remediation skill. Needs reportlab."""
import os

from guide_kit import build, bullets, chapter, code, gap_chapters, h2, p, picture, steps, table

SKILL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Workflow_and_Traceability", "approved-fix-remediation")
POAM = os.path.join(SKILL, "..", "poam-and-traceability", "assets", "dashboard_example.png")
M, T = "python3 scripts/remediate.py --db poam.db ", "python3 ../poam-and-traceability/scripts/tracker.py --db poam.db "

chapter("1. What this skill does",
        p("This skill makes the fixes you approved, and nothing else. It asks you first which fixes the AI should make, which ones stay manual, and which environments each fix goes into."),
        h2("What it does for you"), bullets("Flags every problem that is in production now.", "Applies each approved change exactly as you reviewed it, one commit per fix.", "Retests each fix, and takes it back if the test fails.",
        "Prepares a pull request, with production fixes kept apart.", "Updates your POA&M at every step."),
        h2("What it never does"), bullets("Fix something you did not approve, or something you kept as manual.", "Touch production without your permission for that item.", "Merge, or deploy by itself.", "Force a change onto code that has moved on since you approved it."),
        h2("Which file to give your AI"), table(["Your AI", "Give it"], [["Agent that can run commands", "`SKILL.md`, with the whole catalog folder beside it"], ["Language model without tools", "`variants/llm.md`"],
        ["Multimodal model, for screenshots, photos and recordings", "`variants/llm.md` and `variants/lmm.md`"], ["Machine learning model", "`variants/ml.md`"]], [3.4, 3.1]))
chapter("2. How it works", steps("**You approve** a proposed fix, in a pull request, a form or a message.", "**You choose** who makes it and where it goes.", "**The AI makes** the fixes you gave it, on a new branch, and retests each one.",
        "**A person makes** the manual fixes, from a list with the exact steps.", "**You merge** the pull request.", "**Each environment is recorded** when the fix is really there, from test to production.", "**The final review** closes the item, by you, or by the AI if you allowed it."),
        h2("Who can do what"), table(["Step", "Person", "AI"], [["Approve a fix", "Yes", "No"], ["Choose who fixes it and where", "Yes", "No"], ["Make a fix given to the AI", "Yes", "Yes"], ["Make a manual fix", "Yes", "No"],
        ["Apply it outside production", "Yes", "Yes, in the planned environments"], ["Apply it in production", "Yes", "Only if you allowed it for that item, after a passed test"], ["Merge", "Yes", "No"], ["Close", "Yes", "Only if you allowed it, and the fix is in every planned environment"]], [2.4, 0.9, 3.2]))
chapter("3. Set up", h2("You need"), bullets("Python 3.9 or later, and git.", "The whole catalog folder, because this skill uses the POA&M tracker beside it.", "Your tracker file, `poam.db`. The POA&M guide shows how to make one.", "The `evidence.json` file of each proposed fix, from the skill that found the problem."),
        h2("Using an agent"), code("Use the skill in approved-fix-remediation/SKILL.md. My record is\n~/private/plantlink/poam.db and my code is in ~/plantlink. Ask me who\nmakes each approved fix and where it goes. Do nothing in production."),
        h2("Your work is saved by itself"), p("Every step is saved at once in `poam.db`. You can stop at any point and continue later."))
chapter("4. Choose who fixes what, and where", code(M + "questions --out work/remediation"), p("This writes a page to read and a form to fill in. You can also answer your AI in your own words, one item at a time or in groups."),
        table(["Question", "Your answer"], [["Who makes the fix?", "`ai` or `person`. Leave it empty to decide later. Nothing happens without an answer"], ["Where is the problem now?", "`development`, `test`, `staging`, `production` or `unknown`"],
        ["Where should the fix go?", "Every environment that gets it"], ["May the AI apply it in production?", "`no`, or `yes` with a reason that says when, and how to undo it"]], [2.4, 4.1]),
        p("Add a detail to tell places apart: `production: Line 2`. Old systems still in use are production. `unknown` is treated as production until you say what it is."),
        h2("Example"), code('{\n  "items": ["PL-0011", "PL-0012"],\n  "fix_by": "ai",\n  "found_in": "test, production: Line 2",\n  "fix_in": "test, production: Line 2",\n  "ai_in_production": "no",\n  "reason": ""\n}'),
        p("Add your name and the date at the top, then record it:"), code(M + "plan work/remediation/remediation-plan.json"))
chapter("5. What to keep manual", p("The choice is yours for every item. The page points out fixes that deserve a closer look because they touch:"),
        bullets("logins, access or permissions", "passwords or keys, which also have to be changed where they are used", "safety, control or alarm logic", "the structure of a database", "dependencies or language versions"),
        p("These hints come from names and weakness types, so they can miss something. When you are not sure, choose `person`."),
        h2("Problems in production"), p("They are listed first in the status, marked on the dashboard, and kept in their own branch and pull request. If a fix will not go everywhere the problem is, you have to give a reason, and the item stays flagged."),
        h2("Does a merge change a running system?"), p("In some projects, merging updates production by itself. If yours does, treat the merge as the production change: plan the time, a backup, and who watches it."))
chapter("6. Make the fixes", code(M + "apply --repo ~/plantlink \\\n    --evidence work/pr1/evidence.json work/pr2/evidence.json \\\n    --out work/remediation --by remediation-skill \\\n    --model \"NAME 1.0\" --session A17 --why \"WHY YOU DO IT\" \\\n    --retest \"COMMAND\""),
        p("The retest is the check of the skill that found the problem. `SKILL.md` has the exact command for the Python skill."),
        table(["It says", "It means"], [["`FIXED`", "The change is on the new branch"], ["`retest passed`", "The attack no longer works and your tests still pass"], ["`FAILED`", "The fix was taken off the branch, and its items are open again"], ["`NOT APPLIED`", "The reason follows. Nothing was changed"], ["`FOR PRODUCTION`", "This branch needs a planned window and your merge"]], [1.8, 4.7]),
        p("Your own branch is not touched. The fixes are on a branch that starts with `approved-fixes/`."),
        h2("Open the pull request"), code(M + "open --repo ~/plantlink \\\n    --out work/remediation --github OWNER/NAME --send"), p("Without `--send` it only shows what would happen. It refuses a public repository. For any other tool, use the page and `.patch` file in the output folder."))
chapter("7. Take it to production", p("Go from the lowest environment to production, and check after each one. Record each place when the fix is really there:"),
        code(T + "applied PL-0012 test \\\n    --by remediation-skill --agent \\\n    --model \"NAME 1.0\" --session A17 --why \"WHY YOU DO IT\"\n" + T + "applied PL-0012 \\\n    \"production: Line 2\" --by \"Dana Lee\""),
        h2("Before production"), bullets("The fix passed its test.", "You have a time window and a backup.", "You know how to undo it. Each fix lists this.", "Someone is watching the system.", "For control systems, your own change control and safety review are done."),
        h2("See what is left"), code(M + "status"), p("Problems still in production come first. The live dashboard shows the same counts."), picture(POAM, 3.3))
chapter("8. When something goes wrong", table(["You see", "Do this"], [["`has no plan`", "Say who makes the fix and which environments it goes to"], ["`not approved`", "Approve the proposed fix first, or keep the item manual"], ["`no longer fits`", "The code changed after your approval. Have the fix proposed again"],
        ["`approved with edits`", "Have the edited version proposed, so you approve exactly what is applied"], ["`differs from the change the person was shown`", "Stop, and find out who changed the file"], ["`not the evidence the person approved`", "Use the original evidence file, or approve the new one"],
        ["`no person allowed the AI in production`", "Apply it yourself, or change the plan for that item"], ["`does not match its history`", "Someone changed the record outside the tool. Find out why before you go on"], ["`is not one of development, test...`", "Use one of the five names, with a detail after a colon"]], [2.9, 3.6]))
chapter("9. Limits", bullets("It prepares changes. It does not deploy them, and it does not download logic to controllers.", "It cannot see your environments. It relies on your answers.", "What people and agents report as applied is recorded, not checked on the system itself.", "It was tested end to end with Python and C fixes. Other languages work through their own retest command.",
        "Opening pull requests was tested only against a stand-in for GitHub.", "The language and multimodal variants have not been measured across models.", "Names are what someone typed. The tool does not check identity."))
gap_chapters(SKILL, 10)
build(SKILL, "Approved Fix Remediation", ["Approved Fix", "Remediation"], ["An AI skill that makes only the fixes you approved,", "and asks who makes each one and where it goes."], "1.0.0")
