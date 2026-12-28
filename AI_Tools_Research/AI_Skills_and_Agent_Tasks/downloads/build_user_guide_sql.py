#!/usr/bin/env python3
"""Build the user guide of the SQL security defect testing skill. Needs reportlab."""
import os
import sys

from guide_kit import build, bullets, chapter, code, gap_chapters, h2, p, steps, table

SKILL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "Programming_Languages", "sql-security-defect-testing")
sys.path.insert(0, os.path.join(SKILL, "scripts"))
import legacy  # noqa: E402
import rules  # noqa: E402

SH = "python3 scripts/"
chapter("1. What this skill does",
        p("This skill lets an AI agent test SQL, and everything around a database, the way a disciplined test team would. It finds possible defects, proves each one by running a test, shows how they connect, and prepares the exact fix. A person decides what happens to each one."),
        p("In a plant, a database is more than storage. Setpoints, recipes, alarm limits, batch records and commands pass through it. A wrong value in a table can become a wrong value in a controller."),
        h2("What it covers"), bullets("Every database that uses SQL: SQL Server, Oracle, PostgreSQL, MySQL, MariaDB, SQLite, Db2, Informix, SAP HANA, Sybase, Firebird, Access, cloud and time series databases, historians.",
        "SQL inside of programs, reports, HMI and gateway projects, ETL packages, scripts and settings.", "Everything that reads or writes the database: who, what, in which unit, how old, and what happens when it is missing.",
        "Old versions. The same code is judged for the version that you run, and each finding gets a way that works there."),
        h2("What it never does"), bullets("Touch running production.", "Connect to a real database before a person approved the order.", "Approve or merge its own fixes.", "Call something a defect without a test, or a stated reason why no test was possible.", "Guess a password, or write one down.", "Send findings to a public repository unless a person allows it."),
        h2("Which file to use"), p("Only an agent can confirm a defect, because only it can run the tests."), table(["Your AI", "Give it"], [["Agent that can run commands", "`SKILL.md`, with the whole catalog folder beside it"],
        ["Language model without tools", "The single file from `downloads`"], ["Multimodal model (images, video, voice, binary files)", "The same single file"], ["Machine learning model", "`variants/ml/`"]], [2.9, 3.6]))
chapter("2. Install and first run",
        h2("You need"), bullets("Python 3.9 or later and git.", "For proofs: nothing more for SQLite. PostgreSQL, MariaDB or MySQL, Firebird and DuckDB are used when they are installed. They run as private copies beside your own servers and are removed afterwards.",
        "For tests on a real server: the command line tool of its maker, such as `sqlcmd` or `sqlplus`, or a Python driver such as `pyodbc`.", "Only for pull requests: a private GitHub repository and a token in `GH_TOKEN`."),
        h2("Download"), code("git clone https://github.com/isiahjonesSTEM/security-methodology\ncd security-methodology/AI_Tools_Research/AI_Skills_and_Agent_Tasks\ncd Programming_Languages/sql-security-defect-testing"),
        p("Or download the zip file from the `downloads` folder. Keep the folder structure, because the skill uses the shared tools beside it."),
        h2("Check it on your computer"), code("python3 test_kit/kit.py"), p("It shows which databases can run here as private copies, and whether the skill finds the planted defects. It sends nothing outside your computer."),
        h2("Your first look at a project"), code(SH + "scan.py YOUR_CODE --engine \"SQL Server 2016\"\n" + SH + "connect.py YOUR_CODE --engine \"SQL Server 2016\" --out results"),
        p("Open `results/connections.md`. It lists every candidate, what they share, and what to fix first. Nothing was connected to, changed or run yet."),
        h2("Using an agent"), p("Point the agent at `SKILL.md` and say what to test. For example:"),
        code("Use the skill in sql-security-defect-testing/SKILL.md on the files in\n./mes. The plant runs SQL Server 2012, and we cannot upgrade this\nyear. The table setpoint is read by the gateway of line 2. Show me\nevery finding and wait for my approval before you change anything."))
chapter("3. Feeding the skill to your AI", p("The skill is made for your AI to learn and apply to **your** code. The code does not have to be in this repository, on GitHub, or in any repository."),
        h2("Where your code can be"), code(SH + "intake.py SOURCE --out work/code"),
        table(["Your code is in", "Use as SOURCE"], [["A folder, drive or network share", "The folder"], ["A script or a dump", "The file, also as `.sql.gz`. Rows of a dump are skipped"], ["A database project of SQL Server", "The `.dacpac`, or the project folder"], ["A zip or tar archive", "The archive. It is extracted safely and never run"],
        ["GitHub, GitLab, Bitbucket, Azure DevOps or your own git server", "The git address"], ["A chat or a document", "`-`, then paste the code"], ["Only in the server", "Script the tables, procedures, triggers, rights and jobs with the tool of the maker, and use that folder"]], [3.0, 3.5]),
        p("Bring the programs, reports, HMI exports, ETL packages, jobs and settings along. Most defects stand between them. The work copy is separate, so your original never changes."),
        h2("Say which version runs in the plant"), p("Not the one of the developer. Give it with `--engine \"Oracle 11g\"` in each command, or once in a file named `sql-project.json` in the project:"), code('{"database": "SQL Server 2008 R2"}'),
        p("A script for another database says so in its first line: `-- database: PostgreSQL 9.6`. Without a version, nothing can be said about what is missing or no longer supported there."),
        h2("Teaching a machine learning model"), p("`variants/ml/export_training.py` turns your own tested results into training records. Only proven results are exported. The file contains your code, so keep it private."))
chapter("4. How the work flows",
        table(["Step", "What happens", "Result"], [["1. Map", "Lists what the code uses, who reads and writes each table, and which tables go to control", "`surface.json`, `interfaces.json`"], ["2. Find", "Finds candidates, then the agent reads the code for what tools miss", "`findings.json`"],
        ["3. Prove", "Runs a small test for each candidate on a private copy", "`results.json`, `report.md`"], ["4. Real database", "Tests on a server that is not production, or in an approved window", "`server-results.json`"], ["5. Connect", "Shared causes, ways in, the way on into the plant, and the fix order", "`connections.md`"],
        ["6. Fix", "One branch per finding or shared cause, for the version in use", "A branch"], ["7. Retest", "Same tests on the old and new code, and the way back", "`evidence.json`, `pull-request.md`"], ["8. Ask", "Opens the pull request, or writes a decision form", "Your decision"], ["9. Hand over", "Calls the next skill, and gives what is left to dynamic testing", "Handoff files"]], [1.2, 3.4, 1.9]),
        h2("What the results mean"), table(["Result", "Meaning"], [["Confirmed", "Normal use works, harmless input is quiet, and the attack takes effect"], ["Not reproduced", "Normal use works and the attack has no effect"], ["Inspection", "A line, a setting or a right shows it, and reading settles it"], ["Needs equipment", "It needs the real server, a real client or the plant. The reason is given"], ["Inconclusive", "The test did not run properly. This never counts as a pass"]], [1.5, 5.0]),
        h2("The word attack"), p("It stands for whatever shows the defect. That can be hostile text, and just as well a missing row, two users at once, an old value or the change of the hour."))
chapter("5. Commands", p("Run these from the skill folder. Every command has `--help`. ENGINE stands for your database and version in quotation marks."),
        h2("Map"), code(SH + "surface.py TARGET --engine ENGINE --out work/surface.json\n" + SH + "interfaces.py TARGET --engine ENGINE --out work/interfaces.json"),
        h2("Find and prove"), code(SH + "scan.py TARGET --engine ENGINE --out work/findings.json\n" + SH + "prove.py engines\n" + SH + "prove.py init --target TARGET --engine ENGINE \\\n    --record work/record.json\n" + SH + "prove.py run --target TARGET --engine ENGINE \\\n    --record work/record.json --out work/results"),
        h2("Connect, and the way for old versions"), code(SH + "connect.py TARGET --engine ENGINE \\\n    --results work/results/results.json --out work/connections\n" + SH + "backlog.py TARGET --engine ENGINE --to \"NEWER VERSION\" \\\n    --out work/backlog"),
        h2("Retest and open a pull request"), code(SH + "fix_pr.py check --repo REPO --base main --head BRANCH \\\n    --fingerprint ID --engine ENGINE --fix work/fix.json \\\n    --earlier work/results/results.json \\\n    work/connections/connections.json --out work/pr \\\n    --by \"Dana Lee\" --why \"WHY YOU FIX IT NOW\"\n" + SH + "fix_pr.py open --repo REPO --out work/pr --github OWNER/NAME \\\n    --reviewer LOGIN"),
        p("The second command only shows what would be sent. Add `--send` to open the pull request. No command in this chapter sends anything about your project before that."),
        h2("Without GitHub"), code(SH + "fix_pr.py package --repo work/code --out work/pr"), p("This writes the review page, the change as `fix.patch`, and `decision.json` for you to fill in."),
        h2("What is left"), code(SH + "leftovers.py TARGET --results work/results/results.json \\\n    --out work/leftovers"), p("`cases-for-dynamic-testing.csv` goes to the skill for dynamic testing."))
chapter("6. Facts of the server", p("Rights, accounts, settings, jobs and backups often stand only in the server. A person reads them out. The AI does not connect for this."),
        steps("Ask which file fits: `" + SH + "facts.py query --engine ENGINE`", "Read the file. It only reads the catalog of the server, never your tables, passwords or hashes.", "Run it with your own account and tool, and save the text.", "Give the text to the skill:"),
        code(SH + "facts.py read facts.txt --answers work/answers.json \\\n    --out work/facts.json\n" + SH + "scan.py TARGET --engine ENGINE --facts work/facts.json"),
        p("Then the scan also names accounts with too many rights, empty or default passwords that the server itself reports, old accounts, rules that are switched off, missing or old backups, and jobs that fail without telling anybody."),
        p("For a database without a query file, write the same lines by hand. `references/facts.md` explains them. `assets/answers-template.json` holds questions that only a person can answer, such as when a backup was last restored."),
        p("**Keep this text private.** It shows an attacker where to begin."))
chapter("7. Writing a proof", p("A proof has up to four sections. Each part runs in a new database with invented rows and without a network. Copy `assets/proof-template.sql`."),
        table(["Section", "Question", "Last answer must be"], [["`@setup`", "Tables and rows for the test", "Not used"], ["`@normal_use`", "Does ordinary use work?", "1"], ["`@control`", "Does harmless input look like the defect?", "0"], ["`@attack`", "Does the mistake take effect?", "1"]], [1.4, 3.4, 1.7]),
        h2("Example: two users take from the same stock"), code("""-- engine: PostgreSQL
-- why: two bookings at the same time, and one of them is lost
-- @setup
CREATE TABLE stock (item_id int PRIMARY KEY, kg numeric NOT NULL);
INSERT INTO stock VALUES (1, 100);
-- @normal_use
SELECT take(1, 10);
SELECT CASE WHEN kg = 90 THEN 1 ELSE 0 END FROM stock;
-- @control
SELECT take(1, 10);
SELECT CASE WHEN kg <> 90 THEN 1 ELSE 0 END FROM stock;
-- @attack
-- @send SELECT take(1, 10)
-- @session B
SELECT take(1, 10);
-- @session A
-- @answer
SELECT CASE WHEN kg <> 80 THEN 1 ELSE 0 END FROM stock;"""),
        p("The procedure `take` is loaded from your real file, so the proof tests your code and not a copy of it."),
        h2("Useful lines"), table(["Line", "Does"], [["`@run`", "Runs the one statement in which the finding stands, also from inside of a program"], ["`@fill name = value`", "Says what the program puts there"], ["`@rows > 1`, `@value = 5`", "Turns the last answer into 1 or 0"], ["`@session B`", "Goes on as a second user"], ["`@must_fail`", "1 when the next statement is refused"], ["`@repeat 100 ...`", "Sends the same statement many times"]], [2.2, 4.3]),
        h2("Stand-ins"), p("SQL Server or Oracle cannot run as a private copy everywhere. For logic that both have, such as NULL, a proof can use PostgreSQL in their place. The result says so, and it has to be repeated on the real database before anybody closes something with it."))
chapter("8. Testing on a real database", p("A private copy does not show your real version, drivers, roles, triggers of others or load. For that, the skill connects to a real one, after you approved an order. Failover, a full disk and the way to a controller go to dynamic testing."),
        table(["Place", "What it is"], [["`test`, `lab`", "A test or laboratory server"], ["`factory`", "At the maker, before delivery"], ["`spare`", "Standby equipment that is not in use now"], ["`preprod`", "The plant before it starts producing"], ["`maintenance`", "Production in an approved window, with a restored backup, a way back and somebody who stands by"]], [1.6, 4.9]),
        h2("The order"), code(SH + "server.py new --order work/order.json --place test\n" + SH + "server.py check --order work/order.json"),
        p("It names the server and what it says about itself, a mark that only this database has, who says that it is not production, what is connected to it, which tables may be written, limits, times and the cases."),
        p("**Ask what stands behind the database.** A test database that writes to a real controller is not a test place."),
        h2("You approve it"), p("Read the order and every case. Then run this in your own terminal. An AI is refused here."), code(SH + "server.py approve --order work/order.json --by \"DANA LEE\" \\\n    --why \"YOUR REASON\""),
        h2("It runs"), code(SH + "server.py identify --order work/order.json\n" + SH + "server.py run --order work/order.json --out work/server-results"),
        bullets("The password comes from a variable of your terminal. It is never stored.", "Before the first case, the tool compares server, database, version and mark, and looks for signs that somebody works with it. If something does not fit, it stops.", "Each case is rolled back, unless your order allows it to stay and the case cleans up.",),
        p("**To stop everything:** press Ctrl+C, or put an empty file named `stop` beside the order. A changed order or case needs a new approval."),
        )
chapter("9. Old versions", p("Databases stay in plants for decades, because the system that uses them allows nothing newer. The skill never answers only with an upgrade."),
        code(SH + "backlog.py TARGET --engine \"SQL Server 2008 R2\" \\\n    --to \"SQL Server 2022\" --out work/backlog"),
        p("For each finding it says:"), bullets("What helps now on this version.", "What protects around it until then.", "The way out, and what changes on the way.", "Who decides."),
        h2("Examples"), table(["Feature", "Since", "On an older version"], [[a, ", ".join(f"{legacy.LABEL.get(k, k)} {v}" for k, v in s.items()), o[0].upper() + o[1:]] for a, _, s, o in legacy.FEATURES[:9]], [1.9, 1.8, 2.8]),
        p(f"`references/versions.md` has all {len(legacy.FEATURES)} features, {len(legacy.REMOVED)} removals and the support dates. Confirm dates with the maker before you decide with them."))
chapter("10. Reviewing a fix", p("Each fix comes with a review page, as a pull request or as a file. It is written so you can decide without reading the whole project."),
        table(["Part", "What to look for"], [["What and where", "The weakness, file, line and procedure"], ["Why it matters", "Does this apply to how you really use the database?"], ["Exact fix and change", "Is this the change you would make?"],
        ["What will behave differently", "Will a program that always sent wrong values stop? Will a new index or type lock a table that the plant writes? When may it be brought in? This is the most important part to check"], ["Way back", "Was it tried? What happens to rows that came in after the change?"], ["Checks", "Every line must say Pass"], ["Questions only you can answer", "Answer these before you merge"], ["Deeper testing", "Which skill or person should look next"]], [2.1, 4.4]),
        h2("Your choices"), bullets("**Approve and merge** when the fix and its effects are right. A merged script has not changed any database yet.", "**Edit** the branch, then run the check again. The old results do not cover your edit.", "**Choose who closes it.** After the fix is tested, a person closes the item. To let the AI do that for this one, add this line to a comment before you merge: `AI final review: close, retest, reopen`.", "**Reject** by closing it, and write the reason in a comment. The finding stays open and is not raised again."),
        h2("What blocks a fix before you see it"), bullets("The defect is hidden from the scanner but still works.", "Normal use or one of your own tests breaks.", "It adds a new finding, or changes unrelated files.", "It needs a newer version than the one in use.", "It changes the database without a tried way back.", "The explanation is missing or too long."))
chapter("11. Approval, exceptions and privacy", p("The skill cannot approve or merge. Your repository settings are what make approval mandatory for everyone else."),
        steps("Keep the repository private.", "Turn on branch protection for your main branch, and require at least one review.", "Give the automation its own account or GitHub App, with rights to push branches and open pull requests, and nothing more."),
        h2("Exceptions"), p("When a person accepts a risk, or decides a finding is wrong, copy `assets/dispositions-template.json`, fill in who, why and until when, and pass it with `--dispositions`. When the date passes, the finding opens again. An agent must not write these entries itself."),
        h2("Privacy"), bullets("A finding tells an attacker what to do until it is fixed. Result folders keep themselves out of git, and a public repository is refused.", "Secrets are named by file and line only.", "Rows of your tables do not go into reports. Tests use invented rows."),
        h2("Who did what, when, where, how and why"), p("Every report answers this for people and AIs. Set it once:"), code('export ACTOR_BY="Dana Lee" ACTOR_WHY="Audit of line 2"\nexport ACTOR_MODEL="MODEL VERSION" ACTOR_SESSION="ID"    # only for an AI'))
chapter("12. How it works with other skills", table(["Skill", "It gives", "It takes"], [["Python and C testing", "Statements, rights and tables behind a line of code", "The program around a statement"], ["Dynamic testing", "What really happened", "`cases-for-dynamic-testing.csv`: load, failure, real clients, ways out"], ["PLC logic engineering", "Setpoints and commands that come out of a table", "What a wrong value could do in the plant"],
        ["Controls and benchmarks", "STIG and CIS checks for your product", "Settings that open a way for a finding"], ["Approved fix remediation", "Whether the change was brought in, where and when", "`fix.json`, proofs and the way back"], ["Independent verification", "A second look by somebody else", "Fixes, and every inconclusive or rejected finding"], ["POA&M and traceability", "Open items from last time", "Every finding, until it is closed"],
        ["SIS and safety PLC. **Coming**", "Whether safety logic depends on a table", "`SQL-SAF` findings. Until then, a functional safety person looks at them"]], [1.8, 2.3, 2.4]),
        p("A next skill starts only after a person decided the finding or fix that it depends on. `INTERDEPENDENCIES.md` shows the whole plan."))
chapter("13. When something goes wrong", table(["You see", "Do this"], [["`database not recognized`", "Name it with `--engine`, or in the first line of the file"], ["A finding for a feature that you do not have", "Give the version that runs in the plant"], ["`needs_equipment`", "No private copy of this database runs here. Install it, use a stand-in, or test on a real one"], ["`normal use` returned 0", "The setup lacks a table, a right or a row that the code needs"],
        ["`control returned 1`", "The test sees the defect where there is none. Fix how it looks for the effect"], ["The order is refused", "`server.py check` names every missing answer"], ["`changed after the approval`", "Read what changed, and approve again"], ["Signs of production", "Stop. Find out who works with this database before you go on"], ["`is PUBLIC`", "The repository is public. Use a private one"], ["Something is not classified", "Your database has a new function. Add it to `references/language-surface.md`"]], [2.5, 4.0]))
chapter("14. How well it works, and its limits", h2("Measured"), bullets("On its own samples it finds all 379 planted defects, with no false alarms. The samples were written together with the checks, so this shows that the checks work, not how much they find in your code.", "Proofs were right on the old and the corrected code on PostgreSQL 16, MariaDB 10.11, Firebird 3.0 and SQLite.",
        "Six public projects with old and new scripts were read without a stop. The README gives the numbers."), p("There is no independent test suite for SQL, so no share of defects found can be given."),
        h2("Limits"), bullets("**It was never run on SQL Server, Oracle, Db2, Sybase, HANA, Snowflake or a historian.** Those checks come from documentation and samples. Try the test kit with your server first.", "Versions without support could not be run either.", "Statements that are only built while a program runs, and mistakes that need knowledge of the plant, can be missed.", "Safety checks go by names. They do not show that a limit is right, or that a protection may depend on a database.",
        "Pull requests were tested against a stand-in for GitHub.", "A clean result means nothing was found by these methods. It does not mean the database is free of defects."),
        h2("Independence"), p("The automation that writes a fix also tests it. This does not meet requirements for independent testers, such as SVV-5 Independence of testers in ISA/IEC 62443-4-1. Have different people verify the fixes where that applies."))
gap_chapters(SKILL, 15)
parts = []
for group, title in rules.GROUPS.items():
    rows = [[f"`{k}`", v[1], v[0].replace("none", "None")] for k, v in rules.RULES.items() if k.startswith(f"SQL-{group}-")]
    parts += [h2(title[0]) if parts else p(f"**{title[0]}**"), table(["Check", "Defect", "CWE"], rows, [1.1, 4.4, 1.0])]
chapter("Appendix: automatic checks", p(f"These {len(rules.RULES)} checks run automatically. `references/checks.md` explains how to prove and repair each one. The full scope of the skill is `references/language-surface.md`."), *parts)
build(SKILL, "SQL Security Defect Testing", ["SQL Security", "Defect Testing"],
      ["An AI skill for finding, proving and fixing defects in SQL", "and around every database, with a person deciding every fix."], "1.0.0")
