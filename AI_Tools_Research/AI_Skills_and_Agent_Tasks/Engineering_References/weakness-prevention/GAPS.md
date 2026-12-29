# Gaps in weakness-prevention

What this skill does not do yet, or was never tried on.

**9 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [WP-GAP-01](#wp-gap-01) | Outside review of the rules | Not tested | Experts, and a copy of ISA/IEC 62443-4-2 | `review` |
| [WP-GAP-02](#wp-gap-02) | Names of products | Partly covered | Your parts list, and an hour for each 50 parts | `own-parts` |
| [WP-GAP-03](#wp-gap-03) | Advisories of makers | Partly covered | A list of makers, and access to their portals | `known-answer` |
| [WP-GAP-04](#wp-gap-04) | Open source packages | Partly covered | The source or lock files of the project | `own-parts` |
| [WP-GAP-05](#wp-gap-05) | Sources of other countries | Not covered | Knowledge of the language and the terms of use | `known-answer` |
| [WP-GAP-06](#wp-gap-06) | Several weaknesses together | Not covered | A team with safety, security and operation | `review` |
| [WP-GAP-07](#wp-gap-07) | Weaknesses of AI | Partly covered | A person who knows the model and its use | `model` |
| [WP-GAP-08](#wp-gap-08) | Controls and configuration | Partly covered | The hardening guides of your products | `review` |
| [WP-GAP-09](#wp-gap-09) | Real projects, computers and AI models | Not tested | A project, and people who know it | `replay` |

## WP-GAP-01

**Outside review of the rules.** Built, but never run in this setting.

- **What is missing:** The 29 rules, their first phases, tests, and the crosswalk to NIST SP 800-53 and ISA/IEC 62443-2-1, 3-3, 4-1 and 4-2 were written for this catalog. No outside expert has reviewed them.
- **Why it is not in the skill:** That needs people from several fields and sectors.
- **Why it matters:** A wrong phase or a weak test is repeated in every project.
- **What to add:** A review by experts in safety, quality and security.
- **How:**
  1. Run `prevent.py rules`, and `prevent.py rules ID` for the details.
  2. Let one expert each mark what is wrong, missing or cannot be tested.
  3. Compare the requirement IDs with your own copy of the standard.
  4. Change `assets/rules.json`, add a check to the evals, and propose a pull request.
  5. Test the requirements that a rule names with `iec-62443-testing`. A rule whose requirement fails again and again needs a second look.
- **Where:** `assets/rules.json`
- **Closed when:** Three experts have reviewed every rule, and their changes are merged

## WP-GAP-02

**Names of products.** Some of it is checked.

- **What is missing:** Parts are compared by exact names. The same product has several names in the data, and many industrial devices have none.
- **Why it is not in the skill:** The NVD gives names late, and makers write them in their own way.
- **Why it matters:** A part that is not found was not compared, and can be weak.
- **What to add:** The spelling that the data uses, for each of your parts.
- **How:**
  1. Run `refs.py names` with the maker, then with the product.
  2. Put the best name in `vendor` and `product`, and the others in `also`.
  3. For parts without a name, load the maker's advisories, or ask the maker in writing.
  4. Keep the list. The names seldom change.
- **Where:** `assets/parts-template.csv`, `scripts/refs.py`
- **Closed when:** Each part has a known name, or a note that says how else it is watched

## WP-GAP-03

**Advisories of makers.** Some of it is checked.

- **What is missing:** Advisories of CISA are fetched. Those of makers are read only if they use CSAF 2.0, and you load each file. Pages, PDF files and mails are not read.
- **Why it is not in the skill:** Each maker has its own place and format, and some need an account.
- **Why it matters:** Many industrial weaknesses are published by the maker first, or only there.
- **What to add:** The CSAF files of your makers, and a person for the others.
- **How:**
  1. List your makers, and look for a CSAF address in the file `security.txt` on their website.
  2. Load each file with `refs.py load advisory FILE`.
  3. For makers without CSAF, add findings by hand with `learn`.
  4. Ask for CSAF or VEX files in the next order.
- **Where:** `scripts/refs.py`, `references/formats.md`
- **Closed when:** Every maker on the parts list has a source and an owner

## WP-GAP-04

**Open source packages.** Some of it is checked.

- **What is missing:** Packages in an SBOM are compared by CPE names, which seldom exist for them. Databases for packages, such as OSV, are not used here.
- **Why it is not in the skill:** The skills of the languages ask OSV already, with the exact package names.
- **Why it matters:** A library can look unknown here although its weakness is well known.
- **What to add:** The results of the language skills, as findings.
- **How:**
  1. Run `deps.py --osv` of the Python or C skill on the project.
  2. Give its weaknesses to `learn`, with the CWE number.
  3. For other languages, use a scanner of your choice, and do the same.
  4. For Maven, Gradle and JAR files, run `deps.py --osv` of `java-security-defect-testing`. It also reads libraries inside of other archives.
  5. For npm, Yarn, pnpm, Bun and Deno, run `deps.py --osv` of `javascript-security-defect-testing`. It also finds libraries that were copied into the project by hand.
  6. For NuGet packages and DLL files, run `deps.py --osv` of `csharp-security-defect-testing`. It also names packages with known sabotage.
- **Where:** `scripts/prevent.py`
- **Closed when:** Every package of one project was compared by its package name
- **What to add to planned skills:**
  - Rust defect testing (`defect-testing:rust`): Crates, compared with OSV

## WP-GAP-05

**Sources of other countries.** Nothing checks it yet.

- **What is missing:** The European, Japanese and Chinese databases are not read. Only English texts are used.
- **Why it is not in the skill:** Each has its own format and terms.
- **Why it matters:** Some products are reported there first, or only there.
- **What to add:** The records that matter for your parts.
- **How:**
  1. Look for your makers in the database of the country where they are.
  2. Add what is missing as a finding, with its CVE number if there is one.
  3. If you need it often, add a reader beside `read_cwe` in `scripts/refs.py`, with tests.
- **Where:** `scripts/refs.py`
- **Closed when:** One foreign source was compared with your parts list

## WP-GAP-06

**Several weaknesses together.** Nothing checks it yet.

- **What is missing:** Each rule is looked at alone. The skill does not find a way through several small weaknesses, and does not calculate a risk.
- **Why it is not in the skill:** That needs a model of the whole system, its zones and its people.
- **Why it matters:** Three small gaps can lead to harm that none of them shows alone.
- **What to add:** A risk assessment or cyber PHA that uses the open rules.
- **How:**
  1. Take `state-of-functions.csv` of `safety-systems-testing`: which safety function stands at the end of the path, and what is open on it.
  2. Take the open and broken rules from the report.
  3. Bring them to the zone and conduit assessment, or the cyber PHA, as possible causes.
  4. Ask for each path to harm: which one rule breaks it?
  5. Record that rule first.
  6. Run the intrusive cases with `dynamic-testing`, under an order that lists the intrusive class: Paths through several weaknesses, tried in an isolated environment
- **Where:** `references/method.md`
- **Closed when:** One path to harm was followed through all elements

## WP-GAP-07

**Weaknesses of AI.** Some of it is checked.

- **What is missing:** CWE has few entries for AI models. Poisoned data, model theft, wrong tools for an agent and drift are not covered by a rule of their own.
- **Why it is not in the skill:** The lists for AI are young, and change quickly.
- **Why it matters:** An AI in a design brings weaknesses that these rules do not name.
- **What to add:** Your own rules for the AI in the design.
- **How:**
  1. Treat the AI as an element that takes data, builds commands and connects to other systems.
  2. Add requirements for what it may never do, and for who checks its output.
  3. Write tests with misleading input.
  4. List the AI as an element in `plc-logic-engineering`. It follows what the AI can reach in the plant. Test the model with `ai-model-testing`, and the agent with `ai-agent-testing`.
- **Where:** `assets/rules.json`
- **Closed when:** One AI element has its own requirements and tests

## WP-GAP-08

**Controls and configuration.** Some of it is checked.

- **What is missing:** The rules say what has to be true. Which setting does it on your product is tested by the controls and benchmarks skill, and that needs the benchmark of your product.
- **Why it is not in the skill:** Settings differ for each product and version.
- **Why it matters:** A good rule can fail because of one setting.
- **What to add:** The settings of your product, for each rule.
- **How:**
  1. Load the hardening guide or STIG of the product with `controls.py items`.
  2. Look with `controls.py map RULE` for the control and CCI numbers of each open rule.
  3. Read the settings, and let somebody else test them.
  4. Use the result as evidence for the design and test step here.
- **Where:** `../controls-and-benchmarks/SKILL.md`
- **Closed when:** Each rule of one element names its settings

## WP-GAP-09

**Real projects, computers and AI models.** Built, but never run in this setting.

- **What is missing:** It was run on Linux with invented projects and real public data. No real project, no Windows or macOS, and no measured AI models.
- **Why it is not in the skill:** None of these were available.
- **Why it matters:** Paths, time and habits differ, and a model may fall back to patch lists or invent numbers.
- **What to add:** One real project, on your computers, with your model.
- **How:**
  1. Run `python3 test_kit/kit.py` on each system.
  2. Take one element of a new design through all steps.
  3. Replay the findings of a finished project.
  4. Run the `model` step, and add the result to `variants/README.md`.
- **Where:** `test_kit/kit.py`, `variants/README.md`
- **Closed when:** The kit passed on each system, and one project was taken from design to release

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit weakness-prevention`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close weakness-prevention GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
