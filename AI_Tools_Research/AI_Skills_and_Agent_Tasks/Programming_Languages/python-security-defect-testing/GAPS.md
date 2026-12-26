# Gaps in python-security-defect-testing

What this skill does not do yet, or was never tried on.

**10 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [PY-GAP-01](#py-gap-01) | Windows and macOS | Not tested | A Windows and a macOS test computer | `platform-api` |
| [PY-GAP-02](#py-gap-02) | Other Python versions and kinds | Partly covered | Those versions or devices | `surface` |
| [PY-GAP-03](#py-gap-03) | Functional safety | Partly covered | Your safety requirements and a functional safety person | `platform-api` |
| [PY-GAP-04](#py-gap-04) | Permission checks | Partly covered | Your list of actions and roles | `platform-api` |
| [PY-GAP-05](#py-gap-05) | Values the scanner cannot follow | Partly covered | Time, and a public labeled set | None |
| [PY-GAP-06](#py-gap-06) | Interfaces under real traffic | Not covered | An isolated test environment and a person who approves it | None |
| [PY-GAP-07](#py-gap-07) | Version ranges, lock files and private packages | Partly covered | Your lock file and package list | `own-tests` |
| [PY-GAP-08](#py-gap-08) | Test coverage | Partly covered | Your tests and a coverage tool | None |
| [PY-GAP-09](#py-gap-09) | Other AI models | Not tested | Access to the model | `model` |
| [PY-GAP-10](#py-gap-10) | Other git services | Not tested | A private test repository on that service | `other-host` |

## PY-GAP-01

**Windows and macOS.** Built, but never run in this setting.

- **What is missing:** The tools and the platform checks (`PY-PLT`) on Windows and macOS.
- **Why it is not in the skill:** The skill was built and tested on Linux, and no other computer was available.
- **Why it matters:** Paths, text encoding, file rights and program start differ. A check or a proof can fail there without a defect.
- **What to add:** Corrections for what the test kit shows, and platform cases from your own code.
- **How:**
  1. Run every step of the kit on each system you support.
  2. Run `platform-api` with a real project. Put each wrong or missed case in `evals/samples/defects_safety.py` or `clean_safety.py`.
  3. Add modules that exist on one system only to `ONE_SYSTEM`, and new cases to `call()` in `checks_safety.py`.
- **Where:** `scripts/checks_safety.py`, `scripts/prove.py`, `evals/samples/defects_safety.py`
- **Closed when:** All kit steps pass on each system you support

## PY-GAP-02

**Other Python versions and kinds.** Some of it is checked.

- **What is missing:** Tests ran on one Python version. MicroPython, CircuitPython, PyPy, Jython, IronPython and the free-threaded build are not covered.
- **Why it is not in the skill:** Each has its own modules and limits, and small devices need hardware.
- **Why it matters:** Edge devices and gateways often run MicroPython, or an old Python inside a vendor product.
- **What to add:** The language surface of the versions you use.
- **How:**
  1. Run the kit with each Python version: `python3.X test_kit/kit.py`.
  2. Add what `surface` names to `language-surface.md`.
  3. For MicroPython, add its modules, such as `machine` and `network`, with their risks and tests.
  4. For the free-threaded build, look at every `PY-CON` check: code that relied on the global lock is no longer safe.
- **Where:** `references/language-surface.md`, `references/support-dates.json`, `scripts/surface.py`
- **Closed when:** `surface` passes on every version you use

## PY-GAP-03

**Functional safety.** Some of it is checked.

- **What is missing:** The checks see safe states, sensor limits, units, stale values, lock order, periods and bypasses, mostly by name. They do not see whether the safety function itself is right.
- **Why it is not in the skill:** That needs the hazard analysis, the safety requirements and the plant. It cannot be read from source.
- **Why it matters:** Python runs in HMI, gateways, test benches and optimizers that can move equipment, even when it is not meant to be a safety system.
- **What to add:** The names your code uses, and a clear answer to whether Python may be part of a safety function at all.
- **How:**
  1. Ask your functional safety person which Python programs can affect a safety function.
  2. Add your names to `OUTPUT`, `SENSOR`, `FRESH` and `BYPASS` in `checks_safety.py`.
  3. For each output, add a proof with a stand-in device that causes the fault and reads the safe value.
  4. Add one sample with the defect, marked `EXPECT`, and one correct look-alike.
- **Where:** `scripts/checks_safety.py`, `evals/samples/defects_safety.py`, `evals/samples/clean_safety.py`
- **Closed when:** Each output your Python code can move has a check or a test, and the safety person has signed that list
- **What to add to planned skills:**
  - Safety logic (SIS and safety PLC) (`logic-testing:safety-logic`): Proof that no value from a Python program can change a trip point, a bypass or a safety output
  - Functional acceptance testing (`functional-acceptance:test`): One test for each output: lost connection, wrong value and stopped program all lead to the safe value

## PY-GAP-04

**Permission checks.** Some of it is checked.

- **What is missing:** A web route or received command without a sign of a login is reported. Whether the right role may do it is not checked.
- **Why it is not in the skill:** The rules for who may do what are in your design. The checks look for names.
- **Why it matters:** A login check that is present but does nothing looks fine to a scanner.
- **What to add:** A table of actions and roles, and checks made from it.
- **How:**
  1. Write down each action and who may do it.
  2. Add your names to `ACCESS` and `MOVES` in `checks_safety.py`, and your framework's guards to `interfaces.py`.
  3. Add a proof per action: allowed role works, other role is refused, no login is refused.
- **Where:** `scripts/checks_safety.py`, `scripts/interfaces.py`
- **Closed when:** Every action in the table has a proof for each role
- **What to add to planned skills:**
  - ISA/IEC 62443-3-3 and 4-2 technical testing (`requirement-testing:iec-62443`): Tests for user identification, use control and least privilege on each interface, per security level
  - Dynamic input and output testing (`dynamic-testing:input-output`): The action and role table as the list of cases, each with its expected answer and the person who approved the test

## PY-GAP-05

**Values the scanner cannot follow.** Some of it is checked.

- **What is missing:** Values that pass through settings objects, `**options`, `getattr` or another file are missed. Seven such cases are kept in the samples on purpose. No independent test suite was measured.
- **Why it is not in the skill:** Python decides much of this only while the program runs.
- **Why it matters:** The rate on real code is lower than on the skill's own samples.
- **What to add:** Following of values between files, and a measurement on code that others wrote.
- **How:**
  1. Follow arguments between files in `connect.py`, which already knows the calls, and give the result to `scan.py`.
  2. Turn each `KNOWN MISS` in the samples into `EXPECT` when it is found.
  3. Measure on a public set of labeled Python defects, and write the result in the README, misses included.
  4. Run a second analyzer beside this one, and add its confirmed finds as samples.
- **Where:** `scripts/scan.py`, `scripts/connect.py`, `evals/samples/defects.py`
- **Closed when:** No `KNOWN MISS` is left, and the README shows a rate measured on independent code
- **What to add to planned skills:**
  - Verification (`verification:independent`): A second analyzer or a manual review by someone else on the same code, with the difference between both lists

## PY-GAP-06

**Interfaces under real traffic.** Nothing checks it yet.

- **What is missing:** No interface is run as a whole with wrong, late, repeated or very large input.
- **Why it is not in the skill:** This skill proves one function at a time. Running a whole interface needs its own environment, limits and approvals.
- **Why it matters:** Defects between functions do not show in single proofs.
- **What to add:** Until a skill for it exists, a test by your own team, with its result on the POA&M.
- **How:**
  1. Take the list from `interfaces.py`.
  2. Have a person choose the isolated test environment and approve the scope.
  3. Record each interface, the date, the result and what was not run on the POA&M.
- **Where:** `scripts/interfaces.py`, `SKILL.md`
- **Closed when:** The dynamic testing skill exists and is connected
- **What to add to planned skills:**
  - Dynamic input and output testing (`dynamic-testing:input-output`): The interface list of this skill as its input, the approval and environment for each run, and results in the same finding format
  - Intrusive test case V&V (`intrusive-testing:v-and-v`): The approval record, the isolated environment and the stop rules for each case, before anything runs

## PY-GAP-07

**Version ranges, lock files and private packages.** Some of it is checked.

- **What is missing:** Only packages with an exact `==` version and packages installed on the computer are looked up. Lock files of Poetry, uv, PDM and Pipenv, ranges, and private package servers are not read.
- **Why it is not in the skill:** Each format is different, and private servers need a login.
- **Why it matters:** An old package can hide in a lock file nobody reads.
- **What to add:** A reader for the lock file you use.
- **How:**
  1. Add the format to `pinned()` or beside it in `legacy.py`, so it gives name, version, file and line.
  2. For a private server, export the list there and pass it with `--facts`. Never put a login in the skill.
  3. Add a lock file with one old package to the samples.
- **Where:** `scripts/legacy.py`, `scripts/deps.py`
- **Closed when:** An old package in your lock file becomes a `PY-OLD` finding

## PY-GAP-08

**Test coverage.** Some of it is checked.

- **What is missing:** `PY-QLT-05` compares names in tests with names in code. It does not measure which lines or branches your tests run.
- **Why it is not in the skill:** Measuring needs your tests, data and settings to run.
- **Why it matters:** A function can be named in a test and still be hardly tested.
- **What to add:** The report of your coverage tool as findings.
- **How:**
  1. Run your tests with coverage and export JSON.
  2. Add a reader for it beside `project()` in `checks_safety.py`, and report functions below your limit.
  3. Put the limit where your process says so, not in the skill.
- **Where:** `scripts/checks_safety.py`
- **Closed when:** Functions below your limit appear on the POA&M
- **What to add to planned skills:**
  - Quality control (`quality-control:change`): The coverage limit that each change has to meet, and who may allow less
  - Quality assurance (`quality-assurance:process`): Which programs need which level of testing

## PY-GAP-09

**Other AI models.** Built, but never run in this setting.

- **What is missing:** How well the language, multimodal and machine learning versions work on real models.
- **Why it is not in the skill:** They need accounts and models of others, and the result changes with each model version.
- **Why it matters:** A model that misses most defects looks as sure of itself as one that finds them.
- **What to add:** A measured score for each model and version you use.
- **How:**
  1. Run the `model` step to get the questions, and give them to your model with the single file.
  2. Run it again with `--answers`. Record model, version, date and score in the table of variants.
  3. For images, scans or audio, prepare five examples whose answer you know, and score them the same way.
- **Where:** `variants/README.md`, `variants/llm.md`, `variants/lmm.md`, `variants/ml`
- **Closed when:** The table of variants shows a score for each model you use
- **What to add to planned skills:**
  - Quality assurance (`quality-assurance:process`): The lowest score a model needs, and when it has to be measured again

## PY-GAP-10

**Other git services.** Built, but never run in this setting.

- **What is missing:** Code from each git service, and pull requests on GitLab, Bitbucket, Azure DevOps or Gerrit.
- **Why it is not in the skill:** Those services need accounts. Code comes in with standard git, which was tested with a local server only.
- **Why it matters:** The approval step depends on the service your team uses.
- **What to add:** One real run, and a sender for the service you use.
- **How:**
  1. Run the `other-host` and `github` steps.
  2. For another service, use `fix_pr.py package` now. To add it, write a sender beside `open` in `fix_pr.py` with the same rules: private only, nothing merged, one per finding.
  3. Teach `tracker.py` to read decisions from that service.
- **Where:** `scripts/intake.py`, `scripts/fix_pr.py`
- **Closed when:** A person approved and merged one test finding through your service

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit python-security-defect-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close python-security-defect-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
