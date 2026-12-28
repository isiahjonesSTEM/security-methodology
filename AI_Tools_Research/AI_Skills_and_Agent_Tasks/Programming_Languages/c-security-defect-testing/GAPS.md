# Gaps in c-security-defect-testing

What this skill does not do yet, or was never tried on.

**12 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [C-GAP-01](#c-gap-01) | macOS | Not tested | A Mac with the Xcode command line tools | `platform-api` |
| [C-GAP-02](#c-gap-02) | Windows | Not tested | A Windows test computer with a C compiler | `platform-api` |
| [C-GAP-03](#c-gap-03) | Clang and unset values | Not tested | Linux with clang and compiler-rt | `unset` |
| [C-GAP-04](#c-gap-04) | Commercial and small embedded compilers | Partly covered | Your compiler, its manual and a project | `firmware` |
| [C-GAP-05](#c-gap-05) | Behavior on the real board | Not covered | A test board that controls nothing, or a simulator | `hardware` |
| [C-GAP-06](#c-gap-06) | Functional safety | Partly covered | Your safety requirements and a functional safety person | `platform-api` |
| [C-GAP-07](#c-gap-07) | Permission checks | Partly covered | Your list of commands and roles | `platform-api` |
| [C-GAP-08](#c-gap-08) | Interfaces under real traffic | Not covered | An isolated test environment and a person who approves it | None |
| [C-GAP-09](#c-gap-09) | Defects the scanner misses | Partly covered | Time, and the free Juliet suite | None |
| [C-GAP-10](#c-gap-10) | MISRA C, CERT C and test coverage | Partly covered | Your license, your tool and its results | None |
| [C-GAP-11](#c-gap-11) | Other AI models | Not tested | Access to the model | `model` |
| [C-GAP-12](#c-gap-12) | Real pull requests | Not tested | A private test repository | `github` |

## C-GAP-01

**macOS.** Built, but never run in this setting.

- **What is missing:** The checks for macOS and iOS (`C-MAC`), the reader for Mac programs, and proofs on a Mac.
- **Why it is not in the skill:** The skill was built and tested on Linux. Apple's compiler, headers and frameworks run only on a Mac, and none was available.
- **Why it matters:** Mac tools often run with high rights, and Apple changes or removes functions with each release. A check written from documentation can be wrong in detail.
- **What to add:** Corrections for what the test kit shows, the functions of the macOS versions you support, and a real Mac program as a test file.
- **How:**
  1. Install the Xcode command line tools and run the test kit steps `reading`, `headers`, `compiled`, `proof` and `threads`.
  2. Run `platform-api` with a real Mac project. Put each wrong or missed case in `evals/samples/defects_apple.c` or `clean_safety.c`.
  3. Correct `apple()` for source and `ENTITLEMENTS` for project files. Correct `macho()` when a program is read wrong.
  4. Add functions that `headers` names to the language surface.
- **Where:** `scripts/checks_platforms.py`, `scripts/builds.py`, `references/language-surface.md`, `evals/samples/defects_apple.c`
- **Closed when:** All kit steps for the Mac pass on Apple silicon, and on Intel if you still support it
- **What to add to planned skills:**
  - Objective-C (`defect-testing:objective-c`): The Objective-C and Swift side of XPC, Keychain and app permissions, because most Mac code calls these from there
  - macOS (`os-testing:macos`): How macOS signs, starts, isolates and updates programs, with a Mac as test place
  - iOS and iPadOS (`os-testing:ios`): How iOS signs, starts, isolates and updates apps, with a device as test place

## C-GAP-02

**Windows.** Built, but never run in this setting.

- **What is missing:** The checks for Windows (`C-WIN`), proofs on Windows, and the reader on real Windows programs.
- **Why it is not in the skill:** No Windows computer or Windows compiler was available. The reader was tested on one made-up file header, not on a real program.
- **Why it matters:** HMI, historian and engineering stations are mostly Windows. Services there run with high rights and are reached through named pipes, the registry and drivers.
- **What to add:** Corrections for what the test kit shows, more Windows functions, and proofs that also run with the Microsoft compiler.
- **How:**
  1. Install LLVM or MSYS2 and Python, then run `reading`, `headers`, `compiled` and `proof`.
  2. Run `platform-api` with a real Windows project. Put each wrong or missed case in `evals/samples/defects_windows.c` or `clean_safety.c`.
  3. Add missing functions to `windows()`, and old ones with their replacement to `OLD_WINDOWS`.
  4. For the Microsoft compiler, add a second set of options to `build()` in `prove.py`: `/fsanitize=address`, `/Zi`, and a coverage tool in place of gcov.
  5. Windows has no guard against outside connections in proofs. Run them on a computer without a network until one is added.
- **Where:** `scripts/checks_platforms.py`, `scripts/prove.py`, `scripts/builds.py`, `evals/samples/defects_windows.c`
- **Closed when:** All kit steps for Windows pass on the oldest and the newest version you support
- **What to add to planned skills:**
  - C++ defect testing (`defect-testing:cpp`): C++ and COM on Windows, and the C++ runtime protections
  - Windows (desktop, server and IoT) (`os-testing:windows`): How Windows loads, starts, isolates and updates programs and drivers, with test places for old and new versions

## C-GAP-03

**Clang and unset values.** Built, but never run in this setting.

- **What is missing:** Proofs with clang, and its checker for values that are read before they are set.
- **Why it is not in the skill:** The clang on the build machine came without its sanitizer libraries, and they could not be installed there.
- **Why it matters:** Some projects build only with clang. The gcc checkers do not see every unset value, so those defects stay candidates.
- **What to add:** A passed run with clang, and the clang version in the results.
- **How:**
  1. Install the compiler-rt package that belongs to your clang.
  2. Run `proof`, `threads` and `unset` with `--cc clang`.
  3. If a report is not recognized, extend `REPORT` in `prove.py`. If no lines are counted, correct `coverage()`.
- **Where:** `scripts/prove.py`
- **Closed when:** `proof`, `threads` and `unset` pass with clang

## C-GAP-04

**Commercial and small embedded compilers.** Some of it is checked.

- **What is missing:** IAR, Keil, Microchip XC, TI, Renesas, Green Hills, Tasking, CodeWarrior, Diab, SDCC and Watcom projects are recognized, but only one made-up IAR project was tested. Their own keywords, protections and version numbers are not all known.
- **Why it is not in the skill:** These compilers need a license, a project or hardware, and their support dates are behind vendor accounts.
- **Why it matters:** Most controllers, drives and meters are built with them. An option with another name looks like a missing protection, and an old compiler has known faults that change correct code.
- **What to add:** The options, keywords and support dates of the compiler you use, from its manual and your vendor contact.
- **How:**
  1. Run `firmware` with a project of yours and its output file.
  2. Correct the name pattern in `VENDOR`, the protection options in `GUARDED` and the quiet options in `SILENCED`.
  3. Add its interrupt keywords to `_roles()` in `flow.py`, and its extra types to `cmodel.py`.
  4. Add its support dates with their source to `support-dates.json`, under `by_hand`.
  5. Add one sample with the defect, marked `EXPECT`, and one correct look-alike, from a project you may publish.
- **Where:** `scripts/checks_platforms.py`, `scripts/flow.py`, `scripts/cmodel.py`, `references/support-dates.json`, `evals/samples/other_platforms`
- **Closed when:** The kit names your compiler, version and protections correctly
- **What to add to planned skills:**
  - Assembly (`defect-testing:assembly`): Startup code and interrupt entry of each processor, which these compilers leave to assembly

## C-GAP-05

**Behavior on the real board.** Nothing checks it yet.

- **What is missing:** Timing, register effects, interrupts at the worst moment, stack depth and memory use on the target processor.
- **Why it is not in the skill:** Proofs run on a desktop computer with stand-ins for the hardware. A skill cannot know your board, and must not touch equipment by itself.
- **Why it matters:** Code that is correct on a desktop can fail on a small processor with another integer size, no memory protection and hard deadlines.
- **What to add:** A way to run the same proof on your test board or simulator, with a person who allows each run.
- **How:**
  1. Describe the board in the record: processor, clock, memory, compiler and options.
  2. Add a runner beside `prove.py` that builds with your cross compiler, runs on a simulator or test board, and reads the result over the debug port.
  3. Keep the same three parts and results, so `connect.py` and `fix_pr.py` work without a change.
  4. Require a person's name for each run on hardware, and refuse anything marked production.
  5. Show the finished device in the setting it is meant for with the `validation` skill.
  6. For a long run on the target, write timing, stack depth, memory use and restarts as measures into `operational-test-evaluation`, with limits agreed before the test.
- **Where:** `scripts/prove.py`, `SKILL.md`
- **Closed when:** One confirmed finding gives the same result on the board and here
- **What to add to planned skills:**
  - FreeRTOS (`rtos-testing:freertos`): Priorities, stack depth, interrupts and watchdog, measured on the board
  - VxWorks (`rtos-testing:vxworks`): Priorities, stack depth, interrupts and watchdog, measured on the board

## C-GAP-06

**Functional safety.** Some of it is checked.

- **What is missing:** The checks see fault handlers, sensor limits, units, stale values, lock order, periods, watchdogs and bypasses, mostly by name. They do not see whether the safety function itself is right, how often it may fail, or what a safe state is for your process.
- **Why it is not in the skill:** That needs the hazard analysis, the safety requirements and the plant. It cannot be read from source, and safety standards ask for qualified people and independent assessment.
- **Why it matters:** A wrong output or a missed fault can hurt people. A clean scan of a safety function proves very little.
- **What to add:** The names your code uses, and a link from each safety function to its requirement and test.
- **How:**
  1. Load each safety function into `safety-systems-testing`: trip point, vote, bypass, response time and safe state against its requirement. Name the program as `writer` if it can reach the function.
  2. Take the list of safety functions, safe states and response times from your safety requirements.
  3. Add your own names to `OUTPUT`, `SENSOR`, `FAULT` and `BYPASS` in `checks_safety.py`.
  4. For each safety function, add a proof that causes the fault and reads the safe state.
  5. Add one sample with the defect, marked `EXPECT`, and one correct look-alike.
  6. Send every `C-SAF` finding to your functional safety person before a fix is approved.
  7. In `quality-assurance`, write each safety function as an item with `protection` yes. The functional safety person then approves the plan, and somebody from another team tests it.
  8. Write the safety function as a case with `chain` yes into `acceptance-testing`. It asks for the fault, the measured time and the real final element.
- **Where:** `scripts/checks_safety.py`, `evals/samples/defects_safety.c`, `evals/samples/clean_safety.c`
- **Closed when:** Each safety function of your project is named by a check or has its own test, and the safety person has signed that list

## C-GAP-07

**Permission checks.** Some of it is checked.

- **What is missing:** A command that is accepted without any sign of a login is reported. Whether the right person may do the right thing is not checked, and neither are roles, session length or repeated messages.
- **Why it is not in the skill:** The rules for who may do what are in your design, not in the code. The check only looks for names such as `auth` or `session`.
- **Why it matters:** Many device protocols have no login at all, so the code is the only place that can refuse a dangerous command.
- **What to add:** A table of commands and roles, and checks made from it.
- **How:**
  1. Write down each command, who may send it, and in which operating mode.
  2. Add your own names to `ACCESS` and `MOVES` in `checks_safety.py`.
  3. Add a proof per command: allowed role works, other role is refused, no login is refused.
  4. Add one sample with the defect, marked `EXPECT`, and one correct look-alike.
  5. Test 1.1, 1.2, 2.1, 2.5, 2.6 and 3.8 of the program with `iec-62443-testing`, on each interface, at the target level.
  6. Load the command and role table into `dynamic-testing` as `roles`. It tries each command as each role, and as nobody.
- **Where:** `scripts/checks_safety.py`, `scripts/interfaces.py`, `evals/samples/defects_access_quality.c`
- **Closed when:** Every command in the table has a proof for each role

## C-GAP-08

**Interfaces under real traffic.** Nothing checks it yet.

- **What is missing:** No interface is run as a whole with wrong, late, repeated or very large input.
- **Why it is not in the skill:** This skill proves one function at a time. Running a whole interface needs its own environment, limits and approvals.
- **Why it matters:** Defects between functions, such as wrong order of messages or slow loss of memory, do not show in single proofs.
- **What to add:** Until a skill for it exists, a test by your own team, with its result on the POA&M.
- **How:**
  1. Take the list from `interfaces.py`.
  2. Have a person choose the isolated test environment and approve the scope.
  3. Record each interface, the date, the result and what was not run on the POA&M.
  4. Load the interface list of `surface.py` into `dynamic-testing` as `interfaces`, and run them on a lab target.
  5. Run the intrusive cases with `dynamic-testing`, under an order that lists the intrusive class: The approval record, the isolated environment and the stop rules for each case, before anything runs
- **Where:** `scripts/interfaces.py`, `SKILL.md`
- **Closed when:** The dynamic testing skill exists and is connected

## C-GAP-09

**Defects the scanner misses.** Some of it is checked.

- **What is missing:** On an independent suite, half of the defects are found: two thirds in simple code, and fewer when the defect is spread over functions, structures and pointers. Integer defects are found about a third of the time.
- **Why it is not in the skill:** The reader works without compiling, so it knows less than a compiler. Values in structures, function pointers and complex macros are not followed.
- **Why it matters:** A clean scan can hide a serious defect.
- **What to add:** Following of structure members and function pointers, and your own project's patterns.
- **How:**
  1. Measure first: `python3 evals/measure_juliet.py FOLDER --out before.json`.
  2. Follow members such as `m.len` in `_round()` of `flow.py`, and sizes of members in `sizes.py`.
  3. Resolve tables of function pointers in `look()` of `flow.py`.
  4. Measure again, and keep the change only if more is found without more false alarms.
  5. Run another analyzer beside this one, and compare both lists with `verify.py compare` of the `independent-verification` skill. Add what only the other one found, once confirmed, as samples.
- **Where:** `scripts/flow.py`, `scripts/sizes.py`, `evals/measure_juliet.py`
- **Closed when:** The measured rate for code spread over functions and files is above 60% with fewer than 10% false alarms

## C-GAP-10

**MISRA C, CERT C and test coverage.** Some of it is checked.

- **What is missing:** `references/coding-standards.md` names the closest rules. Compliance is not measured. Coverage of your tests is guessed from names, not measured.
- **Why it is not in the skill:** MISRA C is a licensed document, and compliance needs a plan, recorded deviations and a tool that covers every rule.
- **Why it matters:** Contracts and safety standards often ask for one of them by name.
- **What to add:** Results of your compliance tool and your coverage tool as findings.
- **How:**
  1. Export the results of your tool as SARIF or CSV.
  2. Add a reader for it beside `analyzers()` in `builds.py`, with a check number of its own.
  3. Confirm each rule number in the edition your contract names, and correct `NEAREST` in `rules.py`.
  4. For coverage, read the report of gcov or your tool, and replace the guess behind `C-QLT-05`.
  5. Enter the rule set, the allowed deviations and the coverage limit in the checks CH-06 and CH-07 of the `quality-control` skill, so that every change has to meet them.
- **Where:** `scripts/rules.py`, `scripts/builds.py`, `references/coding-standards.md`
- **Closed when:** Every finding of your tool appears on the POA&M with its rule number

## C-GAP-11

**Other AI models.** Built, but never run in this setting.

- **What is missing:** How well the language, multimodal and machine learning versions work on real models.
- **Why it is not in the skill:** They need accounts and models of others, and the result changes with each model version.
- **Why it matters:** A model that misses most defects looks as sure of itself as one that finds them.
- **What to add:** A measured score for each model and version you use.
- **How:**
  1. Run the `model` step to get the questions, and give them to your model with the single file.
  2. Run it again with `--answers`. Record model, version, date and score in the table of variants.
  3. For images, scans, audio or firmware, prepare five examples whose answer you know, and score them the same way.
  4. Do not use a model below your limit without a person who reads the same code.
  5. Load the score into `quality-assurance` with `load models`. It says when the model may have a role, and when it has to be measured again.
- **Where:** `variants/README.md`, `variants/llm.md`, `variants/lmm.md`, `variants/ml`
- **Closed when:** The table of variants shows a score for each model you use

## C-GAP-12

**Real pull requests.** Built, but never run in this setting.

- **What is missing:** Opening a pull request on the real GitHub service, and on GitLab, Bitbucket, Azure DevOps or Gerrit.
- **Why it is not in the skill:** The tests use a stand-in so that nothing is sent. The other services have interfaces of their own.
- **Why it matters:** A difference in rights or settings can stop the approval step, which everything after it depends on.
- **What to add:** One real run for GitHub, and a sender for the service you use.
- **How:**
  1. Run the `github` step in a private test repository.
  2. For another service, use `fix_pr.py package` now. To add it, write a sender beside `open` in `fix_pr.py` with the same rules: private only, nothing merged, one per finding.
  3. Teach `tracker.py` to read decisions from that service.
- **Where:** `scripts/fix_pr.py`
- **Closed when:** A person approved and merged one test finding through your service

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit c-security-defect-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close c-security-defect-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
