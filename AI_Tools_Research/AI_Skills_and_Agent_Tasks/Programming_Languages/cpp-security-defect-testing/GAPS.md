# Gaps in cpp-security-defect-testing

What this skill does not do yet, or was never tried on.

**14 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [CPP-GAP-01](#cpp-gap-01) | Windows, COM and the Microsoft compiler | Not tested | A Windows test computer with a C++ compiler | `platform-api` |
| [CPP-GAP-02](#cpp-gap-02) | macOS, iOS and Objective-C++ | Not tested | A Mac with the Xcode command line tools | `platform-api` |
| [CPP-GAP-03](#cpp-gap-03) | Old compilers | Partly covered | The old compiler and a system that runs it | `firmware` |
| [CPP-GAP-04](#cpp-gap-04) | Embedded and plant toolchains | Partly covered | Your toolchain, its manual and a project | `firmware` |
| [CPP-GAP-05](#cpp-gap-05) | Behavior on the real target | Not covered | A test board that controls nothing, or a simulator | `hardware` |
| [CPP-GAP-06](#cpp-gap-06) | Functional safety | Partly covered | Your safety requirements and a functional safety person | `platform-api` |
| [CPP-GAP-07](#cpp-gap-07) | Permission checks | Partly covered | Your list of commands and roles | `platform-api` |
| [CPP-GAP-08](#cpp-gap-08) | Interfaces under real traffic | Not covered | An isolated test environment and a person who approves it | None |
| [CPP-GAP-09](#cpp-gap-09) | Defects the scanner misses | Partly covered | Time, and the free Juliet suite | None |
| [CPP-GAP-10](#cpp-gap-10) | MISRA C++, CERT C++ and test coverage | Partly covered | Your license, your tool and its results | None |
| [CPP-GAP-11](#cpp-gap-11) | C++26 and features still in motion | Partly covered | A compiler and library with C++26 | `headers` |
| [CPP-GAP-12](#cpp-gap-12) | Libraries, robots, kernels and GPUs | Partly covered | The library, a test machine or a graphics card | `platform-api` |
| [CPP-GAP-13](#cpp-gap-13) | Other AI models | Not tested | Access to the model | `model` |
| [CPP-GAP-14](#cpp-gap-14) | Real pull requests | Not tested | A private test repository | `github` |

## CPP-GAP-01

**Windows, COM and the Microsoft compiler.** Built, but never run in this setting.

- **What is missing:** The checks for COM, DCOM, OPC Classic, ATL, MFC, C++/WinRT, C++/CLI and ActiveX (`CPP-WIN`), and proofs with the Microsoft compiler and library.
- **Why it is not in the skill:** No Windows computer or Microsoft compiler was available. The checks were written from documentation and tried on made-up samples.
- **Why it matters:** HMI, historians, OPC servers and engineering stations are mostly C++ on Windows. Many of these parts are 20 years old and still in use.
- **What to add:** Corrections for what the test kit shows, and proofs that also run with the Microsoft compiler.
- **How:**
  1. Install LLVM or MSYS2 and Python, then run `reading`, `headers`, `compiled` and `proof`.
  2. Run `platform-api` with a real project of yours. Put each wrong or missed case in `evals/samples/defects_windows_cpp.cpp` or `clean.cpp`.
  3. Correct `windows()` in `cpp_platforms.py`.
  4. For the Microsoft compiler, add a second set of options to `build()` in `prove.py`: `/fsanitize=address`, `/Zi`, `/EHsc`, `_ITERATOR_DEBUG_LEVEL`, and a coverage tool in place of gcov.
  5. Test DCOM launch and access rights, and a control called from a page, on a test computer with `dynamic-testing`.
  6. Windows has no guard against outside connections in proofs. Run them on a computer without a network until one is added.
  7. Give the .NET side of C++/CLI and COM interop to `csharp-security-defect-testing`. It reads the C# source, and the DLL files without source.
- **Where:** `scripts/cpp_platforms.py`, `scripts/prove.py`, `evals/samples/defects_windows_cpp.cpp`
- **Closed when:** All kit steps for Windows pass on the oldest and the newest version you support
- **What to add to planned skills:**
  - Windows (desktop, server and IoT) (`os-testing:windows`): How Windows loads, starts, isolates and updates programs and drivers, with test places for old and new versions
  - OPC DA and Classic (DCOM) (`protocol-testing:opc-da`): OPC Classic from the outside: rights, wrong items, lost clients, and values without quality

## CPP-GAP-02

**macOS, iOS and Objective-C++.** Built, but never run in this setting.

- **What is missing:** The checks for IOKit, DriverKit, XPC and Objective-C++ (`CPP-MAC`), and proofs on a Mac.
- **Why it is not in the skill:** Apple's compiler, headers and frameworks run only on a Mac, and none was available.
- **Why it matters:** Mac tools often run with high rights, and Apple changes or removes functions with each release.
- **What to add:** Corrections for what the test kit shows, and a real Mac program as a test file.
- **How:**
  1. Install the Xcode command line tools and run `reading`, `headers`, `compiled`, `proof` and `threads`.
  2. Run `platform-api` with a real Mac project. Put each wrong or missed case in `evals/samples/defects_apple_cpp.mm`.
  3. Correct `apple()` in `cpp_platforms.py`. Add names that `headers` prints to the language surface.
- **Where:** `scripts/cpp_platforms.py`, `references/language-surface.md`, `evals/samples/defects_apple_cpp.mm`
- **Closed when:** All kit steps for the Mac pass on Apple silicon, and on Intel if you still support it
- **What to add to planned skills:**
  - Objective-C (`defect-testing:objective-c`): The Objective-C side of XPC, Keychain and app permissions
  - macOS (`os-testing:macos`): How macOS signs, starts, isolates and updates programs
  - iOS and iPadOS (`os-testing:ios`): How iOS signs, starts, isolates and updates apps

## CPP-GAP-03

**Old compilers.** Some of it is checked.

- **What is missing:** Old code is read, and old compilers, libraries and language features are reported. Nothing was built with Visual C++ 6 to 2015, Borland, Watcom, GCC 2 to 4 or the first C++ compilers, and proofs of old code run on a new compiler.
- **Why it is not in the skill:** These compilers are no longer sold, need old systems, or need a license.
- **Why it matters:** An old compiler has its own faults, another library, another class layout and other rules for templates and for the scope of a loop variable. A proof on a new one can give another answer.
- **What to add:** A computer or virtual machine with the compiler you still use, and its answers.
- **How:**
  1. Find the exact version in `surface.json`, the project files and the compiled files.
  2. Run the proof with `"std": "c++98"` and `-m32` here first.
  3. Repeat `normal_use` and `control` with the old compiler. If they differ, trust the old compiler for that product and write both down.
  4. Add options, defines and versions that were not recognized to `cpp_project.py` or `legacy.py`, with a sample.
  5. Put a product that cannot be moved to a supported compiler on the POA&M, with what limits the risk.
- **Where:** `scripts/cpp_project.py`, `scripts/legacy.py`, `evals/samples/defects_old.cpp`
- **Closed when:** One confirmed finding gives the same result with the old compiler and here

## CPP-GAP-04

**Embedded and plant toolchains.** Some of it is checked.

- **What is missing:** IAR, Keil, Green Hills, Diab, TI, Renesas, Microchip, CodeWarrior, HighTec and Tasking projects, and PLCnext, TwinCAT, ctrlX and other controller projects are recognized. Only made-up IAR and PLCnext projects were tested.
- **Why it is not in the skill:** These tools need a license, a project or hardware.
- **Why it matters:** Most drives, relays, meters and soft controllers are built with them. An option with another name looks like a missing protection, and a module for the wrong runtime can stop a controller.
- **What to add:** The options, runtime versions and support dates of the tools you use.
- **How:**
  1. Run `firmware` with a project of yours and its output file.
  2. Correct the name pattern and options in `checks_platforms.py` and `cpp_control.py`.
  3. Add support dates with their source to `support-dates.json`, under `by_hand`.
  4. Add one sample with the defect, marked `EXPECT`, and one correct look-alike, from a project you may publish.
- **Where:** `scripts/checks_platforms.py`, `scripts/cpp_control.py`, `references/support-dates.json`, `evals/samples/other_platforms`
- **Closed when:** The kit names your compiler, version and protections correctly
- **What to add to planned skills:**
  - Assembly (`defect-testing:assembly`): Startup code and interrupt entry of each processor, which these compilers leave to assembly

## CPP-GAP-05

**Behavior on the real target.** Nothing checks it yet.

- **What is missing:** Timing, heap use over weeks, stack depth, order of constructors, exceptions and interrupts on the target processor.
- **Why it is not in the skill:** Proofs run on a desktop computer with stand-ins for the hardware. A skill must not touch equipment by itself.
- **Why it matters:** C++ that is correct on a desktop can run out of heap or miss its cycle on a controller. An exception takes far longer there.
- **What to add:** A way to run the same proof on your test board or simulator, with a person who allows each run.
- **How:**
  1. Describe the target in the record: processor, clock, memory, compiler, options, exceptions and type information on or off.
  2. Add a runner beside `prove.py` that builds with your cross compiler, runs on a simulator or test board, and reads the result over the debug port.
  3. Keep the same three parts and results, so `connect.py` and `fix_pr.py` work without a change.
  4. Require a person's name for each run on hardware, and refuse anything marked production.
  5. For a long run, write cycle time, heap, stack depth and restarts as measures into `operational-test-evaluation`, with limits agreed before the test.
- **Where:** `scripts/prove.py`, `SKILL.md`
- **Closed when:** One confirmed finding gives the same result on the board and here
- **What to add to planned skills:**
  - FreeRTOS (`rtos-testing:freertos`): Priorities, stack depth, interrupts and watchdog, measured on the board
  - VxWorks (`rtos-testing:vxworks`): The same for VxWorks, with C++ exceptions and real time processes
  - QNX (`rtos-testing:qnx`): The same for QNX, with its message passing and C++ resource managers

## CPP-GAP-06

**Functional safety.** Some of it is checked.

- **What is missing:** The checks see outputs after an exception, sensor limits, units, stale values, lock order, periods, watchdogs and bypasses, mostly by name. They do not see whether the safety function itself is right, how often it may fail, or what a safe state is for your process.
- **Why it is not in the skill:** That needs the hazard analysis, the safety requirements and the plant. Safety standards also ask for qualified people and independent assessment.
- **Why it matters:** A wrong output or a missed fault can hurt people. A clean scan of a safety function proves very little.
- **What to add:** The names your code uses, and a link from each safety function to its requirement and test.
- **How:**
  1. Load each safety function into `safety-systems-testing`: trip point, vote, bypass, response time and safe state against its requirement. Name the program as `writer` if it can reach the function.
  2. Add your own names to `OUTPUT`, `SENSOR`, `FAULT` and `BYPASS` in `checks_safety.py`.
  3. For each safety function, add a proof that causes the fault, and one that throws, and read the safe state.
  4. Send every `CPP-SAF` finding to your functional safety person before a fix is approved.
  5. Write the safety function as a case with `chain` yes into `acceptance-testing`. It asks for the fault, the measured time and the real final element.
- **Where:** `scripts/checks_safety.py`, `scripts/cpp_control.py`, `evals/samples/defects_control.cpp`
- **Closed when:** Each safety function of your project is named by a check or has its own test, and the safety person has signed that list

## CPP-GAP-07

**Permission checks.** Some of it is checked.

- **What is missing:** A command that is accepted without any sign of a login is reported. Whether the right person may do the right thing is not checked, and neither are roles, session length or repeated messages.
- **Why it is not in the skill:** The rules for who may do what are in your design, not in the code. The check only looks for names such as `auth` or `session`.
- **Why it matters:** Many device protocols have no login at all, so the code is the only place that can refuse a dangerous command.
- **What to add:** A table of commands and roles, and checks made from it.
- **How:**
  1. Write down each command, who may send it, and in which operating mode.
  2. Add your own names to `ACCESS` and `MOVES` in `checks_safety.py`.
  3. Add a proof per command: allowed role works, other role is refused, no login is refused.
  4. Test 1.1, 1.2, 2.1, 2.5, 2.6 and 3.8 of the program with `iec-62443-testing`, on each interface, at the target level.
  5. Load the command and role table into `dynamic-testing` as `roles`. It tries each command as each role, and as nobody.
- **Where:** `scripts/checks_safety.py`, `scripts/interfaces.py`
- **Closed when:** Every command in the table has a proof for each role

## CPP-GAP-08

**Interfaces under real traffic.** Nothing checks it yet.

- **What is missing:** No interface is run as a whole with wrong, late, repeated or very large input, or for a long time.
- **Why it is not in the skill:** This skill proves one function or class at a time. Running a whole interface needs its own environment, limits and approvals.
- **Why it matters:** Defects between functions, such as a handler that runs after its session has ended, or slow loss of memory, often do not show in single proofs.
- **What to add:** A run with `dynamic-testing`, with its result on the POA&M.
- **How:**
  1. Load the list from `interfaces.py` into `dynamic-testing` as `interfaces`.
  2. Have a person choose the lab, spare, backup or maintenance window, and approve the scope.
  3. Build the test copy with the address or thread sanitizer where the target allows it, and give its reports to `scan.py --logs`.
  4. Run the intrusive cases under an order that lists the intrusive class.
  5. Record what was not run on the POA&M.
- **Where:** `scripts/interfaces.py`, `SKILL.md`
- **Closed when:** Every interface in the list was run, or is on the POA&M with a reason

## CPP-GAP-09

**Defects the scanner misses.** Some of it is checked.

- **What is missing:** On an independent suite, about six of ten defects are found: nine of ten in straight code, and fewer when the defect is spread over functions, classes and files. Integer defects in several functions and leaks across functions are found least.
- **Why it is not in the skill:** The reader works without compiling, so it knows less than a compiler. Templates of the project's own, containers of pointers, and values kept in members are followed only in simple cases.
- **Why it matters:** A clean scan can hide a serious defect.
- **What to add:** Following of numbers through members and containers, and your own project's patterns.
- **How:**
  1. Measure first: `python3 evals/measure_juliet.py FOLDER --out before.json`.
  2. Follow sizes through containers of pointers in `sizes.py`, and values in members in `_round()` of `flow.py`.
  3. Measure again, and keep the change only if more is found without more false alarms.
  4. Always add `--analyze`, and `--sarif` with the analyzer you own. Compilers know types that this reader does not.
  5. Compare both lists with `verify.py compare` of the `independent-verification` skill. Add what only the other one found, once confirmed, as samples.
- **Where:** `scripts/sizes.py`, `scripts/flow.py`, `scripts/origins.py`, `evals/measure_juliet.py`
- **Closed when:** The measured rate for code spread over functions and files is above 70% with fewer than 10% false alarms

## CPP-GAP-10

**MISRA C++, CERT C++ and test coverage.** Some of it is checked.

- **What is missing:** `references/coding-standards.md` names the closest CERT rules and Core Guidelines. MISRA C++:2023 and AUTOSAR C++14 are not matched. Compliance is not measured, and coverage of your tests is guessed from names.
- **Why it is not in the skill:** MISRA C++ is a licensed document, and compliance needs a plan, recorded deviations and a tool that covers every rule.
- **Why it matters:** Contracts and safety standards often ask for one of them by name.
- **What to add:** Results of your compliance tool and your coverage tool as findings.
- **How:**
  1. Export the results of your tool as SARIF and pass them with `--sarif`.
  2. If your tool writes CSV, add a reader for it in `reports.py`.
  3. Keep the MISRA matrix with your licensed copy, not in this folder.
  4. For coverage, read the report of gcov, llvm-cov or your tool, and replace the guess behind `CPP-QLT-04`.
  5. Enter the rule set, the allowed deviations and the coverage limit in the checks CH-06 and CH-07 of the `quality-control` skill.
- **Where:** `scripts/reports.py`, `scripts/rules.py`, `references/coding-standards.md`
- **Closed when:** Every finding of your tool appears on the POA&M with its rule number

## CPP-GAP-11

**C++26 and features still in motion.** Some of it is checked.

- **What is missing:** C++26 is a draft: its international ballot did not pass in October 2026, mainly because of contracts. Checks for contracts, `std::execution`, reflection and the new containers follow the draft of that month. No compiler here could build them.
- **Why it is not in the skill:** The standard is not final, and compilers support parts of it at most.
- **Why it matters:** A feature can change or disappear after a product already uses it. Whether a contract check does anything depends on a build setting.
- **What to add:** The final text and compiler versions when they exist.
- **How:**
  1. Until then, treat a draft feature in a product as a finding (`CPP-OLD-12`, `CPP-OLD-13`).
  2. When C++26 is published, compare its headers with `surface.py --self-check` on a compiler that has them.
  3. Correct the rows marked `C++26 draft` in the language surface, and the checks named above.
- **Where:** `references/language-surface.md`, `scripts/cpp_project.py`
- **Closed when:** The self-check passes with a compiler that supports the published C++26

## CPP-GAP-12

**Libraries, robots, kernels and GPUs.** Some of it is checked.

- **What is missing:** Qt, Boost, POCO, ROS 2, protocol libraries, AI runtimes, CUDA and kernel code are checked by reading. None of them was built or run here, and proofs replace them with stand-ins.
- **Why it is not in the skill:** They need large installations, a kernel to break, or a graphics card.
- **Why it matters:** A callback, a queue or a kernel can call the code in an order no stand-in shows. A model on a graphics card can give another number than on the processor.
- **What to add:** Proofs with the real library in the version you use.
- **How:**
  1. Install the library in a container, and set `include` and `libs` in the record of the proof.
  2. Run the thread sanitizer for Qt, ROS and Asio code with the real event loop.
  3. For a driver, use a test machine with the kernel sanitizer, and give its report to `scan.py --logs`.
  4. For a model, compare results of the processor and the graphics card within a limit, with `ai-system-testing`.
- **Where:** `scripts/cpp_platforms.py`, `scripts/prove.py`, `evals/samples/defects_qt.cpp`
- **Closed when:** One confirmed finding for each library family you use was proven with the real library
- **What to add to planned skills:**
  - Linux (embedded and real-time versions, too) (`os-testing:linux`): How Linux loads, starts and isolates programs and drivers
  - HMI panels and operator tablets (`peripheral-testing:hmi`): Panels and operator stations as devices, most of which run Qt or MFC programs

## CPP-GAP-13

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

## CPP-GAP-14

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

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit cpp-security-defect-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close cpp-security-defect-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
