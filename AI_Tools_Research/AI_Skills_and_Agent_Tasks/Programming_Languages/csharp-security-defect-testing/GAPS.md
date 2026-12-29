# Gaps in csharp-security-defect-testing

What this skill does not do yet, or was never tried on.

**15 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [CS-GAP-01](#cs-gap-01) | Windows, .NET Framework, screens, services and COM | Not tested | A Windows test computer | `windows` |
| [CS-GAP-02](#cs-gap-02) | SCADA, HMI and engineering products | Not tested | A test system with its license, and a project you may read | `product` |
| [CS-GAP-03](#cs-gap-03) | Old .NET, from 1.0 to 3.5, and Compact Framework | Partly covered | The old version and a system that runs it | `old-dotnet` |
| [CS-GAP-04](#cs-gap-04) | C# in controllers and on small boards | Not tested | A test controller or board that controls nothing | `hardware` |
| [CS-GAP-05](#cs-gap-05) | Frameworks and web servers at work | Partly covered | A test installation with its settings | `product` |
| [CS-GAP-06](#cs-gap-06) | Behavior on the real target | Not covered | A test panel or bench that controls nothing | `hardware` |
| [CS-GAP-07](#cs-gap-07) | Functional safety | Partly covered | Your safety requirements and a functional safety person | `product` |
| [CS-GAP-08](#cs-gap-08) | Rights of each user | Partly covered | Your list of commands and roles | None |
| [CS-GAP-09](#cs-gap-09) | Interfaces under real traffic | Not covered | An isolated test environment and a person who approves it | None |
| [CS-GAP-10](#cs-gap-10) | Defects the scanner misses | Partly covered | Time, and the two free test sets | None |
| [CS-GAP-11](#cs-gap-11) | F#, Visual Basic and native halves | Partly covered | A person who reads F# | None |
| [CS-GAP-12](#cs-gap-12) | Newer versions of .NET and C# | Partly covered | The newer .NET SDK | `types` |
| [CS-GAP-13](#cs-gap-13) | Coding rules and test coverage | Partly covered | Your tool and its results | None |
| [CS-GAP-14](#cs-gap-14) | Other AI models | Not tested | Access to the model | `model` |
| [CS-GAP-15](#cs-gap-15) | Real pull requests | Not tested | A private test repository | `github` |

## CS-GAP-01

**Windows, .NET Framework, screens, services and COM.** Built, but never run in this setting.

- **What is missing:** Everything was run on Linux. Proofs ran on .NET Core 2.1 to .NET 11 and on Mono 6.8. No proof ran on .NET Framework itself, and no window, WPF page, Windows service, registry key, ClickOnce setup or COM object was run. The checks for them read the code only.
- **Why it is not in the skill:** Neither .NET Framework nor WinForms, WPF and COM exist on Linux. Mono behaves differently in details such as culture, thread pool, TLS and rounding.
- **Why it matters:** Most operator screens, historians, OPC Classic clients and engineering tools are such programs.
- **What to add:** Results of the kit on a Windows test computer, and corrections.
- **How:**
  1. Install Python, git and the .NET SDK on a Windows test computer. .NET Framework 4.8 is part of Windows 10 and later.
  2. Run the kit there. The step `windows` runs proofs on .NET Framework itself: `prove.py run --dotnet framework`.
  3. Repeat each finding marked `needs_windows` with the real program: good input, wrong input, double click, connection lost while a value is shown, service stopped during a write.
  4. Without a closed network the skill refuses proofs with datagrams or started programs there. Run those on Linux, or with `dynamic-testing`.
  5. Write each difference into a sample or a correction in `prove.py`, `checks_plant.py` or `checks_sec.py`.
- **Where:** `scripts/prove.py`, `scripts/runner/ProofStart.cs`, `scripts/checks_plant.py`
- **Closed when:** All kit steps that need no person pass on Windows, and one finding about a window, a service and a COM object each was repeated in the real program
- **What to add to planned skills:**
  - Windows (desktop, server and IoT) (`os-testing:windows`): How Windows starts, isolates and updates the programs and services that run .NET

## CS-GAP-02

**SCADA, HMI and engineering products.** Built, but never run in this setting.

- **What is missing:** The checks for TIA Openness, FactoryTalk Optix, System Platform, zenon, Citect, historians and OPC Classic (`CS-SCD`, `CS-PRT`) were written from public documents and tried on made-up samples. No product was started.
- **Why it is not in the skill:** The products need a license, run on Windows, and a skill must not change a running system by itself.
- **Why it matters:** A script or add-in runs with the rights of the whole SCADA system. One missing check can let anybody write every tag, or load a controller.
- **What to add:** Corrections for the product and version you use, and a test system.
- **How:**
  1. Run `product` with a real screen project, NetLogic, script or add-in of yours. Put each wrong or missed case in `evals/samples/Plant.cs`, `Screens.cs` or `CleanPlant.cs`.
  2. Add the names of your product to `PLANT`, `WRITE` and `READ` in `checks_plant.py`.
  3. On a test system with no connection to equipment, call each function and write each tag as a user without the role, with `dynamic-testing`.
  4. Do the same on the oldest and the newest product version you support.
- **Where:** `scripts/checks_plant.py`, `evals/samples/Plant.cs`
- **Closed when:** Each function of one real project was called with and without the right, and the scanner agrees
- **What to add to planned skills:**
  - OPC UA (`protocol-testing:opc-ua`): OPC UA servers and clients in .NET: policies, certificates and quality
  - OPC DA and Classic (DCOM) (`protocol-testing:opc-da`): OPC Classic from the outside: DCOM rights, old servers and quality

## CS-GAP-03

**Old .NET, from 1.0 to 3.5, and Compact Framework.** Some of it is checked.

- **What is missing:** Source, project files, settings and compiled files of these versions are read, and reported. Proofs run on Mono with the library of .NET Framework 4.8, not on the old runtime. Silverlight, .NET Micro Framework, Compact Framework and Windows Phone were read only.
- **Why it is not in the skill:** These versions are not in current package sources and need old systems. Only 3.5 SP1 still gets fixes.
- **Why it matters:** Panels, handhelds and engineering tools in plants still run them. XML, TLS, code access security and garbage collection behave differently there.
- **What to add:** A computer, panel or virtual machine with the version you still use, and its answers.
- **How:**
  1. Find the exact version in the project file, in `supportedRuntime` and in the compiled files.
  2. Run the proof here first with `"dotnet": "mono"` and, when needed, `"lang": "2"` or `"3"`.
  3. Repeat normal use and control on the old version, from a small `Main` of your own. If they differ, trust the old version for that product, and write both down.
  4. Put a product that cannot be moved to a supported version on the POA&M, with what limits the risk.
- **Where:** `scripts/prove.py`, `scripts/legacy.py`, `evals/samples/OldParts.cs`
- **Closed when:** One confirmed finding gives the same result on the old version and here
- **What to add to planned skills:**
  - Windows CE and Windows Embedded Compact (`rtos-testing:windows-ce`): What Windows CE and its .NET Compact Framework protect, and what not

## CS-GAP-04

**C# in controllers and on small boards.** Built, but never run in this setting.

- **What is missing:** C# functions for PLCnext controllers (eCLR), nanoFramework and Meadow boards are checked by reading. No controller or board was used, and cycle times were not measured.
- **Why it is not in the skill:** They need the hardware and the tools of the maker.
- **Why it matters:** A function that waits or requests memory in the cycle can stop a controller. A board without a watchdog stays dead.
- **What to add:** Runs on your controller or board.
- **How:**
  1. Run `product` with a real project. Correct `embedded()` in `checks_plant.py`.
  2. Measure the longest cycle on a test controller, with the garbage collector at work.
  3. Throw an exception in each function and look at the task, the outputs and the restart.
  4. On a board, pull the power during a write, and look at each pin after a crash.
- **Where:** `scripts/checks_plant.py`, `evals/samples/Cyclic.cs`, `evals/samples/Device.cs`
- **Closed when:** The longest cycle and the state of each output after an exception are written down for one real project

## CS-GAP-05

**Frameworks and web servers at work.** Some of it is checked.

- **What is missing:** ASP.NET Core, MVC, Web API, Web Forms, Blazor, SignalR, gRPC, WCF and CoreWCF are checked by reading code, pages and settings. Dependency injection, filters, conventions, `applicationHost.config` and generated code are not run, so a rule in one place can cover or miss a method in another.
- **Why it is not in the skill:** What a framework does is decided when it starts, from many files, defaults and versions.
- **Why it matters:** A method that looks open can be protected by a filter, and one that looks protected can be reached by another path.
- **What to add:** The list of addresses and rights that the running program really has.
- **How:**
  1. Start the program on a test computer. Take the list of its endpoints, for example from `EndpointDataSource`, and compare it with `interfaces.py`.
  2. Load the list into the API testing skill, and call each address without login and as each role.
  3. For IIS, export the effective settings of the site with `appcmd list config`, and scan them too.
  4. Add what the scanner got wrong as a sample in `Web.cs` or `Clean.cs`, and correct `web()` or `rights()` in `checks_sec.py`.
- **Where:** `scripts/checks_sec.py`, `scripts/project.py`, `evals/samples/Web.cs`
- **Closed when:** The list of the running program and the list of `interfaces.py` agree, or each difference is explained

## CS-GAP-06

**Behavior on the real target.** Nothing checks it yet.

- **What is missing:** Timing, pauses of the garbage collector, memory and handles over weeks, and behavior on ARM and 32-bit computers.
- **Why it is not in the skill:** Proofs run on a desktop computer with stand-ins for the equipment. A skill must not touch equipment by itself.
- **Why it matters:** A screen that is correct on a desktop can freeze or run out of handles on a panel after three weeks.
- **What to add:** A run on your test panel or bench, with a person who allows it.
- **How:**
  1. Describe the target in the record: processor, memory, Windows or Linux version, .NET version.
  2. Run the proof there with the same settings.
  3. For a long run, write response time, pauses, memory, handles, threads and open files as measures into `operational-test-evaluation`, with limits agreed before the test. `dotnet-counters` or the performance counters of Windows give them.
  4. Require a person's name for each run on equipment, and refuse anything marked production.
- **Where:** `scripts/prove.py`, `SKILL.md`
- **Closed when:** One confirmed finding gives the same result on the target and here

## CS-GAP-07

**Functional safety.** Some of it is checked.

- **What is missing:** The checks see writes to a safety system, outputs after an exception, limits, quality, age, units, heartbeats, simulation modes and answers of an AI, mostly by name. They do not see whether the safety function itself is right, or what a safe state is for your process.
- **Why it is not in the skill:** That needs the hazard analysis, the safety requirements and the plant.
- **Why it matters:** A wrong value on a screen or a command without a limit can hurt people. A clean scan proves very little about that.
- **What to add:** The names your code uses, and a link from each output to its requirement and test.
- **How:**
  1. Add your own names to `EQUIP`, `SAFETY`, `MOVES` and `UNIT` in `checks_plant.py`.
  2. For each output, add a proof that throws in the middle, and one with a bad and an old value, and read the state.
  3. Load each safety function that this program can reach into `safety-systems-testing`, and name the program as `writer`.
  4. Send every `CS-SAF` finding to your functional safety person before a fix is approved.
- **Where:** `scripts/checks_plant.py`, `evals/samples/Plant.cs`
- **Closed when:** Each output of your project is named by a check or has its own test, and the safety person has seen the list

## CS-GAP-08

**Rights of each user.** Some of it is checked.

- **What is missing:** A command, address or function without any sign of a login or right is reported. Whether the right person may do the right thing is not checked.
- **Why it is not in the skill:** The rules for who may do what are in your design, not in the code.
- **Why it matters:** Many device protocols have no login, so this program is the only place that can refuse a dangerous command.
- **What to add:** A table of commands and roles, and tests made from it.
- **How:**
  1. Write down each command, who may send it, and in which operating mode.
  2. Add a proof per command: allowed role works, other role is refused, no login is refused.
  3. Load the table into `dynamic-testing` as `roles`. It tries each command as each role, and as nobody.
  4. Test 1.1, 1.2, 2.1, 2.5, 2.6 and 3.8 of the program with `iec-62443-testing`, on each interface, at the target level.
- **Where:** `scripts/checks_sec.py`, `scripts/interfaces.py`
- **Closed when:** Every command in the table has a proof for each role

## CS-GAP-09

**Interfaces under real traffic.** Nothing checks it yet.

- **What is missing:** No interface is run as a whole with wrong, late, repeated or very large input, or for a long time.
- **Why it is not in the skill:** This skill proves one method or class at a time. Running a whole interface needs its own environment, limits and approvals.
- **Why it matters:** Defects between methods, such as a session that lives on or a slow loss of memory, often do not show in single proofs.
- **What to add:** A run with `dynamic-testing`, with its result on the POA&M.
- **How:**
  1. Load the list from `interfaces.py` into `dynamic-testing` as `interfaces`.
  2. Have a person choose the lab, spare, backup or maintenance window, and approve the scope.
  3. Run the intrusive cases under an order that lists the intrusive class.
  4. Record what was not run on the POA&M.
- **Where:** `scripts/interfaces.py`, `SKILL.md`
- **Closed when:** Every interface in the list was run, or is on the POA&M with a reason

## CS-GAP-10

**Defects the scanner misses.** Some of it is checked.

- **What is missing:** On an independent suite, 78% of the defects are found. On 227 real security advisories, the scanner noticed something at the changed lines in 74, and in about 17 of them it was the defect itself. Most real defects are broken rules of one product: who may see what, when a token ends, what a name may hold.
- **Why it is not in the skill:** The reader works without compiling, does not know the rules of your product, and leaves out what would drown a report.
- **Why it matters:** A clean scan can hide a serious defect.
- **What to add:** Reading by people and agents along the list in step 2 of `SKILL.md`, and knowledge about the packages you use.
- **How:**
  1. Measure first: `python3 evals/measure.py FOLDER --out before.json`, and `measure_fixes.py` with the list of advisories.
  2. Add what a package gives back, where its data comes from and what makes it harmless to `csapi.py`.
  3. Measure again, and keep the change only if more is found without more false alarms.
  4. Always add `--analyze`, and `--sarif` with the analyzer you own.
  5. Compare both lists with `verify.py compare` of the `independent-verification` skill. Add what only the other one found, once confirmed, as samples.
- **Where:** `scripts/csapi.py`, `scripts/flow.py`, `evals/measure.py`, `evals/measure_fixes.py`
- **Closed when:** The packages of your project are in `csapi.py`, and the measured results did not get worse

## CS-GAP-11

**F#, Visual Basic and native halves.** Some of it is checked.

- **What is missing:** F# source is listed as not read. Visual Basic source is read by its own skill, `visual-basic-security-defect-testing`. The project files, settings, packages and compiled files of both are read here. The native half of C++/CLI and mixed files cannot be read here.
- **Why it is not in the skill:** Each language needs a reader of its own.
- **Why it matters:** Many old HMI and engineering programs mix C#, Visual Basic and native code. A defect at the border shows only when both sides are read.
- **What to add:** A reader for F#. Until then, a person.
- **How:**
  1. Scan the folder here for settings, packages, pages and DLL files, and with `visual-basic-security-defect-testing` for the Visual Basic source. Join both results on the POA&M.
  2. For F#, turn on the warnings of the compiler, and read its SARIF file with `--sarif`. Read the source by hand along the checks.
  3. Give native code and C++/CLI to the C and C++ skills.
- **Where:** `scripts/scan.py`
- **Closed when:** No file of your project is listed as not read without a name of who looked at it

## CS-GAP-12

**Newer versions of .NET and C#.** Some of it is checked.

- **What is missing:** The surface was compared with .NET Core 2.1 to .NET 11 and .NET Framework 2.0 to 4.8.1, and the source reader with C# 1 to 15. Later versions are not listed.
- **Why it is not in the skill:** They do not exist yet.
- **Why it matters:** A new type can bring a new way in, and a removed one can stop a product.
- **What to add:** The names of the newer version.
- **How:**
  1. Install it and run `surface.py --self-check`. It prints every type that is not listed.
  2. Add each one to `references/public-types.txt`, and for a new namespace a row with a risk and a test to the language surface.
  3. Run the proofs with `--dotnet` and the new version, and `deps.py --refresh-dates`.
- **Where:** `references/language-surface.md`, `references/public-types.txt`, `scripts/csmodel.py`
- **Closed when:** The self-check passes with the version you use

## CS-GAP-13

**Coding rules and test coverage.** Some of it is checked.

- **What is missing:** `references/coding-standards.md` names the closest rules of the .NET analyzers. Compliance with a coding rule is not measured, and coverage of your tests is not read.
- **Why it is not in the skill:** Compliance needs every rule, a plan and recorded exceptions, and several rules can only be judged by people.
- **Why it matters:** Contracts can ask for a standard or a coverage limit by name.
- **What to add:** Results of your compliance tool and your coverage tool.
- **How:**
  1. Export the results of your tool as SARIF and pass them with `--sarif`.
  2. For coverage, read the report of Coverlet, `dotnet-coverage` or your tool, and enter the limit in the checks CH-06 and CH-07 of the `quality-control` skill.
- **Where:** `scripts/reports.py`, `references/coding-standards.md`
- **Closed when:** Every finding of your tool appears on the POA&M with its rule number

## CS-GAP-14

**Other AI models.** Built, but never run in this setting.

- **What is missing:** How well the language, multimodal and machine learning versions work on real models.
- **Why it is not in the skill:** They need accounts and models of others, and the result changes with each model version.
- **Why it matters:** A model that misses most defects looks as sure of itself as one that finds them.
- **What to add:** A measured score for each model and version you use.
- **How:**
  1. Run the `model` step to get the questions, and give them to your model with the single file.
  2. Run it again with `--answers`. Record model, version, date and score in the table of variants.
  3. For images, scans or audio, prepare five examples whose answer you know, and score them the same way.
  4. Do not use a model below your limit without a person who reads the same code.
  5. Load the score into `quality-assurance` with `load models`. It says when the model may have a role, and when it has to be measured again.
- **Where:** `variants/README.md`, `variants/llm.md`, `variants/lmm.md`, `variants/ml`
- **Closed when:** The table of variants shows a score for each model you use

## CS-GAP-15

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

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit csharp-security-defect-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close csharp-security-defect-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
