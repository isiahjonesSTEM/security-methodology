# Gaps in kotlin-security-defect-testing

What this skill does not do yet, or was never tried on.

**17 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [KT-GAP-01](#kt-gap-01) | Android on a phone or emulator | Not tested | The Android SDK, and an emulator or a test phone | `android` |
| [KT-GAP-02](#kt-gap-02) | iOS, macOS and Swift | Not tested | A Mac with Xcode | `apple` |
| [KT-GAP-03](#kt-gap-03) | Bluetooth, NFC, USB and serial | Not tested | A spare device and a test phone | `hardware` |
| [KT-GAP-04](#kt-gap-04) | Browser, native and desktop programs | Partly covered | The compiler of the target | `target` |
| [KT-GAP-05](#kt-gap-05) | Windows and macOS | Not tested | A test computer with that system | `reading` |
| [KT-GAP-06](#kt-gap-06) | Frameworks, plugins and generated code | Partly covered | A test installation with its settings | `product` |
| [KT-GAP-07](#kt-gap-07) | Plant libraries and protocols | Partly covered | A real project and a test bench that controls nothing | `product` |
| [KT-GAP-08](#kt-gap-08) | Functional safety | Partly covered | Your safety requirements and a functional safety person | `product` |
| [KT-GAP-09](#kt-gap-09) | Rights of each user | Partly covered | Your list of commands and roles | None |
| [KT-GAP-10](#kt-gap-10) | Interfaces under real traffic | Not covered | An isolated test environment and a person who approves it | None |
| [KT-GAP-11](#kt-gap-11) | Defects the scanner misses | Partly covered | Time, and clones of projects like yours | None |
| [KT-GAP-12](#kt-gap-12) | Races that need a long time | Partly covered | Time | None |
| [KT-GAP-13](#kt-gap-13) | Large projects | Partly covered | Memory | None |
| [KT-GAP-14](#kt-gap-14) | Old Kotlin and Kotlin after 2.5 | Partly covered | The other Kotlin version | `names` |
| [KT-GAP-15](#kt-gap-15) | Coding rules and test coverage | Partly covered | Your tool and its results | None |
| [KT-GAP-16](#kt-gap-16) | Other AI models | Not tested | Access to the model | `model` |
| [KT-GAP-17](#kt-gap-17) | Real pull requests | Not tested | A private test repository | `github` |

## KT-GAP-01

**Android on a phone or emulator.** Built, but never run in this setting.

- **What is missing:** Android code, manifests, resources and finished apps are read. No app was installed or started. Screens, lifecycle, permissions, the key store, backups and work in the background were never run.
- **Why it is not in the skill:** It needs the Android SDK, whose license a person has to accept, and an emulator or a phone.
- **Why it matters:** What a screen shows after it was turned, what survives when Android ends the app, and what other apps can start is decided on the phone.
- **What to add:** Runs on the Android versions that your devices have.
- **How:**
  1. Install the Android SDK on a test computer, accept its license yourself, and start an emulator or connect a test phone that controls nothing.
  2. Run the kit step `android`. It installs nothing by itself; it lists the open parts of your app, and what to try with each.
  3. Turn the phone, press back, take the network away, and let Android end the app in the middle of each command. Write down what was sent twice and what looks live but is old.
  4. Read the backup, the storage and the log of the app on a test phone, with `dynamic-testing`.
  5. Put each difference into `android.kt`, `screens.kt` or `background.kt`, and correct `checks_app.py`.
- **Where:** `scripts/checks_app.py`, `evals/samples/android.kt`, `evals/samples/screens.kt`
- **Closed when:** Each open part and each command of one real app was tried on the oldest and the newest Android version it supports
- **What to add to planned skills:**
  - Android (`os-testing:android`): How Android starts, isolates and updates apps, and what each version protects

## KT-GAP-02

**iOS, macOS and Swift.** Built, but never run in this setting.

- **What is missing:** Kotlin for iOS and macOS is read, also its border to C and Swift. Nothing was compiled or run for these systems. Swift and Objective-C are not read.
- **Why it is not in the skill:** The compiler and simulator for them run on a Mac only, and there is no skill for Swift yet.
- **Why it matters:** An exception without `@Throws` ends the iOS app, memory of C has its own rules, and the same shared code can work on Android only.
- **What to add:** Runs on a Mac, and the Swift side.
- **How:**
  1. On a Mac, run the tests of the shared module for the simulator, for example `./gradlew iosSimulatorArm64Test`.
  2. Call each function that Swift uses with wrong input, and see whether the app ends.
  3. Give the Swift side to a person until there is a skill for it, and write that on the POA&M.
  4. Put each difference into `borders.kt`.
- **Where:** `scripts/checks_sec.py`, `evals/samples/borders.kt`
- **Closed when:** Each function that Swift calls in one real app was tried with wrong input on a simulator
- **What to add to planned skills:**
  - Swift (`defect-testing:swift`): The Swift side of an app, and its border to Kotlin
  - Objective-C (`defect-testing:objective-c`): Old parts of an app in Objective-C
  - iOS and iPadOS (`os-testing:ios`): How iOS isolates and updates apps

## KT-GAP-03

**Bluetooth, NFC, USB and serial.** Built, but never run in this setting.

- **What is missing:** Code for radio and cables is read. No device was connected.
- **Why it is not in the skill:** A skill must not pair with or write to equipment by itself.
- **Why it matters:** Commissioning apps change the settings of drives, meters and valves this way. A device chosen by its name can be the wrong one.
- **What to add:** A run with a test device.
- **How:**
  1. Take a spare device that controls nothing, and your app on a test phone.
  2. With `dynamic-testing`, cut the connection at each step, answer too late, too short and twice, and offer a second device with the same name.
  3. Look at the device after each case: which value does it have, and what does the app show?
  4. Put each difference into `device.kt`.
- **Where:** `scripts/checks_app.py`, `evals/samples/device.kt`
- **Closed when:** Each command of one real app was tried with a lost, a late and a wrong answer
- **What to add to planned skills:**
  - Bluetooth GATT profiles (`protocol-testing:gatt`): Bluetooth Low Energy from the outside: pairing, rights and answers
  - Handheld communicators and calibrators (`peripheral-testing:handhelds`): Tablets and handheld terminals around a plant, and who holds them

## KT-GAP-04

**Browser, native and desktop programs.** Some of it is checked.

- **What is missing:** Kotlin for the browser, for Linux and Windows without a virtual machine, and for the desktop is read by the same checks. Proofs run on the Java virtual machine only.
- **Why it is not in the skill:** The other compilers load large packages at the first start, and each has its own rules for numbers, threads and memory.
- **Why it matters:** A `Long` in the browser, memory of C and the cleaning of memory behave in another way there.
- **What to add:** Runs with the compiler of the target.
- **How:**
  1. Run the project's own tests for the target, for example `./gradlew jsTest wasmJsTest linuxX64Test`, after a person agreed.
  2. Repeat a confirmed finding about numbers, memory or threads there, and compare.
  3. Give the pages around it to the JavaScript skill.
- **Where:** `scripts/prove.py`, `evals/samples/borders.kt`
- **Closed when:** One confirmed finding gives the same result on the target and here

## KT-GAP-05

**Windows and macOS.** Built, but never run in this setting.

- **What is missing:** Everything was run on Linux on an x86 computer.
- **Why it is not in the skill:** No other system was available.
- **Why it matters:** Paths, file locks, character sets and the language of the system differ, and commissioning tools often run on Windows.
- **What to add:** Results of the kit on your systems, and corrections.
- **How:**
  1. Install Python, a Java development kit and a Kotlin compiler, then run the kit.
  2. Write each failed step into a sample or a correction in `prove.py` or `project.py`.
  3. Repeat proofs about files, paths and text on the system the product runs on.
- **Where:** `scripts/prove.py`, `scripts/project.py`
- **Closed when:** All kit steps that need no person pass on each system you support
- **What to add to planned skills:**
  - Windows (desktop, server and IoT) (`os-testing:windows`): How Windows starts, isolates and updates programs
  - macOS (`os-testing:macos`): The same for macOS

## KT-GAP-06

**Frameworks, plugins and generated code.** Some of it is checked.

- **What is missing:** Ktor, Spring, Room, Compose, Hilt, Koin and others are checked by reading. What a plugin of the compiler, KSP or injection adds is not seen, and routes that a proxy protects look open.
- **Why it is not in the skill:** What a framework does is decided when the program is built or started.
- **Why it matters:** A route that looks open can be protected elsewhere, and one that looks protected can be reached another way.
- **What to add:** The list of routes, parts and rights that the running program really has.
- **How:**
  1. Start the service on a test computer, and compare its own list of routes with `interfaces.py`. For an app, compare the finished manifest in the APK with the one in the source.
  2. Load the list into the API testing skill, and call each route without login and as each role.
  3. Scan the generated folders once as well: `scan.py build/generated`.
  4. Add what the scanner got wrong as a sample in `server.kt`, `service.kt` or `clean.kt`.
- **Where:** `scripts/checks_sec.py`, `scripts/interfaces.py`, `evals/samples/server.kt`
- **Closed when:** The list of the running program and the list of `interfaces.py` agree, or each difference is explained

## KT-GAP-07

**Plant libraries and protocols.** Some of it is checked.

- **What is missing:** The checks know common libraries for Modbus, OPC UA, MQTT, BACnet, OCPP, serial and Bluetooth, and SCADA modules, from their public source. They were tried on made-up samples and by reading public projects. No controller, broker or gateway was used, and other libraries are found by the names of their functions only.
- **Why it is not in the skill:** A skill must not write to equipment by itself, and each maker has libraries of their own.
- **Why it matters:** A write that nobody checks, or a value in the wrong order of words, looks perfect in the code.
- **What to add:** Names of the libraries you use, and a run with a test device.
- **How:**
  1. Run `product` with a real app or service. Put each wrong or missed case into `plant.kt`, `control.kt` or `clean_plant.kt`.
  2. Add the functions of your library that read and write to `ktapi.py`.
  3. On a test bench, write each register once and read it back with a tool of the maker: address, order of words, scale, sign.
  4. Cut the connection at each step, and look at the outputs and at what is sent later. Use `dynamic-testing` for that.
- **Where:** `scripts/ktapi.py`, `scripts/checks_plant.py`, `evals/samples/plant.kt`
- **Closed when:** Every read and write of one real project is named by the scanner, and was compared with the device
- **What to add to planned skills:**
  - Modbus TCP (`protocol-testing:modbus-tcp`): Modbus from the outside: addresses, exceptions and gateways
  - OPC UA (`protocol-testing:opc-ua`): OPC UA policies, certificates and quality
  - MQTT and MQTT-SN (`protocol-testing:mqtt`): Rights in a broker, retained commands and last will

## KT-GAP-08

**Functional safety.** Some of it is checked.

- **What is missing:** The checks see writes to a safety system, outputs after an exception or a lost connection, limits, quality, age, units, simulation modes and answers of an AI, mostly by name. They do not see whether the safety function itself is right, or what a safe state is for your process.
- **Why it is not in the skill:** That needs the hazard analysis, the safety requirements and the plant.
- **Why it matters:** A wrong value on a screen or a command without a limit can hurt people. A clean scan proves very little about that.
- **What to add:** The names your code uses, and a link from each output to its requirement and test.
- **How:**
  1. Add your own names to `PLANTWORD` and `SAFETYWORD` in `ktapi.py`.
  2. For each output, add a proof that throws in the middle, and one with a bad and an old value, and read the state.
  3. Load each safety function that this app or service can reach into `safety-systems-testing`, and name the program as `writer`.
  4. Send every `KT-SAF` finding to your functional safety person before a fix is approved.
- **Where:** `scripts/ktapi.py`, `scripts/checks_plant.py`, `evals/samples/control.kt`
- **Closed when:** Each output of your project is named by a check or has its own test, and the safety person has seen the list

## KT-GAP-09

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

## KT-GAP-10

**Interfaces under real traffic.** Nothing checks it yet.

- **What is missing:** No interface is run as a whole with wrong, late, repeated or very large input, or for a long time. Slow leaks of coroutines, screens, memory and connections are not measured.
- **Why it is not in the skill:** This skill proves one function at a time. Running a whole interface needs its own environment, limits and approvals.
- **Why it matters:** Defects between functions, such as a session that lives on, or a shift app that is slow after eight hours, often do not show in single proofs.
- **What to add:** A run with `dynamic-testing`, with its result on the POA&M.
- **How:**
  1. Load the list from `interfaces.py` into `dynamic-testing` as `interfaces`.
  2. Have a person choose the lab, spare, backup or maintenance window, and approve the scope.
  3. Run the intrusive cases under an order that lists the intrusive class.
  4. For a long run, write memory, threads, open connections, battery and response time as measures into `operational-test-evaluation`, for one full shift at least.
  5. Record what was not run on the POA&M.
- **Where:** `scripts/interfaces.py`, `SKILL.md`
- **Closed when:** Every interface in the list was run, or is on the POA&M with a reason

## KT-GAP-11

**Defects the scanner misses.** Some of it is checked.

- **What is missing:** A small part of the real defects is found. In 382 small repairs drawn from the history of 72 public projects, the scan reported something at the repaired lines in 29. Often missed are values that a device, a system service or a library leaves out against its description, state that is lost when a screen or the app is made again, exceptions of the system that nobody expects, and every rule of one product. Values that go through injection, generated code or a framework are not followed.
- **Why it is not in the skill:** The reader works without compiling, does not know the rules of your product, and leaves out what would drown a report.
- **Why it matters:** A clean scan can hide a serious defect.
- **What to add:** Reading by people and agents along the list in step 2 of `SKILL.md`, and knowledge about the libraries you use.
- **How:**
  1. Measure first: `python3 evals/measure_fixes.py FOLDER`, with git clones of projects like yours.
  2. Add what a library gives back, where its data comes from and what makes it harmless to `ktapi.py`.
  3. Measure again with another `--part`, and keep the change only if more is found without more false alarms.
  4. Always add `--analyze`, and `--sarif` with the report of Android lint and the analyzer you own.
  5. Compare both lists with `verify.py compare` of the `independent-verification` skill. Add what only the other one found, once confirmed, as samples.
- **Where:** `scripts/ktapi.py`, `scripts/flow.py`, `evals/measure_fixes.py`
- **Closed when:** The libraries of your project are in `ktapi.py`, and the measured results did not get worse

## KT-GAP-12

**Races that need a long time.** Some of it is checked.

- **What is missing:** A proof runs for seconds on this computer. A race that shows once a week, or only on a phone with eight processors, can be missed. The answer is then "not reproduced", which is no proof that the code is right.
- **Why it is not in the skill:** Nobody can try every order in which coroutines and threads run.
- **Why it matters:** Races lose commands and alarms, and nobody can repeat them.
- **What to add:** More runs, and tools that try many orders.
- **How:**
  1. Give the attack more rounds with `Check.race`, and more threads. With `"java_flags": ["-Xint"]` in the record, many races show earlier.
  2. Test locks, flows and shared classes with Lincheck, which tries many orders by itself, in the project's own tests after a person agreed.
  3. Replace the time in tests with `runTest` of kotlinx-coroutines-test, so that waits can be repeated.
  4. For a finding about a lock that is forgotten in one place, repair it even when the proof stays quiet, and say so in the pull request.
- **Where:** `scripts/prove.py`, `assets/ProofTemplate.kt`
- **Closed when:** Each finding of the kind KT-COR, KT-FLW and KT-THR was run with many rounds, or a person decided it

## KT-GAP-13

**Large projects.** Some of it is checked.

- **What is missing:** A scan needs about 4 GB of memory for each million lines. The largest public project that was tried, with 777,000 lines, needed 3 GB.
- **Why it is not in the skill:** All files are kept in memory, so that values can be followed across them.
- **Why it matters:** A project that is cut into parts can hide a path that crosses the parts.
- **What to add:** A computer with enough memory, or a cut along the borders of modules.
- **How:**
  1. Scan the whole project on a computer with enough memory first.
  2. If that is not possible, scan each module together with the shared modules it uses.
  3. Write on the POA&M which borders were not crossed, and read the functions at these borders by hand.
- **Where:** `scripts/scan.py`, `scripts/kttypes.py`
- **Closed when:** The project was read as a whole, or each border has the name of a person who looked at it

## KT-GAP-14

**Old Kotlin and Kotlin after 2.5.** Some of it is checked.

- **What is missing:** The surface was compared with 17 compilers from 1.0.7 to 2.5.0 and the preview of 2.5.20. Two proofs ran on all of them, the others on 2.5.0. Versions between them were not tried. New language features change until they are final.
- **Why it is not in the skill:** Each new version adds names and changes defaults.
- **Why it matters:** The same line can mean another thing in another version, and a new function can bring a new way in.
- **What to add:** The names of the newer version, and proofs on the version of your product.
- **How:**
  1. Install the version you use, name its folder in `KOTLIN_VERSIONS`, and run `surface.py --self-check`. It prints every name that is not listed.
  2. Add the names to the language surface, with a risk and a test, and new syntax to `ktmodel.py`.
  3. Run the proofs with `--kotlin` and that version, and `deps.py --refresh-dates`.
- **Where:** `references/language-surface.md`, `scripts/ktmodel.py`
- **Closed when:** The self-check passes with the version you use and names nothing new

## KT-GAP-15

**Coding rules and test coverage.** Some of it is checked.

- **What is missing:** `references/coding-standards.md` names the closest rules of detekt, Android lint and the Kotlin compiler. Compliance with a coding rule or with OWASP MASVS is not measured, and coverage of your tests is not read.
- **Why it is not in the skill:** Compliance needs every rule, a plan and recorded exceptions, and several rules can only be judged by people.
- **Why it matters:** Contracts can ask for a standard or a coverage limit by name.
- **What to add:** Results of your compliance tool and your coverage tool.
- **How:**
  1. Export the results of your tool, such as Android lint, Qodana or Semgrep, and pass them with `--sarif`.
  2. For coverage, read the result of Kover or JaCoCo, and enter the limit in the checks CH-06 and CH-07 of the `quality-control` skill.
- **Where:** `scripts/reports.py`, `references/coding-standards.md`
- **Closed when:** Every finding of your tool appears on the POA&M with its rule number

## KT-GAP-16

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

## KT-GAP-17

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

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit kotlin-security-defect-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close kotlin-security-defect-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
