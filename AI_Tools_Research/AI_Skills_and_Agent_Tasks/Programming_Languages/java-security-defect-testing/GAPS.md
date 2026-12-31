# Gaps in java-security-defect-testing

What this skill does not do yet, or was never tried on.

**14 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [JAVA-GAP-01](#java-gap-01) | SCADA and building automation products | Not tested | A test gateway or station with its license, and a module you may read | `product` |
| [JAVA-GAP-02](#java-gap-02) | Old Java, from 1.0 to 7 | Partly covered | The old Java version and a system that runs it | `old-java` |
| [JAVA-GAP-03](#java-gap-03) | Windows, macOS and other processors | Not tested | A test computer with that system | `reading` |
| [JAVA-GAP-04](#java-gap-04) | Android, Java ME, Java Card and real-time Java | Partly covered | A test phone, card, reader or device that controls nothing | `product` |
| [JAVA-GAP-05](#java-gap-05) | Frameworks and servers at work | Partly covered | A test installation with its settings | `product` |
| [JAVA-GAP-06](#java-gap-06) | Behavior on the real target | Not covered | A test gateway that controls nothing | `hardware` |
| [JAVA-GAP-07](#java-gap-07) | Functional safety | Partly covered | Your safety requirements and a functional safety person | `product` |
| [JAVA-GAP-08](#java-gap-08) | Rights of each user | Partly covered | Your list of commands and roles | None |
| [JAVA-GAP-09](#java-gap-09) | Interfaces under real traffic | Not covered | An isolated test environment and a person who approves it | None |
| [JAVA-GAP-10](#java-gap-10) | Defects the scanner misses | Partly covered | Time, and the two free test sets | None |
| [JAVA-GAP-11](#java-gap-11) | Java 26 and later | Partly covered | The newer Java development kit | `classes` |
| [JAVA-GAP-12](#java-gap-12) | CERT Java and test coverage | Partly covered | Your tool and its results | None |
| [JAVA-GAP-13](#java-gap-13) | Other AI models | Not tested | Access to the model | `model` |
| [JAVA-GAP-14](#java-gap-14) | Real pull requests | Not tested | A private test repository | `github` |

## JAVA-GAP-01

**SCADA and building automation products.** Built, but never run in this setting.

- **What is missing:** The checks for Ignition and Niagara modules, their scripts, signatures and permissions (`JAVA-SCD`) were written from public SDK documents and tried on made-up samples and on public example modules. No module was loaded into a gateway or station.
- **Why it is not in the skill:** The products need a license or a trial, and a skill must not change a running gateway by itself.
- **Why it matters:** A module runs with the rights of the whole gateway. One missing check of the user can give a browser the right to write every tag.
- **What to add:** Corrections for the product and version you use, and a test gateway.
- **How:**
  1. Run `product` with a real module of yours. Put each wrong or missed case in `evals/samples/Scada.java` or `CleanPlant.java`.
  2. Correct `scada()` in `checks_plant.py`, and the names of writes in `plant.py`.
  3. On a test gateway with no connection to equipment, call each script function, RPC method and servlet as a user without the role, with `dynamic-testing`.
  4. Do the same on the oldest and the newest product version you support. The scripts inside projects are Python 2 (Jython); test them with the Python skill.
- **Where:** `scripts/checks_plant.py`, `scripts/plant.py`, `evals/samples/Scada.java`
- **Closed when:** Each function of one real module was called with and without the right, and the scanner agrees
- **What to add to planned skills:**
  - Niagara Fox, Foxs and oBIX (`protocol-testing:niagara-fox`): Fox and Foxs from the outside: rights, old stations, and clients that nobody knows
  - OPC UA (`protocol-testing:opc-ua`): OPC UA servers and clients in Java: policies, certificates and quality

## JAVA-GAP-02

**Old Java, from 1.0 to 7.** Some of it is checked.

- **What is missing:** Old source is read, and old versions, functions, builds and class files are reported. Proofs run on Java 8 and later only. Nothing was compiled or run with Java 1.x, 5, 6 or 7, or with J2EE servers and applets.
- **Why it is not in the skill:** These versions are not in current package sources, need old systems or a contract, and get no security fixes.
- **Why it matters:** Many HMI clients, meters, panels and engineering tools still run them. Memory, TLS, locale and class loading behave differently there.
- **What to add:** A computer or virtual machine with the version you still use, and its answers.
- **How:**
  1. Find the exact version in `surface.json`, the start command and the class files.
  2. Run the proof here first with `"java": 8` and, where the compiler still allows it, `"release"`.
  3. Repeat `normalUse` and `control` on the old version. The files in `scripts/runner` need Java 8, so call the three methods from a small main of your own. If they differ, trust the old version for that product and write both down.
  4. Put a product that cannot be moved to a supported version on the POA&M, with what limits the risk.
- **Where:** `scripts/prove.py`, `scripts/legacy.py`, `evals/samples/OldParts.java`
- **Closed when:** One confirmed finding gives the same result on the old version and here

## JAVA-GAP-03

**Windows, macOS and other processors.** Built, but never run in this setting.

- **What is missing:** Everything was run on Linux with OpenJDK 8, 11, 17, 21 and 25 only.
- **Why it is not in the skill:** No other system was available.
- **Why it matters:** Paths, file locks, character sets, rights of files and native libraries differ, and most HMI clients run on Windows.
- **What to add:** Results of the kit on your systems, and corrections.
- **How:**
  1. Install Python and a Java development kit, then run the kit.
  2. Write each failed step into a sample or a correction in `prove.py` or `project.py`.
  3. Repeat proofs about files, paths and native code on the system the product runs on.
- **Where:** `scripts/prove.py`, `scripts/project.py`
- **Closed when:** All kit steps that need no person pass on each system you support
- **What to add to planned skills:**
  - Windows (desktop, server and IoT) (`os-testing:windows`): How Windows starts, isolates and updates the programs and services that run Java
  - macOS (`os-testing:macos`): The same for macOS

## JAVA-GAP-04

**Android, Java ME, Java Card and real-time Java.** Some of it is checked.

- **What is missing:** Android code in Java, app manifests, Java ME, Java Card and real-time Java are checked by reading. No app, midlet, card or real-time machine was run. Kotlin code in the same app goes to `kotlin-security-defect-testing`.
- **Why it is not in the skill:** They need a phone or emulator, a card, a device or a licensed virtual machine.
- **Why it matters:** A commissioning app can write to a controller. A card or meter cannot be updated easily.
- **What to add:** Runs on your devices, and a scan of the Kotlin side with its own skill.
- **How:**
  1. Run `product` with a real app or bundle. Correct `android()` and `embedded()` in `checks_plant.py`.
  2. Scan the same project with `kotlin-security-defect-testing`, and join the results on the POA&M. It also reads the finished APK or AAB, resources and Gradle files.
  3. Install the app on a test phone. Start each open component from another app, and look at storage, backups and traffic, with `dynamic-testing`.
  4. For a card, remove it in the middle of each command on a test reader.
  5. For real-time Java, measure the longest cycle on the target.
- **Where:** `scripts/checks_plant.py`, `evals/samples/App.java`, `evals/samples/Gateway.java`
- **Closed when:** Each open component, and each command of a card, was tried once on a test device
- **What to add to planned skills:**
  - Android (`os-testing:android`): How Android starts, isolates and updates apps, and what each version protects

## JAVA-GAP-05

**Frameworks and servers at work.** Some of it is checked.

- **What is missing:** Spring, Jakarta EE, Struts, Tomcat, WebLogic, WebSphere, JBoss, OSGi and others are checked by reading code and settings. Injection, proxies, filters and generated code are not run, so a rule in one place can cover or miss a method in another.
- **Why it is not in the skill:** What a framework does is decided when it starts, from many files, defaults and versions.
- **Why it matters:** A method that looks open can be protected by a filter, and one that looks protected can be reached by another path.
- **What to add:** The list of addresses and rights that the running program really has.
- **How:**
  1. Start the program on a test computer and take its own list of addresses, such as the mappings page of Spring Boot.
  2. Load the list into the API testing skill, and call each address without login and as each role.
  3. Add what the scanner got wrong as a sample in `Web.java` or `CleanPlant.java`, and correct `web()`, `rights()` or `head()` in `checks_sec.py`.
- **Where:** `scripts/checks_sec.py`, `scripts/project.py`, `evals/samples/Web.java`
- **Closed when:** The list of the running program and the list of `interfaces.py` agree, or each difference is explained

## JAVA-GAP-06

**Behavior on the real target.** Nothing checks it yet.

- **What is missing:** Timing, pauses of the garbage collector, heap use over weeks, and behavior on the processor and virtual machine of a gateway.
- **Why it is not in the skill:** Proofs run on a desktop computer with stand-ins for the equipment. A skill must not touch equipment by itself.
- **Why it matters:** Java that is correct on a desktop can miss its cycle or run out of memory on a small gateway.
- **What to add:** A run on your test gateway, with a person who allows it.
- **How:**
  1. Describe the target in the record: processor, memory, Java version and vendor, start options.
  2. Run the proof there with the same options.
  3. For a long run, write cycle time, pauses, heap, threads and open files as measures into `operational-test-evaluation`, with limits agreed before the test. A flight recording gives all of them.
  4. Require a person's name for each run on equipment, and refuse anything marked production.
- **Where:** `scripts/prove.py`, `SKILL.md`
- **Closed when:** One confirmed finding gives the same result on the gateway and here

## JAVA-GAP-07

**Functional safety.** Some of it is checked.

- **What is missing:** The checks see outputs after an exception, limits, quality, age, units, cycles, watchdogs and bypasses, mostly by name. They do not see whether the safety function itself is right, or what a safe state is for your process.
- **Why it is not in the skill:** That needs the hazard analysis, the safety requirements and the plant.
- **Why it matters:** A wrong value on a screen or a command without a limit can hurt people. A clean scan proves very little about that.
- **What to add:** The names your code uses, and a link from each output to its requirement and test.
- **How:**
  1. Add your own names to `EQUIPMENT`, `SENSOR`, `SAFETY` and `BYPASS` in `plant.py`.
  2. For each output, add a proof that throws in the middle, and one with a bad and an old value, and read the state.
  3. Load each safety function that this program can reach into `safety-systems-testing`, and name the program as `writer`.
  4. Send every `JAVA-SAF` finding to your functional safety person before a fix is approved.
- **Where:** `scripts/plant.py`, `scripts/checks_plant.py`, `evals/samples/Plant.java`
- **Closed when:** Each output of your project is named by a check or has its own test, and the safety person has seen the list

## JAVA-GAP-08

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

## JAVA-GAP-09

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

## JAVA-GAP-10

**Defects the scanner misses.** Some of it is checked.

- **What is missing:** On an independent suite, about nine of ten defects are found, in straight code and spread over several files alike. Most of what is missed there begins with a property that Java sets itself. On real projects the scanner misses more: what a framework wires together, libraries it does not know, reflection, and mistakes of design.
- **Why it is not in the skill:** The reader works without compiling and does not know what a framework or a library outside its list does. Some reports would drown the others, so they are left out on purpose.
- **Why it matters:** A clean scan can hide a serious defect.
- **What to add:** Knowledge about the libraries you use, and your own project's patterns.
- **How:**
  1. Measure first: `python3 evals/measure.py juliet FOLDER --out before.json`, and the same with `owasp`.
  2. Add what a library gives back, where its data comes from and what makes it harmless to `japi.py`.
  3. Measure again, and keep the change only if more is found without more false alarms.
  4. Always add `--analyze`, and `--sarif` with the analyzer you own.
  5. Compare both lists with `verify.py compare` of the `independent-verification` skill. Add what only the other one found, once confirmed, as samples.
- **Where:** `scripts/japi.py`, `scripts/flow.py`, `evals/measure.py`
- **Closed when:** The libraries of your project are in `japi.py`, and the measured results did not get worse

## JAVA-GAP-11

**Java 26 and later.** Some of it is checked.

- **What is missing:** The language surface was compared with Java 8, 11, 17, 21 and 25. New classes of Java 26 and 27 are not listed, and preview features change until they are final.
- **Why it is not in the skill:** These versions were not available here. They are short term versions, and most products stay on long term ones.
- **Why it matters:** A new class can bring a new way in, and a removed one can stop a product.
- **What to add:** The names of the newer version.
- **How:**
  1. Install it and run `surface.py --self-check`. It prints every class that is not listed.
  2. Add each one to the right row of the language surface, with a risk and a test for a new package.
  3. Run the proofs with `--java` and the new version.
- **Where:** `references/language-surface.md`, `scripts/jmodel.py`
- **Closed when:** The self-check passes with the version you use

## JAVA-GAP-12

**CERT Java and test coverage.** Some of it is checked.

- **What is missing:** `references/coding-standards.md` names the closest CERT rules. Compliance is not measured, and coverage of your tests is not read.
- **Why it is not in the skill:** Compliance needs every rule, a plan and recorded exceptions, and several rules can only be judged by people.
- **Why it matters:** Contracts can ask for a standard or a coverage limit by name.
- **What to add:** Results of your compliance tool and your coverage tool.
- **How:**
  1. Export the results of your tool as SARIF and pass them with `--sarif`.
  2. For coverage, read the report of JaCoCo or your tool, and enter the limit in the checks CH-06 and CH-07 of the `quality-control` skill.
- **Where:** `scripts/reports.py`, `references/coding-standards.md`
- **Closed when:** Every finding of your tool appears on the POA&M with its rule number

## JAVA-GAP-13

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

## JAVA-GAP-14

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

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit java-security-defect-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close java-security-defect-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
