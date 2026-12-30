# Gaps in go-security-defect-testing

What this skill does not do yet, or was never tried on.

**16 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [GO-GAP-01](#go-gap-01) | TinyGo | Not tested | TinyGo and a spare board | `tinygo` |
| [GO-GAP-02](#go-gap-02) | Windows, macOS and FreeBSD | Not tested | A test computer for each system | `system` |
| [GO-GAP-03](#go-gap-03) | Small and 32-bit processors | Partly covered | A test controller, a spare gateway or an emulator | `target` |
| [GO-GAP-04](#go-gap-04) | Go that calls C, and assembly | Partly covered | The vendor library, and a person who agrees to compile it | None |
| [GO-GAP-05](#go-gap-05) | Frameworks, routes and settings at work | Partly covered | A test installation with its settings | `product` |
| [GO-GAP-06](#go-gap-06) | Plant modules and protocols | Partly covered | A real gateway project and a test bench that controls nothing | `hardware` |
| [GO-GAP-07](#go-gap-07) | Functional safety | Partly covered | Your safety requirements and a functional safety person | `product` |
| [GO-GAP-08](#go-gap-08) | Rights of each user | Partly covered | Your list of commands and roles | None |
| [GO-GAP-09](#go-gap-09) | Interfaces under real traffic | Not covered | An isolated test environment and a person who approves it | None |
| [GO-GAP-10](#go-gap-10) | Defects the scanner misses | Partly covered | Time, and clones of projects like yours | None |
| [GO-GAP-11](#go-gap-11) | Races that need many processors or a long time | Partly covered | A test system, and time | None |
| [GO-GAP-12](#go-gap-12) | Large projects | Partly covered | Memory | None |
| [GO-GAP-13](#go-gap-13) | Newer versions of Go | Partly covered | The newer Go | `names` |
| [GO-GAP-14](#go-gap-14) | Coding rules and test coverage | Partly covered | Your tool and its results | None |
| [GO-GAP-15](#go-gap-15) | Other AI models | Not tested | Access to the model | `model` |
| [GO-GAP-16](#go-gap-16) | Real pull requests | Not tested | A private test repository | `github` |

## GO-GAP-01

**TinyGo.** Built, but never run in this setting.

- **What is missing:** The checks for TinyGo and small boards (`GO-TNY`) read the code only. TinyGo itself was not run, neither in its simulator nor on a board.
- **Why it is not in the skill:** The ready-made TinyGo could not be loaded on the computer where this skill was made, and a board needs somebody who connects it.
- **Why it matters:** TinyGo does several things in another way: interrupts, goroutines, `recover` on some boards, memory, reflection. A device without a watchdog stays dead.
- **What to add:** Runs with TinyGo, first in the simulator and then on your board.
- **How:**
  1. Install TinyGo on a test computer.
  2. Run the kit step `tinygo`. It builds `evals/samples/device.go` for a common board, without loading it.
  3. Run `product` with a project of yours, and correct `tiny()` in `checks_plant.py`.
  4. On a spare board that controls nothing: throw a panic, pull the power, block the bus, and look at each pin and at the watchdog.
  5. Teach `prove.py` to compile a proof with `tinygo test`, and add it to `run_evals.py`.
- **Where:** `scripts/checks_plant.py`, `scripts/prove.py`, `evals/samples/device.go`
- **Closed when:** The kit step passes, and the state of each pin after a panic and a power cut is written down for one real board

## GO-GAP-02

**Windows, macOS and FreeBSD.** Built, but never run in this setting.

- **What is missing:** Everything was run on Linux on an x86 computer with 64 bits. The scanner reads files for every system, but no proof ran on Windows, macOS or FreeBSD.
- **Why it is not in the skill:** They were not there. A private computer for each step exists on Linux only.
- **Why it matters:** Paths, file rights, open files that cannot be deleted, services, the registry and signals behave differently. Many gateways and clients run as a Windows service.
- **What to add:** Results of the kit on each system you ship to.
- **How:**
  1. Install Python, git and Go on a test computer with that system.
  2. Run the kit there with `--test-computer "YOUR NAME, NAME OF THE COMPUTER"`. Proofs then run without a fence, so use a computer that is there for tests.
  3. Repeat each finding marked `needs_other_system`.
  4. Write each difference into a sample, or a correction in `prove.py` or `ProofKit.go`.
- **Where:** `scripts/prove.py`, `scripts/runner/ProofKit.go`
- **Closed when:** All kit steps that need no person pass there, and one finding about a path, a file right and a service each was repeated
- **What to add to planned skills:**
  - Windows (desktop, server and IoT) (`os-testing:windows`): How Windows starts, isolates and updates a service written in Go
  - FreeBSD (`os-testing:freebsd`): Jails, services and file rights around a Go program

## GO-GAP-03

**Small and 32-bit processors.** Some of it is checked.

- **What is missing:** The checks know that `int` has 32 bits there and that 64-bit atomic fields need the right place. Programs for ARM were compiled and read, but no proof ran on ARM, MIPS or a 32-bit computer.
- **Why it is not in the skill:** It needs such a computer or an emulator.
- **Why it matters:** A counter that is right on the desktop can become negative on the controller, and an atomic call can end the program.
- **What to add:** Runs on the processor that your product uses.
- **How:**
  1. Build the proof for the target: `GOOS=linux GOARCH=arm GOARM=7 go test -c`.
  2. Run normal use and control there, from a copy of the folder that `prove.py` made, or under an emulator such as QEMU.
  3. Compare with the result here. If they differ, trust the target.
  4. Add the difference to `values.go` or `parallel.go`.
- **Where:** `scripts/prove.py`, `evals/samples/values.go`
- **Closed when:** One confirmed finding gives the same result on the target and here
- **What to add to planned skills:**
  - KVM and QEMU (Proxmox VE, libvirt, and products built on KVM) (`virtualization-testing:kvm-qemu`): Running code of a controller in QEMU, and what an emulator gets wrong

## GO-GAP-04

**Go that calls C, and assembly.** Some of it is checked.

- **What is missing:** The Go side is checked: memory of C, sizes, pointers, error codes. The C side goes to its own skill. Proofs are compiled without C, except for the race detector, so a package with `import "C"` needs a stand-in. Assembly is named, and not read.
- **Why it is not in the skill:** C code of the project is code of other people that would run while it is compiled, and there is no skill for assembly yet.
- **Why it matters:** Many drivers for controllers, historians and devices are a thin Go layer over a vendor library.
- **What to add:** A test of both halves.
- **How:**
  1. Give the C files to `c-security-defect-testing`, and join the results on the POA&M.
  2. Prove the Go side with a stand-in: put the calls of C behind an interface, or use `alone` with the files that do not import C.
  3. For the whole, build a test program on a test computer with `-race`, `-asan` and `GODEBUG=cgocheck=1`, after a person agreed.
  4. For assembly, compare it with the version in Go for many inputs in a fuzz test.
- **Where:** `scripts/checks_run.py`, `scripts/prove.py`
- **Closed when:** Each call of C in one real project has a finding, a proof, or a name of who looked at it
- **What to add to planned skills:**
  - Assembly (`defect-testing:assembly`): Assembly in Go packages, compared with the version in Go

## GO-GAP-05

**Frameworks, routes and settings at work.** Some of it is checked.

- **What is missing:** Routes of `net/http`, gin, echo, fiber, chi, gorilla, gRPC and others are read from the code. Middleware that a setting turns on, code that a generator makes later, and a proxy in front are not seen.
- **Why it is not in the skill:** What a program really serves is decided when it starts.
- **Why it matters:** A route that looks open can be protected by the proxy, and one that looks protected can be reached on another port.
- **What to add:** The list of routes and rights that the running program really has.
- **How:**
  1. Start the program on a test computer. Print its routes, for example with `chi.Walk`, `gin.Engine.Routes` or gRPC reflection, and compare them with `interfaces.py`.
  2. Load the list into the API testing skill, and call each route without login and as each role.
  3. Add what the scanner got wrong as a sample in `web.go` or `clean.go`, and correct `routes()` in `checks_sec.py` or `interfaces.py`.
- **Where:** `scripts/checks_sec.py`, `scripts/interfaces.py`, `evals/samples/web.go`
- **Closed when:** The list of the running program and the list of `interfaces.py` agree, or each difference is explained

## GO-GAP-06

**Plant modules and protocols.** Some of it is checked.

- **What is missing:** The checks know common modules for Modbus, OPC UA, S7, BACnet, IEC 104, MQTT, SNMP, serial and CAN from their public source. They were tried on made-up samples and by reading public gateways. No controller, broker or device was used, and modules that are not on the list are found by the names of their functions only.
- **Why it is not in the skill:** A skill must not write to equipment by itself, and each maker has modules of their own.
- **Why it matters:** A write that nobody checks, or a value in the wrong order of words, looks perfect in the code.
- **What to add:** Names of the modules you use, and a run with a test device.
- **How:**
  1. Run `product` with a real gateway. Put each wrong or missed case into `plant.go`, `control.go` or `clean_plant.go`.
  2. Add the functions of your module that read and write to `SOURCE_CALL` and `WRITES` in `goapi.py`.
  3. On a test bench, write each register once and read it back with a tool of the maker: address, order of words, scale, sign.
  4. Cut the connection at each step, and look at the outputs and at what is sent later. Use `dynamic-testing` for that.
- **Where:** `scripts/goapi.py`, `scripts/checks_plant.py`, `evals/samples/plant.go`
- **Closed when:** Every read and write of one real project is named by the scanner, and was compared with the device
- **What to add to planned skills:**
  - Modbus TCP (`protocol-testing:modbus-tcp`): Modbus from the outside: addresses, exceptions and gateways
  - OPC UA (`protocol-testing:opc-ua`): OPC UA policies, certificates and quality
  - MQTT and MQTT-SN (`protocol-testing:mqtt`): Rights in a broker, retained commands and last will

## GO-GAP-07

**Functional safety.** Some of it is checked.

- **What is missing:** The checks see writes to a safety system, outputs after a panic or a lost connection, limits, quality, age, units, heartbeats, simulation modes and answers of an AI, mostly by name. They do not see whether the safety function itself is right, or what a safe state is for your process.
- **Why it is not in the skill:** That needs the hazard analysis, the safety requirements and the plant.
- **Why it matters:** A wrong value on a screen or a command without a limit can hurt people. A clean scan proves very little about that.
- **What to add:** The names your code uses, and a link from each output to its requirement and test.
- **How:**
  1. Add your own names to `PLANTWORD` and `SAFETYWORD` in `goapi.py`.
  2. For each output, add a proof that panics in the middle, and one with a bad and an old value, and read the state.
  3. Load each safety function that this program can reach into `safety-systems-testing`, and name the program as `writer`.
  4. Send every `GO-SAF` finding to your functional safety person before a fix is approved.
- **Where:** `scripts/goapi.py`, `scripts/checks_plant.py`, `evals/samples/control.go`
- **Closed when:** Each output of your project is named by a check or has its own test, and the safety person has seen the list

## GO-GAP-08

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

## GO-GAP-09

**Interfaces under real traffic.** Nothing checks it yet.

- **What is missing:** No interface is run as a whole with wrong, late, repeated or very large input, or for a long time. Slow leaks of goroutines, memory and open files, and the behavior of a broker with thousands of clients, are not measured.
- **Why it is not in the skill:** This skill proves one function at a time. Running a whole interface needs its own environment, limits and approvals.
- **Why it matters:** Defects between functions, such as a session that lives on or a slow loss of memory, often do not show in single proofs.
- **What to add:** A run with `dynamic-testing`, with its result on the POA&M.
- **How:**
  1. Load the list from `interfaces.py` into `dynamic-testing` as `interfaces`.
  2. Have a person choose the lab, spare, backup or maintenance window, and approve the scope.
  3. Run the intrusive cases under an order that lists the intrusive class. Build the test version with `-race` for part of the time.
  4. For a long run, write goroutines, memory, open files and response time as measures into `operational-test-evaluation`. `net/http/pprof` or `expvar` give them on a closed port of the test system.
  5. Record what was not run on the POA&M.
- **Where:** `scripts/interfaces.py`, `SKILL.md`
- **Closed when:** Every interface in the list was run, or is on the POA&M with a reason

## GO-GAP-10

**Defects the scanner misses.** Some of it is checked.

- **What is missing:** In 553 small repairs from the history of 77 public projects, the scan reported something at the repaired lines in 77, and no longer after the repair in 53. In 50 of them, picked at random and read by an AI, about 20 repaired a general mistake that a rule could see, and the scan named 6. The others changed the logic of one product, which no rule can know.
- **Why it is not in the skill:** The reader works without compiling, does not know the rules of your product, and leaves out what would drown a report.
- **Why it matters:** A clean scan can hide a serious defect.
- **What to add:** Reading by people and agents along the list in step 2 of `SKILL.md`, and knowledge about the modules you use.
- **How:**
  1. Measure first: `python3 evals/measure_fixes.py FOLDER`, with git clones of projects like yours.
  2. Add what a module gives back, where its data comes from and what makes it harmless to `goapi.py`.
  3. Measure again with another `--part`, and keep the change only if more is found without more false alarms.
  4. Always add `--analyze`, and `--sarif` with the analyzer you own.
  5. Compare both lists with `verify.py compare` of the `independent-verification` skill. Add what only the other one found, once confirmed, as samples.
- **Where:** `scripts/goapi.py`, `scripts/flow.py`, `evals/measure_fixes.py`
- **Closed when:** The modules of your project are in `goapi.py`, and the measured results did not get worse

## GO-GAP-11

**Races that need many processors or a long time.** Some of it is checked.

- **What is missing:** A proof runs for seconds on this computer. A race that shows once a week, or only on eight processors, can be missed. The answer is then "not reproduced", which is no proof that the code is right.
- **Why it is not in the skill:** Nobody can try every order in which goroutines run.
- **Why it matters:** Races end gateways at night, and nobody can repeat them.
- **What to add:** More runs, and the detector on real traffic of a test system.
- **How:**
  1. Give the attack more goroutines and rounds, and run it with `race` in the record.
  2. With Go 1.25 or later, `testing/synctest` makes time and order repeatable. Use it in a proof when the product has that version.
  3. Run a test build with `-race` in the lab for some days, with recorded traffic.
  4. For a finding about a lock that is forgotten in one place, repair it even when the proof stays quiet, and say so in the pull request.
- **Where:** `scripts/prove.py`, `assets/proof_template.go`
- **Closed when:** Each finding of the kind GO-CON and GO-GOR was run with the race detector, or a person decided it

## GO-GAP-12

**Large projects.** Some of it is checked.

- **What is missing:** A scan needs about 2.5 GB of memory for each million lines. The largest public project that was tried, with 2.9 million lines, did not fit into 5 GB as a whole and was read by folder. Values are then not followed from one folder into another.
- **Why it is not in the skill:** All packages are kept in memory, so that values can be followed across them.
- **Why it matters:** A project that is cut into parts can hide a path that crosses the parts.
- **What to add:** A computer with enough memory, or a cut along the borders of modules.
- **How:**
  1. Scan the whole project on a computer with enough memory first.
  2. If that is not possible, scan each module, or each program below `cmd` with the packages it uses.
  3. Write on the POA&M which borders were not crossed, and read the functions at these borders by hand.
- **Where:** `scripts/scan.py`, `scripts/gotypes.py`
- **Closed when:** The project was read as a whole, or each border has the name of a person who looked at it

## GO-GAP-13

**Newer versions of Go.** Some of it is checked.

- **What is missing:** The surface was compared with fifteen versions from Go 1.6 to 1.27 and with the release candidate of 1.28, whose 41 new names are not listed yet. The source reader knows Go up to 1.27.
- **Why it is not in the skill:** They came after this skill, or are not released yet.
- **Why it matters:** A new function can bring a new way in, and a changed default can break a product. The `go` line decides which behavior counts.
- **What to add:** The names of the newer version.
- **How:**
  1. Install the new version and run `surface.py --self-check`. It prints every name that is not listed.
  2. Add the names to `scripts/std.txt`, and for a new package or setting a row with a risk and a test to the language surface.
  3. Run the proofs with `--go` and the new version, and `deps.py --refresh-dates`.
- **Where:** `references/language-surface.md`, `scripts/std.txt`, `scripts/gomodel.py`
- **Closed when:** The self-check passes with the version you use and names nothing new

## GO-GAP-14

**Coding rules and test coverage.** Some of it is checked.

- **What is missing:** `references/coding-standards.md` names the closest rules of staticcheck, gosec, go vet and others. Compliance with a coding rule is not measured, and coverage of your tests is not read.
- **Why it is not in the skill:** Compliance needs every rule, a plan and recorded exceptions, and several rules can only be judged by people.
- **Why it matters:** Contracts can ask for a standard or a coverage limit by name.
- **What to add:** Results of your compliance tool and your coverage tool.
- **How:**
  1. Export the results of your tool, such as golangci-lint, as SARIF and pass them with `--sarif`.
  2. For coverage, read the result of `go test -cover` or your tool, and enter the limit in the checks CH-06 and CH-07 of the `quality-control` skill.
- **Where:** `scripts/reports.py`, `references/coding-standards.md`
- **Closed when:** Every finding of your tool appears on the POA&M with its rule number

## GO-GAP-15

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

## GO-GAP-16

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

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit go-security-defect-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close go-security-defect-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
