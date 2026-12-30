# Go security defect testing

Finds, proves and fixes defects in Go code. Protocol gateways, message brokers, edge and cloud agents, SCADA servers, historians and many tools around a plant are written in it. Go keeps memory safe, so its defects look different: an error that nobody reads, one panic that ends every connection at once, a goroutine that never ends, two goroutines that change one value, or a missing field that looks like a real zero.

It tests your code wherever it lives: a folder, an archive, a module, a compiled program without its source, a repository on any host, or code pasted into a chat. Proofs run on a private computer inside of yours, with its own files, devices and network, which is gone afterwards. Tests on a real gateway, broker, controller, device or interface go to [`dynamic-testing`](../../Verification_and_Validation/dynamic-testing), in an approved place and under an order that people sign.

## What it covers

- **Go 1.0 to 1.27,** with TinyGo and Go that calls C. 157 packages with 6,474 names of the standard library, the language features and the settings of the running program are listed, with the risk and what to test. A self-check compares the lists with every Go on your computer.
- **Behavior:** lost errors, panics, nil, numbers, text, time and zones, slices, maps, methods, `defer`, JSON and other stored data.
- **Parallel work:** goroutines, channels, locks, shared data and context.
- **Files, connections and memory,** unsafe code, C code, reflection, plugins and script engines.
- **Input:** paths, archives, commands, SQL, templates, logs, web servers, gRPC and WebSocket.
- **Access and secrets:** logins, sessions, rights, TLS, SSH, certificates, cryptography, and secrets in code, settings and compiled programs.
- **Plants:** Modbus, OPC UA, S7, BACnet, EtherNet/IP, IEC 104, DNP3, MQTT, SNMP, serial and CAN; quality, age, units, limits, answers and reconnects; records of who changed what.
- **Safety:** outputs after a panic, a hang, a lost connection or a restart; heartbeats, simulation modes and answers of an AI. Every way to a safety system, a bypass or a force is always a finding.
- **Modules, builds and compiled programs:** known weaknesses and sabotage, replaced and taken back versions, old module tools, Makefiles, pipelines, containers and services.
- **Legacy backlog:** every Go version without support, projects from before modules, old functions, and settings that bring old behavior back.
- **390 checks made automatically,** with the closest rules of staticcheck, gosec and go vet. Results of go vet, staticcheck, gosec, errcheck and govulncheck come on top when they are on your computer, and results of other tools can be read in.

C behind `import "C"` goes to [`c-security-defect-testing`](../c-security-defect-testing), and scripts that build or start the program to [`shell-powershell-security-defect-testing`](../shell-powershell-security-defect-testing).

## What you get

- Each finding with its own proof and exact fix. A proof is a small Go file with normal use, a harmless control and an attack. It is compiled into the package with the Go version you choose, so that a panic, a deadlock, a data race, a lost error, a full memory and a skipped line are seen. Your files are not changed.
- A map of how findings connect, which share a cause, and how outside input reaches them, through interfaces and across packages.
- A fix order with reasons, and the next skill for deeper testing.
- One pull request per fix or shared cause, for a person to decide.

## Start

Read the [`User_Guide.pdf`](./User_Guide.pdf) for step-by-step instructions. Agents read [`SKILL.md`](./SKILL.md). Other AI types use [`variants`](./variants). To try the tools yourself:

```
python3 scripts/intake.py YOUR_CODE --out work/code
python3 scripts/surface.py work/code
python3 scripts/scan.py work/code
python3 scripts/connect.py work/code --out work/results
```

They need Python 3.9 or later. Proofs also need Go, any version from 1.6 on, and testing fixes needs git.

## Measured results, version 1.0.0

- **Samples of this skill:** 433 planted defects, all found, with no false alarm on the correct look-alikes. The samples were written together with the checks, so this shows that nothing broke. It does not show how much is found in your code.
- **Reading:** the reader was compared with the parser of Go itself on 62,493 files of 77 public projects. They agree on functions, calls and calculations in 62,351 of 62,358 valid files. Go itself refuses the other 135.
- **Speed:** 538,000 lines in about a minute and a half, with 1.2 GB of memory.
- **How many findings are right:** 84 of 100 findings picked at random in 24 projects. An AI judged them by reading, and no person has checked that yet. The wrong ones were mostly errors that cannot happen, limits that stand in another function, and invented passwords in tests. Two earlier picks were used to repair the checks, and this pick was new. The errors seen in it were repaired afterwards, without another count.
- **How much is found:** a part. The history of the 77 projects holds 4,239 changes whose text names a repair. Of 1,200 that were drawn, 553 were small enough to be read. The scan reported something at the repaired lines in 77 of them, and no longer after the repair in 53. In 50 picked at random and read by an AI, about 20 repaired a general mistake that a rule could see, and the scan named 6. The others changed the logic of one product, which no rule can know. That is why step 2 of the skill makes the agent read the code along a list, and why people review.
- **Proofs:** 30 cases, with 20 kinds of defect, 2 correct uses, and 8 weak proofs or ways out of the private computer that must be refused. All ran with Go 1.27, and 11 of them with 15 versions from Go 1.6 to the release candidate of 1.28. A copy with marks stayed valid Go in all 1,556 files picked at random from the public projects.
- **Not run:** Windows, macOS, FreeBSD, ARM, TinyGo and every device. The [`test_kit`](./test_kit) has steps for other systems, TinyGo and your own project.

## Limits

- The scanner finds candidates. It reads without compiling, so it does not know what a framework or a setting decides when the program runs, and it misses defects that need knowledge of the design. The agent's own reading and your reviewers are still needed.
- Everything was run on Linux, on a processor with 64 bits. **No proof ran on Windows, macOS, ARM or with TinyGo.** [`test_kit`](./test_kit) has steps for them.
- Without Linux there is no private computer. A proof then needs a computer that is there for tests, named by a person.
- A proof runs for seconds. A race or a leak that shows once a week can stay hidden, and the answer is then "not reproduced", which is no proof that the code is right.
- A scan needs about 2.5 GB of memory for each million lines. Read a larger project folder by folder.
- Modules for industrial protocols, small boards and SCADA products were known from their public source only. No controller, broker or device was used.
- Safety and access checks go mostly by names. They do not show that a safety function is right, or that the right person has the right.
- Pull requests open on GitHub only, tested against a stand-in. For other hosts, or no repository, it writes a patch and a decision form.
- A clean result means nothing was found by these methods. It does not mean the code is free of defects.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer.

## Folder contents

| File or folder | Contents |
|---|---|
| `SKILL.md` | Steps for an AI agent |
| `User_Guide.pdf` | Steps for people |
| [`scripts`](./scripts) | The tools |
| [`references`](./references) | The language surface, all checks with proof and repair, support dates and standards |
| [`assets`](./assets) | Templates for proofs, fixes and exceptions |
| [`variants`](./variants) | Language, multimodal and machine learning models |
| [`evals`](./evals) | Tests of the skill, with samples |
| [`test_kit`](./test_kit) | Shows what works on your computer |
| `GAPS.md`, `gaps.json` | What is missing, and how to close it |
