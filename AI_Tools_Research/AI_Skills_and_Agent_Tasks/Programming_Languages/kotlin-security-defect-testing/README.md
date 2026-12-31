# Kotlin security defect testing

Finds, proves and fixes defects in Kotlin code. Android apps for operators, commissioning and maintenance, handhelds, services and gateways are written in it. Kotlin catches many missing values when it is compiled, so its defects sit elsewhere: at the border to Java, in a coroutine that dies or lives on without anybody seeing it, on a screen that shows an old value as if it were live, in a part of the app that every other app may start, and on a phone that gets lost.

It tests your code wherever it lives: a folder, an archive, a repository on any host, a finished app or library without its source, or code pasted into a chat. Tests on a real phone, device, gateway or interface go to [`dynamic-testing`](../../Verification_and_Validation/dynamic-testing), in an approved place and under an order that people sign.

## What it covers

- **Kotlin 1.0 to 2.5,** early coroutines included, for Android, services, iOS, desktop, browser and native, with scripts and Gradle builds. 1,052 packages, words and settings are listed, with the risk and what to test. A self-check compares the list with every Kotlin on your computer.
- **Behavior:** null and the border to Java, errors, numbers, text, time and zones, lists, equality, data classes, JSON and other stored data.
- **Parallel work:** coroutines, flows, channels, threads, locks and shared data.
- **Android:** parts that other apps can start, links, web views, permissions, storage, keys, backups, screens and their life, work in the background, Bluetooth, NFC, USB and serial.
- **Services and input:** Ktor, Spring, Room, SQL, paths, archives, commands, templates, instructions for AI models, web servers, logins, sessions and rights.
- **Network and secrets:** TLS, certificates, cryptography, and secrets in code, resources, settings and finished apps.
- **Plants:** apps and services that write over Modbus, OPC UA, MQTT, BACnet, OCPP, serial or Bluetooth; old values shown as live, commands sent twice or late, lost connections, the wrong device; quality, age, units and limits; records of who changed what.
- **Safety:** outputs after an exception, a closed app or a lost connection; interlocks and emergency stops that depend on a phone; tools that an AI can call. Every way to a safety system, a bypass or a force is always a finding.
- **Libraries, builds and finished apps:** known weaknesses, versions that change by themselves, repositories, plugins, shrinking, signing, pipelines and containers; APK, AAB, AAR, JAR and DEX files without source.
- **Legacy backlog:** Kotlin, Java, Android and library versions without support, retired plugins, old functions, and settings that bring old behavior back.
- **436 checks made automatically,** with the closest rules of detekt, Android lint and the compiler. Warnings of the Kotlin compiler and results of detekt come on top when they are on your computer, and results of other tools can be read in.

Java files in the same project go to [`java-security-defect-testing`](../java-security-defect-testing), native code to the [C](../c-security-defect-testing) and [C++](../cpp-security-defect-testing) skills, and pages in a web view to [`javascript-security-defect-testing`](../javascript-security-defect-testing).

## What you get

- Each finding with its own proof and exact fix. A proof is a small Kotlin file with normal use, a harmless control and an attack. It runs in its own virtual machine, with the Kotlin and Java versions you choose, and is watched from outside, so that an exception, a deadlock, a loop without end, a full memory and a skipped line are seen. Your files are not changed.
- A map of how findings connect, which share a cause, and how outside input reaches them, through interfaces and lambdas and across files.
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

They need Python 3.9 or later. Proofs also need a Kotlin compiler and a Java development kit, and testing fixes needs git.

## Measured results, version 1.0.0

- **Samples of this skill:** 496 planted defects, all found, with no false alarm on the correct look-alikes. The samples were written together with the checks, so this shows that nothing broke. It does not show how much is found in your code.
- **Reading:** the reader was compared with the parser of the Kotlin compiler on 65,079 files of 72 public projects. In 61,930 both count the same functions, calls, branches and calculations. In 2,951 both read the file, and count joined texts or properties in another way. The compiler itself refuses the other 198.
- **Speed:** 777,000 lines in about two minutes, with 3 GB of memory. All 72 projects, 7.6 million lines, were read without a failure.
- **How many findings are right:** 83 of 100 findings picked at random in 42 projects. An AI judged them by reading, and no person has checked that yet. The wrong ones were mostly values that cannot be missing for a reason that stands elsewhere, and names that look like something else. An earlier pick was used to repair the checks, and this pick was new. The errors seen in it were repaired afterwards, without another count.
- **How much is found:** a small part. The history of the 72 projects holds 7,683 changes whose text names a repair. Of 1,200 that were drawn for the last count, 382 were small enough to be read. The scan reported something at the repaired lines in 29 of them, and no longer after the repair in 14. In 50 of an earlier draw, picked at random and read by an AI, about 18 repaired a general mistake that a rule could see, and the scan named 2. Checks for values that Android and Java leave out, and for work that is started twice, were added after that. The other changes corrected the logic of one product, which no rule can know. That is why step 2 of the skill makes the agent read the code along a list, and why people review.
- **Proofs:** 23 cases, with 15 kinds of defect, 2 correct uses, and 6 weak proofs or ways out of the computer that must be refused. All ran with Kotlin 2.5.0, and 2 of them with 17 compilers from Kotlin 1.0.7 to the preview of 2.5.20.
- **Not run:** no app was installed or started, and nothing ran on Android, iOS, Windows, macOS, in a browser or on a device. The [`test_kit`](./test_kit) has steps for a test phone, a Mac, other targets and your own project.

## Limits

- The scanner finds candidates. It reads without compiling, so it does not know what injection, a plugin of the compiler or generated code adds, and it misses defects that need knowledge of the design. The agent's own reading and your reviewers are still needed.
- **No app was installed or started.** Screens, the life of an app, permissions, the key store, Bluetooth, NFC and USB are read only. iOS, browser and native code are read only, too. [`test_kit`](./test_kit) has steps for a test phone, a Mac and other targets.
- Everything was run on Linux, on a processor with 64 bits.
- A proof runs for seconds. A race or a leak that shows once a week can stay hidden, and the answer is then "not reproduced", which is no proof that the code is right.
- A scan needs about 4 GB of memory for each million lines. Read a larger project module by module.
- Libraries for industrial protocols and SCADA products were known from their public source only. No controller, broker or device was used.
- Safety and access checks go mostly by names. They do not show that a safety function is right, or that the right person has the right.
- The virtual machine of a proof is not a sandbox. Use a container for code you do not trust.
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
