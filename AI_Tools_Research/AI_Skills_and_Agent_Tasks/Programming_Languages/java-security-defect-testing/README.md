# Java security defect testing

Finds, proves and fixes defects in Java code. SCADA and building automation servers, IoT gateways, historians, message brokers, web services, operator screens and many phone apps run on it. Java has no wild pointers, so its defects look different: an error that nobody sees, a value that is missing or old, two threads that change the same thing, text that becomes a command, or an object from a stranger that runs code while it is read.

It tests your code wherever it lives: a folder, an archive, a JAR, a module or gateway project, a repository on any host, or code pasted into a chat. Proofs run on a private copy. Tests on a real gateway, server, device, phone or interface go to [`dynamic-testing`](../../Verification_and_Validation/dynamic-testing), in an approved place and under an order that people sign.

## What it covers

- Every keyword, language feature and public library class from Java 8 to Java 25: 5,305 types in 296 packages, each package with its risks and what to test. A self-check compares the list with the Java on your machine. Older source, back to Java 1.0, is read as well.
- **Behavior:** missing values, numbers, time and zones, text, equality, collections, streams, classes, exceptions, threads, locks, virtual threads, memory, files and connections.
- **Input:** web requests, messages, network, serial and bus, files, archives, stored objects, RMI, JMX, JNDI, XML, JSON, YAML, commands, expressions, templates, scripts, SQL, Hibernate and MyBatis, LDAP and logs.
- **Access and secrets:** logins, sessions, rights, other people's rows, TLS, certificates, cryptography, and passwords in code, settings, logs and start commands.
- **Plant code:** Ignition and Niagara modules with their rights and signatures, script functions, OPC UA, Modbus, BACnet, MQTT, DNP3 and IEC 61850 libraries, word order, sign, answers and quality.
- **Safety:** outputs that stay on after an exception, a pause or a lost connection, old and bad values, limits, units, watchdogs, late cycles, bypasses, and commands without a record of who and why.
- **Devices and apps:** OSGi gateways such as Kura, single board computers, Java ME, Java Card, real-time Java, Swing and JavaFX screens, and Android apps written in Java. Kotlin has its own [skill](../kotlin-security-defect-testing).
- **Frameworks and servers:** Spring, Jakarta EE and Java EE, servlets, JSF, Struts, Tomcat, Jetty, JBoss, WebLogic, WebSphere, Netty, Quarkus and others, in code and settings.
- **Build and start:** Maven, Gradle and Ant, repositories, versions, containers, start options, policies, manifests, and compiled classes, JAR, WAR, EAR and app files without source.
- **Legacy backlog:** Java 1.0 to 8 and every version without support, applets, Web Start, the Security Manager, old servers, products and frameworks, and libraries with their versions and known vulnerabilities, also inside other archives.
- **413 checks made automatically,** with the closest rules of the SEI CERT standard for Java. Warnings of the Java compiler come on top when the code compiles, and results of other analyzers can be read in.

## What you get

- Each finding with its own proof and exact fix. Proofs are small programs that run on the Java version you choose, watched from outside, so that a deadlock, a loop without end, a full memory and a skipped line are seen and your code stays as it is.
- A map of how findings connect, which share a cause, and how outside input reaches them.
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

They need Python 3.9 or later. Proofs also need a Java development kit, 8 or later, and testing fixes needs git.

## Measured results, version 1.0.0

**NIST Juliet Java 1.3**, an independent test suite that was not written for this skill. All 25,477 cases of 112 weakness types, read without compiling:

| Form of the case | Cases | Defect found | Corrected code also reported |
|---|---|---|---|
| Straight code | 841 | 88% | 2% |
| Inside conditions and loops | 11,929 | 90% | 2% |
| Spread over methods, classes and files | 12,707 | 93% | 2% |
| All | 25,477 | 91% | 2% |

Two thirds of the missed cases, 1,517, begin with the property `user.home`, which Java sets itself and which this skill does not treat as input from outside. Without them, 97% are found. Others are left out on purpose, because they would flood a report: ordinary comments such as TODO, random numbers without a security use, and catching a general exception.

**OWASP Benchmark 1.2:** 2,740 small web pages of 11 kinds of weakness, about half of them safe. All 1,415 pages with a defect were found, and none of the 1,325 safe ones was reported.

The checks were improved while looking at both results, so expect lower numbers on your code. Both suites have little about exceptions, threads, plants, protocols or frameworks, so they say nothing about those checks. Run them yourself with `evals/measure.py`.

**Its own samples:** all 480 planted defects found and none of the correct look-alikes reported. These were written together with the checks, so they show that the checks work, not how much they find.

**Real projects:** in seven public Java projects, among them protocol libraries, gateway software, a home automation core and SCADA module examples, with 5,654 files, it reports between 70 and 1,502 candidates each. Many are about builds, quality and age, which come last in the fix order. These are candidates to test, not confirmed defects.

## Limits

- The scanner finds candidates. It reads without compiling or starting anything, so it misses what a framework wires together at run time, by injection, reflection, proxies or generated code, and defects that need knowledge of the design. The agent's own reading and your reviewers are still needed.
- Kotlin, Groovy and Scala files are listed as not read. Kotlin goes to its own [skill](../kotlin-security-defect-testing). Scripts inside SCADA and gateway products are Python (Jython); use the [Python skill](../python-security-defect-testing) for them.
- Proofs run on this machine, not on the gateway or server. Another Java version, vendor or operating system can behave differently.
- Proofs were tested on Linux with OpenJDK 8, 11, 17, 21 and 25. The checks for Ignition, Niagara, OSGi, Android, Java ME, Java Card and real-time Java were written from public documents, and tested on made-up samples and public example projects only. `GAPS.md` says how to close each of these.
- Safety and access checks go by names. They do not show that a safety function is right, and nothing here shows compliance with CERT Java or OWASP ASVS.
- Pull requests open on GitHub only, tested against a stand-in. For other hosts, or no repository, it writes a patch and a decision form.
- A clean result means nothing was found by these methods. It does not mean the code is free of defects.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The tools |
| [`references`](./references) | Language surface, checks, support dates and standards |
| [`variants`](./variants) | Versions for language, multimodal and machine learning models |
| [`assets`](./assets) | Templates to copy |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your services |
