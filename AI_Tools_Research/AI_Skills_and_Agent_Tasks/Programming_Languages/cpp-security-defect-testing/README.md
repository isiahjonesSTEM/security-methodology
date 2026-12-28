# C++ security defect testing

Finds, proves and fixes defects in C++ code. Most HMI and SCADA programs, OPC servers, engineering tools, soft controllers, protection relays, robots and AI runtimes are written in it, and much of that code is 20 years old. This skill covers the whole language, its old forms, its class libraries, and what compilers and build settings do with it.

It tests your code wherever it lives: a folder, an archive, a firmware or plant project, a repository on any host, or code pasted into a chat. Proofs run on a private copy. Tests on a real device, application or interface go to [`dynamic-testing`](../../Verification_and_Validation/dynamic-testing), in an approved place and under an order that people sign.

## What it covers

- Every keyword and every standard library header from C++98 to C++23, the C++26 draft, and the C and POSIX headers: 4,034 names in 211 headers, each group with its risks and what to test. A self-check compares the list with the headers on your machine.
- **Objects:** ownership, lifetime, references and views, lambdas, coroutines, containers and iterators, copying, moving, inheritance, casts, unions and optional values.
- **Behavior:** exceptions, templates, undefined behavior, order of setup, numbers, sizes, time and units, threads, locks and atomics.
- **Input:** files, streams, network, serial, messages, parsers, stored objects, commands and databases, with TLS, cryptography and secrets.
- **Safety:** outputs that stay on after an exception, sensor values without limits, NaN, stale values and quality, unit mix-ups, control periods, watchdogs and bypasses.
- **Platforms:** Windows with COM, DCOM, OPC Classic, ATL, MFC, ActiveX and C++/CLI; macOS and iOS; Qt; Boost, POCO, ROS 2 and other class libraries; drivers; GPUs and AI runtimes.
- **Devices:** embedded and RTOS firmware, twelve embedded compiler families, and C++ in controllers such as PLCnext, TwinCAT and ctrlX.
- **Between parts:** the C++ under Python, Java, .NET, Node.js and others, plug-ins, and parts built with different compilers, standards or settings.
- **Build:** protections, checks of the standard library, control flow protection, packages, and compiled ELF, Windows and macOS files.
- **Legacy backlog:** C++ from before the first standard to today, Visual C++ 6, Borland and other old compilers, old class libraries, removed features, unsupported systems, and 59 commonly used libraries with their versions and known vulnerabilities.
- **Access and quality:** commands and passwords without a check or limit, size and complexity, dead code, circular headers and untested functions, with the closest CERT C++ rules and C++ Core Guidelines.
- **481 checks made automatically:** 385 for C++, and 96 carried in from the C skill. The g++ and clang++ analyzers and clang-tidy come on top when the code compiles, and results of other analyzers, sanitizers and Valgrind can be read in.

## What you get

- Each finding with its own proof and exact fix. Proofs are small programs run with address, thread, memory and undefined behavior sanitizers and with the checks of the standard library.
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

They need Python 3.9 or later. Proofs also need g++ or clang++, and testing fixes needs git.

## Measured results, version 1.0.0

**NIST Juliet 1.3**, an independent test suite that was not written for this skill. All 24,203 C++ cases of 40 weakness types, read without compiling:

| Form of the case | Cases | Defect found | Corrected code also reported |
|---|---|---|---|
| Straight code | 411 | 90% | 2% |
| Inside conditions and loops | 6,647 | 90% | 2% |
| Spread over functions, classes and files | 17,145 | 51% | 8% |
| All | 24,203 | 62% | 6% |

Results vary by weakness. Found are 81% of the memory released in the wrong way, 76% of the use after free, 85% of the paths from outside, 60% of the double frees, 58% of the injected commands, 55% of the reads and writes outside a buffer, 31% of the integer overflows and 36% of the leaks. The checks were improved while looking at these results, so expect lower numbers on your code. Run it yourself with `evals/measure_juliet.py`. Juliet has little about exceptions, coroutines, threads, class design or COM, so it says nothing about those checks.

**Its own samples:** all 598 planted defects found and none of the correct look-alikes reported. These were written together with the checks, so they show that the checks work, not how much they find.

**Real projects:** in six public C++ projects, among them protocol libraries, a database and a parser, it reports between 77 and 463 candidates each. Many are about builds, quality and tests, which come last in the fix order. These are candidates to test, not confirmed defects.

## Limits

- The scanner finds candidates. It reads without compiling, so it misses what goes through templates of your own, containers of pointers, numbers kept in members and complex macros, and defects that need knowledge of the design. The agent's own reading and your reviewers are still needed.
- C files are listed as not read. Use the [C skill](../c-security-defect-testing) for them, and join both results.
- Proofs run on this machine, not on the target. A different processor, compiler, standard library or operating system can behave differently.
- Proofs were tested with g++ and clang++ on Linux. The checks for Windows, COM, macOS, Qt, controllers, robots, GPUs, kernels, and embedded or old compilers were written from documentation and tested on made-up samples only. `GAPS.md` says how to close each of these.
- C++26 is a draft and can still change.
- Safety and access checks go by names. They do not show that a safety function is right, and nothing here shows compliance with MISRA C++ or CERT C++.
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
