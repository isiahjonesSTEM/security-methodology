# C security defect testing

Finds, proves and fixes defects in C code. C sits under most other languages, operating systems, protocol stacks, controllers and devices, so this skill covers the whole language, its old forms, and what the compiler does with it.

It tests your code wherever it lives: a folder, an archive, a firmware project, a repository on any host, or code pasted into a chat. Proofs run on a private copy. Tests on a real device, application or interface go to [`dynamic-testing`](../../Verification_and_Validation/dynamic-testing), in an approved place and under an order that people sign.

## What it covers

- Every C keyword, every ISO C header from C89 to C23 and the POSIX headers: 1,925 functions, each group with its risks and what to test. A self-check compares the list with the headers on your machine.
- Every dialect, from K&R definitions to C23, and every `#if` branch, with a note of what is never built.
- Applications, libraries, drivers, embedded and RTOS firmware, interrupts, registers and protocol handlers.
- The C under Python, Java, Rust, Go, .NET and other languages, and the protocols and control logic above it.
- The build: compiler flags, linker protections, and compiled ELF and Windows files that ship without them.
- The legacy backlog: unsupported compilers, C libraries, operating systems and build images, obsolete functions, and 33 commonly copied-in libraries, with known vulnerabilities.
- Every way in: network, serial, bus, files, command line, environment, shared memory, interrupts and device control calls.
- Exposure: secrets, sensitive files and what is already public.
- Safety: outputs without a safe state, sensor values without limits, NaN, stale values, unit mix-ups, lock order, drifting control periods, watchdogs fed in the wrong place, and bypasses.
- Access and quality: commands and passwords without a check or limit, complexity, dead code, unused results and untested functions, with the closest CERT C and MISRA C rules.
- Platforms: Windows, macOS, and the projects of twelve embedded compiler families, old versions included.
- 212 checks made automatically, and the gcc and clang analyzers on top when the code compiles.

## What you get

- Each finding with its own proof and exact fix. Proofs are small programs run with address, thread, memory and undefined behavior sanitizers.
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

They need Python 3.9 or later. Proofs also need gcc or clang, and testing fixes needs git.

## Measured results, version 1.0.0

**NIST Juliet 1.3**, an independent test suite that was not written for this skill. All 32,136 C cases of 28 weakness types, read without compiling:

| Form of the case | Cases | Defect found | Corrected code also reported |
|---|---|---|---|
| Straight code | 934 | 68% | 5% |
| Inside conditions and loops | 15,878 | 66% | 5% |
| Spread over functions, pointers and files | 15,324 | 38% | 15% |
| All | 32,136 | 53% | 10% |

Results vary by weakness. About two thirds of the stack overflows, injected commands and use after free cases are found, three quarters of the leaks, and about a third of the integer overflow, sign and divide by zero cases. The checks were improved while looking at these results, so expect lower numbers on your code. Run it yourself with `evals/measure_juliet.py`.

**Its own samples:** all 205 planted defects found and none of the correct look-alikes reported. These were written together with the checks, so they show that the checks work, not how much they find.

**Real projects:** 53 candidates in libmodbus, 323 in Mbed TLS (about 70,000 lines), 498 in lwIP, 87 in Expat 2.2.9 and 414 in zlib 1.2.11, of which 202 are old K&R definitions. Many of the others are quality findings, which come last in the fix order. These are candidates to test, not confirmed defects.

## Limits

- The scanner finds candidates. It misses values passed through structures, function pointers and complex macros, and defects that need knowledge of the design. The agent's own reading and your reviewers are still needed.
- C++ files are listed as not read. Use the [C++ skill](../cpp-security-defect-testing) for them, and join both results.
- Proofs run on this machine, not on the target. A different processor, compiler or operating system can behave differently.
- Proofs were tested with gcc on Linux. The checks for Windows, macOS and embedded compilers were written from documentation and tested on made-up samples only. `GAPS.md` says how to close each of these.
- Safety and access checks go by names. They do not show that a safety function is right.
- Protection checks were tested on real Linux files, and on made-up Windows and macOS file headers.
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
