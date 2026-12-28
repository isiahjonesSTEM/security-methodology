# Python security defect testing

Finds, proves and fixes defects in Python code. It covers the whole language, not a short list of known weaknesses.

It tests your code wherever it lives: a folder, an archive, a notebook, a repository on any host, or code pasted into a chat. Proofs run on a private copy. Tests on a real device, application or interface go to [`dynamic-testing`](../../Verification_and_Validation/dynamic-testing), in an approved place and under an order that people sign.

## What it covers

- Every public standard library module, every builtin and every syntax node, each with its risk areas and what to test. A self-check fails if your Python version has one that is missing.
- Code that runs without being called: special methods, startup files, environment variables and install scripts.
- Every installed package, who needs it, and which of its files were built from C, C++, Cython, Rust, Fortran, Go or Java.
- The legacy backlog: unsupported Python versions, Python 2 code, removed features, and packages that are vulnerable, withdrawn, abandoned or far behind.
- Every API, message handler, AI agent tool and command line input, with its login, type, range and allowed-value checks.
- Exposure: sensitive files, credentials, open cloud storage and network rules, unpinned third-party build actions, and outside services the code talks to.
- 86 defect patterns found automatically: security, functional safety, access, error handling, logic, concurrency, resources, network, interfaces, legacy, web, AI, code quality, and differences between Windows, macOS and Linux.

## What you get

- Each finding with its own proof and exact fix.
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

They need Python 3.9 or later. Testing fixes also needs git and openssl.

## Measured results, version 1.0.0

On the labeled samples in `evals`: 104 defects, 97 found, 7 missed, no false alarms. All 7 misses are known patterns kept in the samples on purpose. The samples were written for this skill, so expect lower results on real code.

## Limits

- Safety and access checks go by names. They do not show that a safety function is right.
- Tested on Linux with one Python version. `GAPS.md` says how to close this and the other gaps.
- The scanner finds candidates. Values passed through settings, other files or `**options` can be missed.
- It cannot test native code. It finds it and hands C code to [`c-security-defect-testing`](../c-security-defect-testing).
- Build languages are recognized by marks inside the file, so a stripped file can be labeled wrong.
- A clean result means nothing was found by these methods. It does not mean the code is free of defects.

- Pull requests open on GitHub only. For other hosts, or no repository, it writes a patch and a decision form.
- Archives, notebooks and local git were tested. Cloning from other hosts uses standard git and was not tested against each one.

## Gaps and test kit

[`GAPS.md`](./GAPS.md) lists what is missing or was never tried, why, and what a person adds, how and where, to close it. [`test_kit`](./test_kit) shows what works on your computer.

## Folders

| Folder | Contents |
|---|---|
| [`scripts`](./scripts) | The tools |
| [`references`](./references) | Language surface, checks and standards |
| [`variants`](./variants) | Versions for language, multimodal and machine learning models |
| [`assets`](./assets) | Templates to copy |
| [`evals`](./evals) | Tests of the skill itself |
| [`test_kit`](./test_kit) | Shows what works on your computer and with your services |
