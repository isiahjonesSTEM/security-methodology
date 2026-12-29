# JavaScript, TypeScript and Node.js security defect testing

Finds, proves and fixes defects in JavaScript and TypeScript code. Web HMI pages, Node-RED flows, IoT gateways, servers, Electron operator screens, phone apps and the tool servers of AI agents run on it. JavaScript seldom stops at a mistake, so its defects look different: a missing value that becomes text on a screen, a promise that nobody waits for, one slow step that stops every alarm, a name from outside that changes every object, or text that becomes a command or a page.

It tests your code wherever it lives: a folder, an archive, a bundle, a flow, a repository on any host, or code pasted into a chat. Proofs run on a private copy without a network. Tests on a real gateway, panel, device, phone or interface go to [`dynamic-testing`](../../Verification_and_Validation/dynamic-testing), in an approved place and under an order that people sign.

## What it covers

- Every keyword and language feature from the first JavaScript to ES2026, TypeScript 0.8 to 7, 143 built-in objects, every module of Node.js from 0.12 to 26 with 1,668 names, and more than 1,000 interfaces of the browser, each group with its risks and what to test. A self-check compares the list with the Node.js on your machine.
- **Behavior:** missing values, numbers, time and zones, text, comparison and automatic conversion, arrays, objects, classes, modules, binary data, promises and order, events and streams, errors, memory, and a program that is blocked by one step.
- **Input:** web requests, WebSocket, messages, network, serial and bus, files, uploads, archives, JSON, XML, YAML, commands, code and templates made from text, SQL and NoSQL, prototype pollution, slow patterns, and requests the server is made to send.
- **Pages:** script injection, addresses, messages between windows, storage, cookies, content policy, service workers, React, Vue, Angular, Svelte and jQuery.
- **Access and secrets:** logins, sessions, tokens, rights, other people's rows, TLS, cryptography, and passwords in code, bundles, settings, flows and logs.
- **Plant code:** Node-RED flows and settings, WinCC Unified scripts and custom web controls, FUXA and other web HMI pages, Modbus, OPC UA, S7, EtherNet/IP, BACnet, MQTT and serial libraries, word order, sign, answers, quality and age.
- **Safety:** outputs that stay on after an error, a closed page or a lost connection, old and bad values, limits, units, watchdogs, operator confirmation, bypasses, writes to a safety system, and commands without a record of who and why.
- **Where it runs:** Node.js, Deno, Bun, browsers, Electron, browser extensions, phone apps, cloud functions, tool servers of AI agents (MCP), and small engines such as Espruino, Duktape and JerryScript. Native modules and WebAssembly go to the C and C++ skills.
- **Packages and builds:** npm, Yarn, pnpm, Bun and Deno, lock files, install scripts, look-alike and private names, bundlers, source maps, containers, build servers and start options.
- **Legacy backlog:** old versions of Node.js, Internet Explorer, JScript, AngularJS, old jQuery, retired packages, and libraries with their versions and known vulnerabilities, also those that somebody copied into the project.
- **428 checks made automatically,** with the closest rules of ESLint and its plugins. Errors of the TypeScript compiler come on top, and results of other analyzers can be read in.

## What you get

- Each finding with its own proof and exact fix. Proofs are small programs that run on the version of Node.js you choose, so that a wrong value, a lost error, a loop without end and a skipped line are seen and your code stays as it is.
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

They need Python 3.9 or later. Proofs also need Node.js, and testing fixes needs git.

## Measured results, version 1.0.0

**SecBench.js**, a public list of known weaknesses in packages of npm that was not written for this skill. The packages were read and never run:

| Kind of weakness | Packages | Found | Named file |
|---|---|---|---|
| Prototype pollution | 190 | 154 (81%) | 117 |
| Files outside their folder | 167 | 151 (90%) | 148 |
| Commands made from text | 96 | 85 (89%) | 84 |
| Slow patterns | 97 | 70 (72%) | 49 |
| Code made from text | 39 | 28 (72%) | 20 |
| All | 589 | 488 (83%) | 418 |

The last column counts the packages where the finding is in the file that the list names. For 260 of them the list also names a version with a fix. The same kind of weakness is still reported in 110 of those. Of 24 that were read by hand, about half still had an unsafe place, such as a second command or an incomplete filter. The others were false alarms.

The checks were improved while looking at these results, so expect lower numbers on your code. The list has nothing about promises, errors, plants, protocols or pages, so it says nothing about those checks. Measure it yourself with `evals/measure.py`.

**Its own samples:** all 468 planted defects found and none of the correct look-alikes reported. These were written together with the checks, so they show that the checks work, not how much they find.

**Real projects:** in 12 public projects, among them protocol libraries, a flow editor, a web HMI, IoT platforms, an operator program and a tool server, with 10,887 files, it reports between 19 and 1,724 candidates each. Many are about packages, builds, quality and age, which come last in the fix order. These are candidates to test, not confirmed defects.

## Limits

- The scanner finds candidates. It reads without installing or starting anything, so it misses what a framework or package decides at run time, by names in text, decorators, plugins or generated code, and defects that need knowledge of the design. The agent's own reading and your reviewers are still needed.
- Bundles and minified files are searched for libraries, secrets and dangerous calls only. Ask for the source.
- Proofs run on this machine, not on the gateway, panel or phone, and the page in a proof is not a browser. Another version, engine or operating system can behave differently.
- Proofs were tested on Linux with 13 versions of Node.js from 0.12 to 26. The checks for web HMI products, Node-RED, Electron, extensions, phone apps, cloud functions, tool servers and small engines were written from public documents, and tested on made-up samples and public projects only. `GAPS.md` says how to close each of these.
- Safety and access checks go by names. They do not show that a safety function is right, and nothing here shows compliance with a coding standard or OWASP ASVS.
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
