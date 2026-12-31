# Gaps in javascript-security-defect-testing

What this skill does not do yet, or was never tried on.

**17 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [JS-GAP-01](#js-gap-01) | HMI and SCADA products | Not tested | A test installation of your HMI product, and a page you may read | `product` |
| [JS-GAP-02](#js-gap-02) | Node-RED flows at work | Partly covered | A test computer with the same version of Node-RED and its nodes | `product` |
| [JS-GAP-03](#js-gap-03) | Old versions of Node.js and other engines | Partly covered | The old version or device | `old-version` |
| [JS-GAP-04](#js-gap-04) | Windows, macOS and other processors | Not tested | A test computer with that system | `reading` |
| [JS-GAP-05](#js-gap-05) | Real browsers | Partly covered | The panel or its browser version, and a test server | `browser` |
| [JS-GAP-06](#js-gap-06) | Frameworks at work | Partly covered | A test installation with its settings | `product` |
| [JS-GAP-07](#js-gap-07) | Apps, extensions, cloud functions and tool servers | Partly covered | A test phone, computer or account that controls nothing | `product` |
| [JS-GAP-08](#js-gap-08) | Behavior on the real target | Not covered | A test gateway that controls nothing | `hardware` |
| [JS-GAP-09](#js-gap-09) | Functional safety | Partly covered | Your safety requirements and a functional safety person | `product` |
| [JS-GAP-10](#js-gap-10) | Rights of each user | Partly covered | Your list of commands and roles | None |
| [JS-GAP-11](#js-gap-11) | Interfaces under real traffic | Not covered | An isolated test environment and a person who approves it | None |
| [JS-GAP-12](#js-gap-12) | Defects the scanner misses | Partly covered | Time, and the free test set | None |
| [JS-GAP-13](#js-gap-13) | Bundles and minified code | Partly covered | The source, or the permission to look into the bundle | None |
| [JS-GAP-14](#js-gap-14) | Newer versions | Partly covered | The newer version of Node.js or TypeScript | `names` |
| [JS-GAP-15](#js-gap-15) | Coding standards and test coverage | Partly covered | Your tool and its results | None |
| [JS-GAP-16](#js-gap-16) | Other AI models | Not tested | Access to the model | `model` |
| [JS-GAP-17](#js-gap-17) | Real pull requests | Not tested | A private test repository | `github` |

## JS-GAP-01

**HMI and SCADA products.** Built, but never run in this setting.

- **What is missing:** The checks for WinCC Unified scripts and custom web controls, FUXA, Node-RED dashboards and other web HMI pages (`JS-HMI`) were written from public documents and tried on made-up samples and on public projects. No page was opened in a running HMI system.
- **Why it is not in the skill:** The products need a license, a panel or a running server, and a skill must not change a running system by itself.
- **Why it matters:** A script on an operator page can write to a controller. A missing check of quality or a second click can move equipment.
- **What to add:** Corrections for the product and version you use, and a test installation.
- **How:**
  1. Run `product` with a real page, control or script of yours. Put each wrong or missed case in `evals/samples/screen.js` or `clean/plant.js`.
  2. Correct `checks_plant.py`, and add the names your product uses for reading and writing.
  3. On a test server with no connection to equipment, open each page as a user who may only read, and call each address that writes, with `dynamic-testing`.
  4. Repeat with bad quality, an old value and a lost connection.
- **Where:** `scripts/checks_plant.py`, `evals/samples/screen.js`, `evals/samples/page`
- **Closed when:** Each function that writes was tried once with and without the right, and the scanner agrees
- **What to add to planned skills:**
  - HMI panels and operator tablets (`peripheral-testing:hmi`): Panels and tablets around the page: kiosk mode, ports, updates and the browser inside

## JS-GAP-02

**Node-RED flows at work.** Some of it is checked.

- **What is missing:** Flows, function nodes, settings and the most common nodes are read. No flow was deployed, contributed nodes are known by name only, and flows with credentials are not decrypted.
- **Why it is not in the skill:** What a node does is in its package, and a flow can only be judged with its wires, its broker and its devices.
- **Why it matters:** A flow is often written on site, without a review, and it can write to controllers.
- **What to add:** Runs of your own flows on a test computer, and samples for the nodes you use.
- **How:**
  1. Export the flows, and scan them together with `settings.js`.
  2. For each contributed node that writes, scan its package as well, and look at its support and its install scripts.
  3. Import the flow into a test Node-RED with stand-ins in place of devices. Send good, wrong, missing and repeated messages into each start node.
  4. Restart it, and look at what is sent at the start, above all from retained messages and inject nodes.
- **Where:** `scripts/project.py`, `scripts/checks_plant.py`, `evals/samples/node_red`
- **Closed when:** Each start node of one real flow was tried with wrong input and with a restart
- **What to add to planned skills:**
  - MQTT and MQTT-SN (`protocol-testing:mqtt`): The broker behind the flows: rights, retained values and last will
  - Linux (embedded and real-time versions, too) (`os-testing:linux`): How the service, its user and its folders are protected on the gateway

## JS-GAP-03

**Old versions of Node.js and other engines.** Some of it is checked.

- **What is missing:** Proofs were run on Node.js 0.12, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24 and 26. Older ones, io.js, Deno, Bun, Internet Explorer, JScript of Windows, and small engines such as JerryScript, Duktape, Espruino, Moddable, QuickJS and mJS are checked by reading only.
- **Why it is not in the skill:** They need old systems, devices or other programs, and most get no security fixes.
- **Why it matters:** Panels, gateways and meters still run them. Memory, language level, TLS and time differ there.
- **What to add:** A computer or device with the engine you still use, and its answers.
- **How:**
  1. Find the exact version in `surface.json`, the start command, the container and the device.
  2. Give more versions of Node.js to the prover with the variable `NODES`, or with `--node`.
  3. For another engine, repeat `normalUse` and `control` by hand. If they differ, trust the engine of the product and write both down.
  4. Put a product that cannot be moved to a supported version on the POA&M, with what limits the risk.
- **Where:** `scripts/prove.py`, `scripts/legacy.py`, `evals/samples/old`, `evals/samples/device`
- **Closed when:** One confirmed finding gives the same result on the old engine and here

## JS-GAP-04

**Windows, macOS and other processors.** Built, but never run in this setting.

- **What is missing:** Everything was run on Linux only.
- **Why it is not in the skill:** No other system was available.
- **Why it matters:** Paths, file locks, the shell, signals and rights of files differ, and many HMI clients and Electron programs run on Windows. The second lock against the network works on Linux only. On other systems the lock inside Node.js is the only one.
- **What to add:** Results of the kit on your systems, and corrections.
- **How:**
  1. Install Python, git and Node.js, then run the kit.
  2. Write each failed step into a sample or a correction in `prove.py` or `runner/step.js`.
  3. Repeat proofs about files, paths, commands and native modules on the system the product runs on.
- **Where:** `scripts/prove.py`, `scripts/runner/step.js`
- **Closed when:** All kit steps that need no person pass on each system you support
- **What to add to planned skills:**
  - Windows (desktop, server and IoT) (`os-testing:windows`): How Windows starts, isolates and updates the programs and services that run on Node.js and Electron
  - macOS (`os-testing:macos`): The same for macOS

## JS-GAP-05

**Real browsers.** Some of it is checked.

- **What is missing:** Pages, React, Vue, Angular, service workers and extensions are read. Proofs use a very small page that is not a browser: no layout, no security policy, no cookies, no frames.
- **Why it is not in the skill:** A browser needs a display, and each panel has its own version.
- **Why it matters:** A policy of the page can stop an attack that the proof shows, and an old browser can allow one that a new browser stops.
- **What to add:** The same test in the browser of your panel.
- **How:**
  1. Open the page in the browser and version of the panel, against a test server.
  2. Repeat `normalUse`, `control` and the harmless marker of the finding.
  3. Look at the console, the network list, the cookies and the headers.
  4. For the whole page with logins and roles, use `api-application-testing` and `dynamic-testing`.
- **Where:** `scripts/runner/page.js`, `evals/samples/page`
- **Closed when:** One confirmed finding of a page gives the same result in the browser of the panel
- **What to add to planned skills:**
  - HTTP, REST and WebSocket (`protocol-testing:http`): Headers, cookies, WebSocket and caches between browser and server

## JS-GAP-06

**Frameworks at work.** Some of it is checked.

- **What is missing:** Express, Fastify, Koa, NestJS, Next.js, React, Vue, Angular, Electron and others are checked by reading. What a framework, a decorator, a plugin or middleware from a package decides at run time is not seen.
- **Why it is not in the skill:** That is decided when the program starts, from many files, defaults and versions.
- **Why it matters:** An address that looks open can be protected by a plugin, and one that looks protected can be reached by another path.
- **What to add:** The list of addresses and rights that the running program really has.
- **How:**
  1. Start the program on a test computer and print its own list of routes.
  2. Load the list into `api-application-testing`, and call each address without login and as each role.
  3. Add what the scanner got wrong as a sample in `web.js`, `open_server` or `clean/web.js`, and correct `checks_sec.py` or `checks_app.py`.
- **Where:** `scripts/checks_sec.py`, `scripts/checks_app.py`, `evals/samples/open_server`
- **Closed when:** The list of the running program and the list of `interfaces.py` agree, or each difference is explained

## JS-GAP-07

**Apps, extensions, cloud functions and tool servers.** Some of it is checked.

- **What is missing:** Electron programs, browser extensions, React Native and Cordova apps, cloud functions and tool servers of AI agents are read. None was installed, deployed or connected to a model. The Kotlin, Java, Swift and Objective-C parts of an app are not read here.
- **Why it is not in the skill:** They need a phone, a store, a cloud account or a model.
- **Why it matters:** An app or a tool server can write to a controller for somebody who is far away.
- **What to add:** Runs on your devices and accounts, and the other half of each app.
- **How:**
  1. Run `product` with a real app, extension or server.
  2. Install it on a test phone or computer. Look at its storage, its links, its updates and its traffic with `dynamic-testing`.
  3. For a tool server, load its tools into `ai-agent-testing`, and call each one on a copy.
  4. For a cloud function, send the same event twice, and one that stops in the middle, in a test account.
  5. Give the Kotlin and Java parts of a phone app, and the finished APK or AAB, to `kotlin-security-defect-testing` and `java-security-defect-testing`. Give the Swift and Objective-C parts to a person until they have a skill.
- **Where:** `scripts/checks_app.py`, `evals/samples/electron`, `evals/samples/phone`, `evals/samples/mcp`, `evals/samples/cloud`
- **Closed when:** Each way into one real app or tool server was tried once on a test device
- **What to add to planned skills:**
  - Swift (`defect-testing:swift`): The Swift part of iPhone and iPad apps
  - Android (`os-testing:android`): How Android isolates and updates the app around the page
  - iOS and iPadOS (`os-testing:ios`): The same for iPhone and iPad

## JS-GAP-08

**Behavior on the real target.** Nothing checks it yet.

- **What is missing:** Timing, memory over weeks and the load of a gateway or panel. Proofs run on a desktop computer with stand-ins for the equipment.
- **Why it is not in the skill:** A skill must not touch equipment by itself.
- **Why it matters:** One blocked second stops every alarm, timer and heartbeat of the same program.
- **What to add:** A run on your test gateway, with a person who allows it.
- **How:**
  1. Describe the target in the record: processor, memory, version of Node.js, start options.
  2. Run the proof there with the same options.
  3. For a long run, write the delay of the event loop, heap, open files, sockets and listeners as measures into `operational-test-evaluation`, with limits agreed before the test.
  4. Require a person's name for each run on equipment, and refuse anything marked production.
- **Where:** `scripts/prove.py`, `SKILL.md`
- **Closed when:** One confirmed finding gives the same result on the gateway and here

## JS-GAP-09

**Functional safety.** Some of it is checked.

- **What is missing:** The checks see outputs after an error, limits, quality, age, units, watchdogs, bypasses and writes to a safety system, mostly by name. They do not see whether the safety function itself is right, or what a safe state is for your process.
- **Why it is not in the skill:** That needs the hazard analysis, the safety requirements and the plant.
- **Why it matters:** A wrong value on a screen or a command without a limit can hurt people. A clean scan proves very little about that.
- **What to add:** The names your code uses, and a link from each output to its requirement and test.
- **How:**
  1. Add your own names of equipment, sensors, safety functions and bypasses to `checks_plant.py`.
  2. For each output, add a proof that throws in the middle, and one with a bad and an old value, and read the state.
  3. Load each safety function that this program can reach into `safety-systems-testing`, and name the program as `writer`.
  4. Send every `JS-SAF` finding to your functional safety person before a fix is approved.
- **Where:** `scripts/checks_plant.py`, `evals/samples/plant.js`
- **Closed when:** Each output of your project is named by a check or has its own test, and the safety person has seen the list

## JS-GAP-10

**Rights of each user.** Some of it is checked.

- **What is missing:** An address, message, channel or tool without any sign of a login or right is reported. Whether the right person may do the right thing is not checked.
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

## JS-GAP-11

**Interfaces under real traffic.** Nothing checks it yet.

- **What is missing:** No interface is run as a whole with wrong, late, repeated or very large input, or for a long time.
- **Why it is not in the skill:** This skill proves one function or module at a time. Running a whole interface needs its own environment, limits and approvals.
- **Why it matters:** Defects between functions, such as a session that lives on, a queue that grows or messages in the wrong order, often do not show in single proofs.
- **What to add:** A run with `dynamic-testing`, with its result on the POA&M.
- **How:**
  1. Load the list from `interfaces.py` into `dynamic-testing` as `interfaces`.
  2. Have a person choose the lab, spare, backup or maintenance window, and approve the scope.
  3. Run the intrusive cases under an order that lists the intrusive class.
  4. Record what was not run on the POA&M.
- **Where:** `scripts/interfaces.py`, `SKILL.md`
- **Closed when:** Every interface in the list was run, or is on the POA&M with a reason

## JS-GAP-12

**Defects the scanner misses.** Some of it is checked.

- **What is missing:** In a public list of 589 known weaknesses, 101 are not found: 36 of prototype pollution, 27 slow patterns, 16 file paths, 11 commands and 11 with code made from text. Values are lost in getters, in patterns kept in settings, in callbacks of packages it does not know, and in names built while the program runs. In versions with a fix, 110 of 260 are still reported. Of 24 read by hand, about half were false alarms. Defects that need knowledge of the plant are not seen either.
- **Why it is not in the skill:** JavaScript decides most things while it runs, and the reader does not run it. It does not know what a package outside its list does. Some reports would drown the others, so they are left out on purpose.
- **Why it matters:** A clean scan can hide a serious defect.
- **What to add:** Knowledge about the packages you use, and your own project's patterns.
- **How:**
  1. Measure first: `python3 evals/measure.py run FOLDER PACKAGES --out before.json`.
  2. Add what a package gives back, where its data comes from and what makes it harmless to `flow.py`.
  3. Measure again, and keep the change only if more is found without more false alarms.
  4. Always add `--analyze` for TypeScript, and `--sarif` with the analyzer you own.
  5. Compare both lists with `verify.py compare` of the `independent-verification` skill. Add what only the other one found, once confirmed, as samples.
- **Where:** `scripts/flow.py`, `scripts/patterns.py`, `evals/measure.py`
- **Closed when:** The packages of your project are in `flow.py`, and the measured results did not get worse

## JS-GAP-13

**Bundles and minified code.** Some of it is checked.

- **What is missing:** Files made by tools are recognized. Libraries inside them, their versions, secrets, source maps and dangerous calls are reported, but the code itself is not followed like your own.
- **Why it is not in the skill:** A bundle holds thousands of functions of others under names of one letter.
- **Why it matters:** The file that runs on the panel is the bundle, and it can differ from the source.
- **What to add:** The source and the build of each bundle.
- **How:**
  1. Ask for the source, the lock file and the build command, and scan those.
  2. Build again in a clean place, and compare the result with the file on the panel.
  3. If there is no source, format the bundle, scan it with the text of its license removed, and treat every finding as a candidate that needs a second look.
- **Where:** `scripts/project.py`, `scripts/scan.py`
- **Closed when:** Each bundle on a panel was built again from a known source

## JS-GAP-14

**Newer versions.** Some of it is checked.

- **What is missing:** The surface was compared with Node.js up to 26 and the type files of TypeScript 5.9. Temporal, `using` and other parts of the ES2027 draft are read, and can still change. Errors of TypeScript 7 are read from its output, which was not tried with every option.
- **Why it is not in the skill:** New versions come every year.
- **Why it matters:** A new function can bring a new way in, and a removed one can stop a product.
- **What to add:** The names of the newer version.
- **How:**
  1. Install it and run `surface.py --self-check`. It prints every name that is not listed.
  2. Add each one to the right row of the language surface, with a risk and a test for a new module.
  3. Run the proofs with `--node` and the new version.
- **Where:** `references/language-surface.md`, `scripts/jsmodel.py`
- **Closed when:** The self-check passes with the version you use

## JS-GAP-15

**Coding standards and test coverage.** Some of it is checked.

- **What is missing:** `references/coding-standards.md` names the closest rules of ESLint and its plugins. Compliance with a standard is not measured, and coverage of your tests is not read.
- **Why it is not in the skill:** Compliance needs every rule, a plan and recorded exceptions, and several rules can only be judged by people.
- **Why it matters:** Contracts can ask for a standard or a coverage limit by name.
- **What to add:** Results of your compliance tool and your coverage tool.
- **How:**
  1. Export the results of your tool as SARIF and pass them with `--sarif`. ESLint has a formatter for it.
  2. For coverage, read the report of your test tool, and enter the limit in the checks CH-06 and CH-07 of the `quality-control` skill.
- **Where:** `scripts/reports.py`, `references/coding-standards.md`
- **Closed when:** Every finding of your tool appears on the POA&M with its rule number

## JS-GAP-16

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

## JS-GAP-17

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

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit javascript-security-defect-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close javascript-security-defect-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
