# Samples

Small files used to measure `scan.py`. **They contain deliberate defects. Never install, run or copy them.** The passwords and keys are invented.

| File | Contents |
|---|---|
| `values.js`, `texts.js`, `lists.js`, `bytes.js` | Missing values, numbers, time and comparison; text and patterns; arrays, objects and maps; binary data |
| `modules.js`, `partner.js`, `types.ts` | Functions, classes and modules, with a second file that belongs to them; TypeScript |
| `waiting.js`, `events.js`, `start.js`, `quality.js` | Promises and order; events, timers, streams and errors; programs that end or are blocked; quality |
| `web.js`, `files.js`, `data.js`, `calls.js` | Commands, code from text and requests; files, archives and uploads; databases, parsers and prototype pollution; network |
| `access.js`, `logins.js`, `secrets.js` | Sessions, tokens and rights; passwords and logins; cryptography, TLS, secrets and logs |
| `plant.js`, `screen.js`, `gateway.js`, `native.js` | Protocols and control; web HMI and SCADA pages; gateways; native modules and WebAssembly |
| [`clean`](./clean) | Correct code that looks similar and must not be reported |
| [`page`](./page) | Pages, templates, React, Vue, Angular and server actions |
| [`open_server`](./open_server) | A web server without its protections |
| [`node_red`](./node_red) | Settings and flows of Node-RED |
| [`device`](./device), [`electron`](./electron), [`extension`](./extension), [`phone`](./phone), [`mcp`](./mcp), [`cloud`](./cloud) | A script on a small device, an operator program, a browser extension, an app, a tool server for AI agents, and cloud functions |
| [`old`](./old) | JScript, old pages and old TypeScript |
| [`project`](./project) | Packages, builds, settings, a container, a service and a build server |

Each defect line is labeled `EXPECT` with the check that must find it, or `EXPECT-NEXT` on the line before. Where a file cannot have comments, `expected.json` lists the lines. To add a check, add at least one defect and one correct look-alike.
