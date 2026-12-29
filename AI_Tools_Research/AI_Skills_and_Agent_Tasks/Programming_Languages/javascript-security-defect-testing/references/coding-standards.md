# Checks and the rules of common JavaScript analyzers

There is no SEI CERT standard for JavaScript. Most teams use ESLint and its plug-ins, so this page names the nearest rule there. Use it to switch on the same rule in your own build, so the mistake does not come back.

It is **not** a compliance matrix. A check finds some cases of a topic, not every breach of the rule.

| Prefix | Where the rule comes from |
|---|---|
| none | ESLint itself |
| `ts/` | typescript-eslint |
| `n/` | eslint-plugin-n |
| `import/`, `promise/` | eslint-plugin-import, eslint-plugin-promise |
| `react/`, `react-hooks/` | eslint-plugin-react, eslint-plugin-react-hooks |
| `security/`, `no-unsanitized/` | eslint-plugin-security, eslint-plugin-no-unsanitized |

| Check | Defect | Nearest rule |
|---|---|---|
| JS-NUL-03 | Checked for null or undefined, and also used without a check on the same path | `no-unsafe-optional-chaining` |
| JS-NUL-05 | &#124;&#124; gives the default also for 0, false and empty text | `ts/prefer-nullish-coalescing` |
| JS-NUL-06 | Optional chain that ends too early: (a?.b).c or a?.b + 1 | `no-unsafe-optional-chaining` |
| JS-NUL-08 | Function returns a value on some paths and nothing on others | `consistent-return` |
| JS-NUL-09 | Arrow function with braces and no return; the caller gets undefined | `array-callback-return` |
| JS-NUL-10 | Variable used before it gets its value | `no-use-before-define` |
| JS-NUM-01 | Whole number above 2^53 loses its last digits (IDs, counters, serial numbers) | `no-loss-of-precision` |
| JS-NUM-04 | Comparison with NaN, which is always false | `use-isnan` |
| JS-NUM-06 | parseInt passed to map, or without the number system | `radix` |
| JS-NUM-09 | Bit operation cuts a number to 32 bits with a sign | `no-bitwise` |
| JS-NUM-10 | Number with a leading 0 read as octal, or octal text | `no-octal` |
| JS-NUM-12 | Loop counter is a decimal number | `for-direction` |
| JS-TXT-01 | Pattern that takes extremely long on some text (nested repetition), used on text from outside | `security/detect-unsafe-regex` |
| JS-TXT-02 | Pattern built from outside text | `security/detect-non-literal-regexp` |
| JS-TXT-12 | escape, unescape or a double encoding | `no-restricted-globals` |
| JS-EQL-01 | == or != with a value of another kind: '' == 0 is true | `eqeqeq` |
| JS-EQL-03 | Condition is a value with a fixed answer: [] and {} are always true | `no-constant-condition` |
| JS-EQL-04 | typeof compared with a name that does not exist | `valid-typeof` |
| JS-EQL-06 | ! binds before in and instanceof: !a in b | `no-unsafe-negation` |
| JS-EQL-08 | Compared with itself, or both sides the same | `no-self-compare` |
| JS-ARR-01 | sort() without a function sorts numbers as text: 10 before 9 | `ts/require-array-sort-compare` |
| JS-ARR-04 | for...in over an array: keys are text, and added ones come along | `guard-for-in` |
| JS-ARR-10 | map or forEach with an async function; nobody waits for it | `no-await-in-loop` |
| JS-ARR-11 | new Array(n) or Array(x) with one number makes empty places | `no-array-constructor` |
| JS-ARR-12 | delete on an array leaves a hole; length does not change | `no-array-delete` |
| JS-OBJ-02 | in or obj[key] also finds inherited names such as constructor and toString | `no-prototype-builtins` |
| JS-OBJ-04 | this is lost when a method is passed on by name | `ts/unbound-method` |
| JS-OBJ-06 | Built-in prototype changed (Array.prototype, String.prototype) | `no-extend-native` |
| JS-OBJ-07 | Same key twice in an object; the last one wins | `no-dupe-keys` |
| JS-CLS-01 | Name used without a declaration becomes global | `no-undef` |
| JS-CLS-02 | var in a loop is one variable for all rounds; a later callback sees the last value | `no-loop-func` |
| JS-CLS-04 | Two modules load each other; one of them gets an empty object | `import/no-cycle` |
| JS-CLS-06 | this used before super(), or super() missing | `no-this-before-super` |
| JS-CLS-07 | Class name called without new, or a function with this called alone | `new-cap` |
| JS-CLS-08 | Name of a parameter, import or built-in used again for something else | `no-shadow` |
| JS-CLS-09 | const, function, import or class gets a new value | `no-const-assign` |
| JS-CLS-10 | arguments object used in an arrow function or changed | `prefer-rest-params` |
| JS-CLS-11 | Default export and named export mixed up, or a name that the module does not have | `import/named` |
| JS-BIN-01 | Memory not cleared: Buffer.allocUnsafe or new Buffer(number), sent or stored before it is filled | `n/no-deprecated-api` |
| JS-PRM-01 | Promise without await, catch or return; its error ends the program or is lost | `ts/no-floating-promises` |
| JS-PRM-02 | async result used as a value: a promise is always true | `ts/no-misused-promises` |
| JS-PRM-03 | async function given to something that ignores its promise (event, timer, Express 4 route) | `ts/no-misused-promises` |
| JS-PRM-04 | Shared value read, then await, then written; another run comes in between | `require-atomic-updates` |
| JS-PRM-06 | return await missing in try, so catch and finally do not see the error | `no-return-await` |
| JS-PRM-08 | async function inside new Promise; errors in it are lost | `no-async-promise-executor` |
| JS-PRM-09 | Error swallowed by an empty catch or .catch(() => {}) | `no-empty` |
| JS-PRM-12 | then() without return; the chain goes on before the work is done | `promise/always-return` |
| JS-PRM-13 | Callback and promise mixed: called twice, or both error and result | `n/no-callback-literal` |
| JS-PRM-14 | Callback error (err) not looked at | `n/handle-callback-err` |
| JS-PRM-16 | Goes on after next(err), callback(err), res.send or reject, because return is missing | `n/callback-return` |
| JS-EVT-08 | Work that must be finished before exit cut off by process.exit | `n/no-process-exit` |
| JS-ERR-03 | Something other than an Error thrown or rejected; no stack | `no-throw-literal` |
| JS-ERR-04 | return, throw or break in finally hides the error | `no-unsafe-finally` |
| JS-ERR-07 | Original error lost when a new one is thrown | `preserve-caught-error` |
| JS-RES-02 | Synchronous function in a request or message handler stops everything else (readFileSync, pbkdf2Sync, execSync) | `n/no-sync` |
| JS-TSC-01 | Outside data given a type with as or &lt;T>, and nothing checks it | `ts/no-unsafe-type-assertion` |
| JS-TSC-02 | any or ts-ignore switches the type check off at a border | `ts/no-explicit-any` |
| JS-TSC-03 | ! says "never missing" about a value that can be missing | `ts/no-non-null-assertion` |
| JS-TSC-06 | switch over a fixed list of values misses one, and there is no default | `ts/switch-exhaustiveness-check` |
| JS-COD-01 | Outside text run as code: eval, new Function, setTimeout with text | `no-eval` |
| JS-COD-04 | require or import of a name from outside | `security/detect-non-literal-require` |
| JS-CMD-01 | Outside text in a command for a shell (exec, execSync, shell: true) | `security/detect-child-process` |
| JS-PRO-01 | Key from outside used to write into an object, also through __proto__ | `security/detect-object-injection` |
| JS-FIL-01 | Path from outside, so ../ leaves the folder | `security/detect-non-literal-fs-filename` |
| JS-FIL-06 | File checked first (exists, stat) and used after that | `n/prefer-promises/fs` |
| JS-DOM-01 | Outside text put into the page as HTML (innerHTML, outerHTML, insertAdjacentHTML, document.write, jQuery html) | `no-unsanitized/property` |
| JS-DOM-03 | dangerouslySetInnerHTML, v-html, bypassSecurityTrust, {@html} with data from outside | `react/no-danger` |
| JS-DOM-04 | Address from outside used as href, src or location (javascript:) | `no-script-url` |
| JS-BRW-04 | New window can change this page (target=_blank with opener) | `react/jsx-no-target-blank` |
| JS-ACC-12 | Secret compared with === | `security/detect-possible-timing-attacks` |
| JS-FRM-07 | React effect without a cleanup, or with a missing dependency; old values and double work | `react-hooks/exhaustive-deps` |
| JS-FRM-08 | State changed in place (React, Redux, Vue readonly); the page does not follow | `react/no-direct-mutation-state` |
| JS-CRY-05 | createCipher without IV, or CryptoJS with a password text | `n/no-deprecated-api` |
| JS-LOG-03 | debugger, test address or back door left in | `no-debugger` |
| JS-LOG-05 | console.log in the product as the only log | `no-console` |
| JS-PKG-12 | Package used and not listed, or listed under devDependencies | `n/no-extraneous-require` |
| JS-OLD-02 | Function of Node.js that is deprecated or gone | `n/no-deprecated-api` |
| JS-OLD-05 | Old language part: with, arguments.callee, __defineGetter__, String.prototype.substr, HTML functions of text | `no-with` |
| JS-QLT-01 | Function too complex to test completely | `complexity` |
| JS-QLT-02 | File or function very long | `max-lines-per-function` |
| JS-QLT-03 | Code that never runs | `no-unreachable` |
| JS-QLT-04 | Variable, import or parameter never used | `no-unused-vars` |
| JS-QLT-05 | = where === is meant | `no-cond-assign` |
| JS-QLT-06 | switch case runs on into the next one | `no-fallthrough` |
| JS-QLT-07 | Line break after return, or a stray semicolon after if or for | `no-unreachable` |
| JS-QLT-08 | Two branches or conditions are the same | `no-dupe-else-if` |
| JS-QLT-09 | Loop that never ends | `no-unmodified-loop-condition` |
| JS-QLT-10 | Statement that does nothing: a comparison or a name alone | `no-unused-expressions` |
| JS-QLT-13 | Note in the code says something is missing or wrong (TODO, FIXME, HACK) about safety, security or errors | `no-warning-comments` |

89 of 428 checks have a close match. The others are about data from outside, plants, protocols, frameworks, packages, start options or age, where these rules say little or nothing: JS-NUL-01, JS-NUL-02, JS-NUL-04, JS-NUL-07, JS-NUM-02, JS-NUM-03, JS-NUM-05, JS-NUM-07, JS-NUM-08, JS-NUM-11, JS-NUM-13, JS-NUM-14, JS-NUM-15, JS-NUM-16, JS-NUM-17, JS-NUM-18, JS-TIM-01, JS-TIM-02, JS-TIM-03, JS-TIM-04, JS-TIM-05, JS-TIM-06, JS-TIM-07, JS-TIM-08, JS-TXT-03, JS-TXT-04, JS-TXT-05, JS-TXT-06, JS-TXT-07, JS-TXT-08, JS-TXT-09, JS-TXT-10, JS-TXT-11, JS-TXT-13, JS-TXT-14, JS-TXT-15, JS-EQL-02, JS-EQL-05, JS-EQL-07, JS-EQL-09, JS-EQL-10, JS-ARR-02, JS-ARR-03, JS-ARR-05, JS-ARR-06, JS-ARR-07, JS-ARR-08, JS-ARR-09, JS-ARR-13, JS-OBJ-01, JS-OBJ-03, JS-OBJ-05, JS-OBJ-08, JS-OBJ-09, JS-OBJ-10, JS-OBJ-11, JS-CLS-03, JS-CLS-05, JS-BIN-02, JS-BIN-03, JS-BIN-04, JS-BIN-05, JS-BIN-06, JS-BIN-07, JS-BIN-08, JS-PRM-05, JS-PRM-07, JS-PRM-10, JS-PRM-11, JS-PRM-15, JS-EVT-01, JS-EVT-02, JS-EVT-03, JS-EVT-04, JS-EVT-05, JS-EVT-06, JS-EVT-07, JS-EVT-09, JS-EVT-10, JS-ERR-01, JS-ERR-02, JS-ERR-05, JS-ERR-06, JS-ERR-08, JS-ERR-09, JS-RES-01, JS-RES-03, JS-RES-04, JS-RES-05, JS-RES-06, JS-RES-07, JS-RES-08, JS-RES-09, JS-TSC-04, JS-TSC-05, JS-TSC-07, JS-TSC-08, JS-TSC-09, JS-TSC-10, JS-COD-02, JS-COD-03, JS-COD-05, JS-COD-06, JS-COD-07, JS-COD-08, JS-CMD-02, JS-CMD-03, JS-CMD-04, JS-CMD-05, JS-CMD-06, JS-CMD-07, JS-PRO-02, JS-PRO-03, JS-PRO-04, JS-PRO-05, JS-SQL-01, JS-SQL-02, JS-SQL-03, JS-SQL-04, JS-SQL-05, JS-SQL-06, JS-SQL-07, JS-SQL-08, JS-FIL-02, JS-FIL-03, JS-FIL-04, JS-FIL-05, JS-FIL-07, JS-FIL-08, JS-FIL-09, JS-FIL-10, JS-FIL-11, JS-NET-01, JS-NET-02, JS-NET-03, JS-NET-04, JS-NET-05, JS-NET-06, JS-NET-07, JS-NET-08, JS-NET-09, JS-NET-10, JS-NET-11, JS-PAR-01, JS-PAR-02, JS-PAR-03, JS-PAR-04, JS-PAR-05, JS-PAR-06, JS-PAR-07, JS-INJ-01, JS-INJ-02, JS-INJ-03, JS-INJ-04, JS-INJ-05, JS-INJ-06, JS-INJ-07, JS-INJ-08, JS-INJ-09, JS-DOM-02, JS-DOM-05, JS-DOM-06, JS-DOM-07, JS-DOM-08, JS-DOM-09, JS-DOM-10, JS-BRW-01, JS-BRW-02, JS-BRW-03, JS-BRW-05, JS-BRW-06, JS-BRW-07, JS-BRW-08, JS-BRW-09, JS-BRW-10, JS-BRW-11, JS-ACC-01, JS-ACC-02, JS-ACC-03, JS-ACC-04, JS-ACC-05, JS-ACC-06, JS-ACC-07, JS-ACC-08, JS-ACC-09, JS-ACC-10, JS-ACC-11, JS-ACC-13, JS-ACC-14, JS-ACC-15, JS-FRM-01, JS-FRM-02, JS-FRM-03, JS-FRM-04, JS-FRM-05, JS-FRM-06, JS-FRM-09, JS-FRM-10, JS-FRM-11, JS-TLS-01, JS-TLS-02, JS-TLS-03, JS-TLS-04, JS-TLS-05, JS-CRY-01, JS-CRY-02, JS-CRY-03, JS-CRY-04, JS-CRY-06, JS-CRY-07, JS-CRY-08, JS-CRY-09, JS-SEC-01, JS-SEC-02, JS-SEC-03, JS-SEC-04, JS-LOG-01, JS-LOG-02, JS-LOG-04, JS-RED-01, JS-RED-02, JS-RED-03, JS-RED-04, JS-RED-05, JS-RED-06, JS-RED-07, JS-RED-08, JS-RED-09, JS-RED-10, JS-RED-11, JS-RED-12, JS-RED-13, JS-RED-14, JS-HMI-01, JS-HMI-02, JS-HMI-03, JS-HMI-04, JS-HMI-05, JS-HMI-06, JS-HMI-07, JS-HMI-08, JS-HMI-09, JS-HMI-10, JS-HMI-11, JS-HMI-12, JS-HMI-13, JS-PRT-01, JS-PRT-02, JS-PRT-03, JS-PRT-04, JS-PRT-05, JS-PRT-06, JS-PRT-07, JS-PRT-08, JS-PRT-09, JS-PRT-10, JS-PRT-11, JS-PRT-12, JS-SAF-01, JS-SAF-02, JS-SAF-03, JS-SAF-04, JS-SAF-05, JS-SAF-06, JS-SAF-07, JS-SAF-08, JS-SAF-09, JS-SAF-10, JS-EMB-01, JS-EMB-02, JS-EMB-03, JS-EMB-04, JS-EMB-05, JS-EMB-06, JS-ELE-01, JS-ELE-02, JS-ELE-03, JS-ELE-04, JS-ELE-05, JS-ELE-06, JS-ELE-07, JS-ELE-08, JS-EXT-01, JS-EXT-02, JS-EXT-03, JS-EXT-04, JS-MOB-01, JS-MOB-02, JS-MOB-03, JS-MOB-04, JS-MCP-01, JS-MCP-02, JS-MCP-03, JS-MCP-04, JS-MCP-05, JS-MCP-06, JS-CLD-01, JS-CLD-02, JS-CLD-03, JS-CLD-04, JS-CLD-05, JS-CLD-06, JS-NAT-01, JS-NAT-02, JS-NAT-03, JS-NAT-04, JS-PKG-01, JS-PKG-02, JS-PKG-03, JS-PKG-04, JS-PKG-05, JS-PKG-06, JS-PKG-07, JS-PKG-08, JS-PKG-09, JS-PKG-10, JS-PKG-11, JS-BLD-01, JS-BLD-02, JS-BLD-03, JS-BLD-04, JS-BLD-05, JS-BLD-06, JS-BLD-07, JS-RUN-01, JS-RUN-02, JS-RUN-03, JS-RUN-04, JS-RUN-05, JS-OLD-01, JS-OLD-03, JS-OLD-04, JS-OLD-06, JS-OLD-07, JS-OLD-08, JS-OLD-09, JS-QLT-11, JS-QLT-12, JS-ANA-01.

This page is built from `scripts/rules.py`. Change it there, then run `python3 scripts/rules.py --write`.
