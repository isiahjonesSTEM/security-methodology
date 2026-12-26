# Checks

The 86 patterns `scan.py` finds by itself. They are the fast part of the skill, not its scope: the full scope is `language-surface.md`, which covers the whole language.

"Inspection" means the line itself settles the question and no test is needed.

## TLS

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| PY-TLS-01 | Certificate validation turned off for a requests or httpx call (CWE-295) | Lab adapter that calls the function | Remove verify=False, or pass the CA file the device uses |
| PY-TLS-02 | Certificate validation turned off for a whole requests session (CWE-295) | Lab adapter; tested with and without CA variables, which can hide this one | Remove the session setting or set it to a CA file |
| PY-TLS-03 | Certificate validation turned off on an ssl context (CWE-295) | Lab adapter | Use ssl.create_default_context(cafile=...) and leave its checks on |
| PY-TLS-04 | Unverified ssl context function used (CWE-295) | Lab adapter | Use ssl.create_default_context(); never replace the process-wide default |
| PY-TLS-05 | Certificate validation turned off in a urllib3 pool (CWE-295) | Lab adapter | Remove cert_reqs, or set ca_certs |
| PY-TLS-06 | Certificate validation turned off in aiohttp (CWE-295) | Lab adapter | Remove ssl=False, or pass an ssl context with the right CA |
| PY-TLS-07 | ssl context created with a protocol that does not validate by default (CWE-295) | Lab adapter | Use PROTOCOL_TLS_CLIENT or create_default_context() |
| PY-TLS-08 | Hostname check turned off, certificate chain still validated (CWE-297) | Lab adapter; only the wrong-host case is accepted | Turn the check on; set server_hostname when connecting by address |

## Injection, unsafe loading and secrets

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| PY-CMD-01 | Operating system command built from variable text (CWE-78) | Input with a shell separator that creates a marker file | Pass a list without shell=True, and -- before values that could start with a dash |
| PY-SQL-01 | SQL statement built from variable text (CWE-89) | Input with a quote that returns or changes extra rows in a temporary database | Bound parameters; for table names, a fixed list |
| PY-DES-01 | Data loaded in a format that can run code (CWE-502) | Harmless object whose loading creates a marker file | JSON or another data-only format; safe_load for YAML; signed files if pickle must stay |
| PY-EVL-01 | Variable text run as Python code (CWE-95) | Expression that creates a marker file | ast.literal_eval for data, or a table of allowed operations |
| PY-SEC-01 | Password, key or token written in source (CWE-798) | Inspection | Replace the secret itself first, then read it from the environment or a vault. It stays in git history |
| PY-TAR-01 | Tar archive extracted without a path filter (CWE-22) | Archive with a ../ member; look for the file outside the target folder | extractall(filter="data") plus size limits |
| PY-TMP-01 | Temporary file name that another process can claim first (CWE-377) | Create the returned name first and see whether the code uses it | NamedTemporaryFile or mkstemp |
| PY-DBG-01 | Flask debug mode turned on in source (CWE-489) | Inspection | Read debug from configuration, off by default |
| PY-RND-01 | Secret value made with a predictable random generator (CWE-338) | Seed random with the same value twice and compare the results | secrets module |

## Error handling and logic

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| PY-ERR-01 | Broad exception caught and dropped without a trace (CWE-390) | Make the inner call fail; the caller sees no error and no log entry | Catch the exact exception, log it, and decide whether to stop or continue |
| PY-ERR-02 | return, break or continue in finally hides exceptions (CWE-584) | Raise inside try; the exception never reaches the caller | Move the return out of finally |
| PY-ERR-03 | assert used to check an argument; it disappears with python -O (CWE-703) | Run the function with python -O and an invalid argument | if not valid: raise ValueError |
| PY-LOG-01 | Identity comparison (is) with a literal value (CWE-595) | Inspection; compare equal values that are different objects | Use == or != |
| PY-LOG-02 | Mutable default argument changed in the function, so calls share state (CWE-665) | Call twice without the argument; the second call sees data from the first | Default to None and create the object inside |

## Concurrency and resources

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| PY-CON-01 | File checked by name, then used by name; it can change in between (CWE-367) | Swap the file between the check and the use | Open directly and handle the error; use exclusive or no-follow flags |
| PY-CON-02 | Lock acquired without with or a finally that releases it (CWE-667) | Raise between acquire and release; a second acquire with a timeout fails | with lock: |
| PY-CON-03 | Blocking call inside async code stops every other task (CWE-1322) | Run a second task beside it and measure that it stops | Async version of the call, or asyncio.to_thread |
| PY-CON-04 | Async task started and dropped; it can vanish and its errors are lost (CWE-703) | Task that raises; no one receives the error | Keep the task and await it, or use a TaskGroup |
| PY-RES-01 | File opened and never closed (CWE-775) | Count open files over many calls, or look for a ResourceWarning | with open(...) |

## Network, parsing and loading

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| PY-NET-01 | Network call without a timeout can wait forever (CWE-400) | Local server that accepts and stays silent; the call does not return | Set a timeout and handle it |
| PY-NET-02 | Socket data unpacked without checking that all of it arrived (CWE-130) | Local server that sends half the bytes; the code raises or reads wrong values | Loop until all bytes arrive, and check the length field |
| PY-NET-03 | Clear text network protocol (CWE-319) | Inspection | TLS or SSH version of the protocol, or a protected conduit where the device has none |
| PY-NET-04 | Service listens on every network interface (CWE-1327) | Inspection | Bind to the one address that needs it |
| PY-NET-05 | SSH host key accepted without checking it (CWE-322) | Inspection | Load known host keys and reject unknown ones |
| PY-NET-06 | Data exchanged with an outside service over clear text http (CWE-319) | Inspection | https, or a protected tunnel when the service has none |
| PY-XML-01 | XML parsed without limits on entity expansion (CWE-776) | Small nested-entity document; measure growth. Keep it small | defusedxml, or reject DTDs, and limit size |
| PY-IMP-01 | Module to import chosen by variable text (CWE-470) | Name of a harmless module that creates a marker file on import | Fixed table of allowed names |
| PY-NAT-01 | Native library loaded by a name or path that is not fixed (CWE-427) | Harmless library placed earlier on the search path is loaded | Fixed absolute path in a folder users cannot write to |
| PY-LCF-01 | Logging configuration accepted over a socket (CWE-94) | Inspection | Read logging configuration from a local file; if it must listen, verify each message |

## Cryptography, web and AI

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| PY-CRY-01 | Secret or signature compared with ==, which leaks timing (CWE-208) | Show that == decides the check; timing itself needs a lab measurement | hmac.compare_digest |
| PY-CRY-02 | MD5 or SHA-1 applied to a password, token or signature (CWE-328) | Show the stored value equals a plain MD5 or SHA-1 of the input | scrypt, Argon2 or PBKDF2 for passwords; HMAC-SHA-256 for signatures |
| PY-AIM-01 | Model repository allowed to run its own code when loaded (CWE-494) | Inspection | Remove trust_remote_code, or pin a reviewed revision |
| PY-WEB-01 | HTML template engine without automatic escaping (CWE-79) | Render a value with angle brackets; they are not escaped | autoescape=True or select_autoescape() |
| PY-WEB-02 | Template text built from a variable (CWE-1336) | Send 7*7 inside double curly braces and look for 49 | Fixed template files; pass the text as a value |
| PY-JWT-01 | Token accepted without checking its signature (CWE-347) | Token signed with a different key is accepted | Verify with the right key and a fixed algorithm list |

## Legacy versions and dependencies

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| PY-OLD-01 | Standard library module removed or being removed (CWE-477) | Inspection | Replacement module; plan it before the Python upgrade that removes it |
| PY-OLD-02 | Function removed or deprecated (CWE-477) | Inspection | The replacement named in the finding |
| PY-OLD-03 | Python 2 code (CWE-1104) | Inspection | Port it with tests written first, or retire it. The rest of the file has not been scanned |
| PY-OLD-04 | Python version without security support (CWE-1104) | Inspection | Move to a supported version. Test the whole project on it before anything else |
| PY-OLD-05 | Pinned dependency with known vulnerabilities (CWE-1395) | Inspection of the listed advisories; check whether the affected function is used | Lowest checked version that fixes all of them |
| PY-OLD-06 | Pinned dependency withdrawn, abandoned, far behind or not checked (CWE-1104) | Inspection | Upgrade, or replace it when it is abandoned |

Upgrade one package or one Python version per pull request. Read its release notes for changed behavior and put them under "what will behave differently".

## Interfaces

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| PY-API-01 | Endpoint that changes something with no login or permission check seen (CWE-306) | Call it on this machine without credentials and see the change | Enforce login and permission; a gateway in front may already do it, so ask |
| PY-API-02 | Outside value used without a type, range or allowed-value check (CWE-20) | Send a wrong type, an out-of-range and an oversized value | Convert, bound and reject at the edge |
| PY-API-03 | Internal error text sent to the caller (CWE-209) | Cause an error and look for internal detail in the reply | Log the detail, return a general message |
| PY-API-04 | Body or upload read without a size limit (CWE-770) | Send a body over the intended limit and see it accepted | Set the framework's size limit |

## Functional safety and control behavior

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| PY-SAF-01 | Error while an output is driven is caught, and nothing brings the output to a safe state (CWE-636) | Raise the error with a stand-in for the output, and read the output afterward | Set the safe value in the handler, record the fault, and raise it again |
| PY-SAF-02 | Sensor value drives an output without a plausibility check (CWE-1284) | Feed the lowest, highest and a stuck value to a stand-in output | Compare with the physical range and the last value, and go to a safe state when it does not fit |
| PY-SAF-03 | Number from outside compared without a check for NaN or infinity (CWE-754) | Pass "nan" and "inf"; every comparison with NaN is false | math.isfinite() first, and treat a bad number as a fault |
| PY-SAF-04 | Age or quality of a value is stored but never checked in this file (CWE-672) | Stop updating the value and see whether it is still used | Refuse values that are too old or marked bad |
| PY-SAF-05 | Values in different units are mixed without a conversion (CWE-682) | Compute one known case by hand and compare | Convert once at the input, and keep the unit in every name |
| PY-SAF-06 | Two locks are taken in opposite order, so two threads can stop each other (CWE-833) | Run both paths in two threads with a time limit | One fixed order for all locks |
| PY-SAF-07 | Control loop waits a fixed time after its work, so its period drifts (CWE-691) | Measure the period with slow work in the loop | Wait until a fixed next time from time.monotonic(), and report a missed one |
| PY-SAF-08 | Safety function, interlock or alarm can be bypassed in code (CWE-693) | Inspection. Read who can set it, how long it lasts and who is told | A permission, a time limit, an alarm while active, and a record |
| PY-SAF-09 | Wall clock used to measure a time limit; it can jump (CWE-672) | Replace time.time with a clock that jumps back and forward | time.monotonic() |

## Access to functions

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| PY-ACC-01 | Received data changes a device or its state with no sign of a login or permission check (CWE-306) | Send the data without logging in, to a stand-in device | Check who sent it and whether they may do this, before acting |
| PY-ACC-02 | Password check with no limit on attempts (CWE-307) | Send wrong passwords quickly and count them | Count failures, slow down, and lock for a time |

## Quality and maintainability

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| PY-QLT-01 | Function has too many paths to test well (complexity above 20) (CWE-1121) | Inspection. Read the count in the note | Split it by task, and test each part |
| PY-QLT-02 | Blocks nested more than five deep (CWE-1124) | Inspection. Read the line | Return early, or move inner blocks to functions |
| PY-QLT-03 | Code after return, raise, break or continue can never run (CWE-561) | Inspection. Read the line | Remove it, or correct the jump before it |
| PY-QLT-04 | Result is stored but never used (CWE-563) | Inspection. Read what should happen with it | Use it, or remove it |
| PY-QLT-05 | Project has tests, but none of them names these public functions (CWE-1076) | Inspection. Read the coverage report of your tests | Add a test for normal, limit and wrong input |
| PY-QLT-06 | Note in the code says that work or a fix is missing (CWE-546) | Inspection. Read the note | Finish it, or track it on the POA&M |

## Windows, macOS and Linux differences

| Check | Defect | How to prove it | Repair direction |
|---|---|---|---|
| PY-PLT-01 | Module that exists on one system only, imported without a fallback (CWE-758) | Inspection. Import the module on the other system | try and except ImportError with another way, or state the supported systems |
| PY-PLT-02 | Text file opened without an encoding, so the result depends on the computer (CWE-1076) | Inspection. Write and read a letter with an accent on Windows | encoding="utf-8" |
| PY-PLT-03 | File permissions set with chmod in code that also runs on Windows, where they have no such effect (CWE-732) | Read the access list of the file on a Windows test machine | Set the access list with icacls or pywin32 on Windows |
| PY-PLT-04 | Windows program started from one text with a space in an unquoted path (CWE-428) | Put a marker program at the first part of the path on a test machine | Pass a list, with the full path as its first entry |
| PY-PLT-05 | Windows registry key opened with every right (CWE-250) | Inspection. Read what the key is used for | Ask only for KEY_READ or KEY_SET_VALUE |
| PY-PLT-06 | AppleScript or a Windows document started from variable text (CWE-78) | Pass text that starts a harmless marker program | A fixed script with values passed as arguments |
| PY-PLT-07 | Password passed on a command line, where other programs can read it (CWE-214) | Inspection. List the running programs while it works | Standard input, a protected file or the system's key store |

## Exposure and third parties

Found by the shared `exposure-guard`. All are settled by inspection.

| Check | Defect | Repair direction |
|---|---|---|
| EXP-01 | Sensitive file stored in the repository (CWE-538) | Remove it, add it to .gitignore, and replace any credential it holds. Removing it does not clear git history |
| EXP-02 | Credential in a known format stored in a file (CWE-540) | Replace the credential at its provider first, then read it from a vault or the environment |
| EXP-03 | Container port published on every network interface (CWE-1327) | Bind it to 127.0.0.1 or an internal network |
| EXP-04 | Cloud storage open to the public (CWE-732) | Block public access and share with named accounts |
| EXP-05 | Network rule open to the whole internet (CWE-284) | Limit it to the addresses that need it |
| EXP-06 | Third-party build action not pinned to a commit (CWE-829) | Pin it to a full commit ID, with the version in a comment |
| EXP-07 | Build workflow has more rights than it needs (CWE-250) | Set permissions to read, and add single write rights per job. Do not run outside code with secrets |
| EXP-08 | Tunnel, paste or request-capture service used (CWE-668) | Remove it, or use an approved internal service |
| EXP-09 | Script downloaded and run without checking it (CWE-494) | Download a fixed version and check its hash first |

A fix to a build workflow changes how software is built and released, so point that out to the reviewer.

## Known limits

- Values that arrive through a settings object, a function in another file, `**options` or `getattr` are missed.
- A check and its use in separate statements, or a receive and its unpack on separate lines, are missed.
- Test files are skipped only for asserts and secret comparisons.
- The labeled samples in `evals/samples` include these misses, so the measured recall counts them.
- Login checks are recognized by name. A check with an unusual name is missed, and one that is named well but does nothing looks fine. Only the test settles it.
- Handlers that parse requests by hand are listed, but their inputs are not followed.
- Only `==` pins in requirements files are checked against the package index. Version ranges and lock files are not.
- Support dates are stored in `support-dates.json` with the day they were checked. Refresh them before relying on them.
