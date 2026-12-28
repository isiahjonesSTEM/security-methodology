# What must never be so

270 checks in 35 groups, in our own words. The 118 conditions of `plc-logic-engineering` belong to it, and are not repeated here.

**Way:** S search in the logic. F files, settings and exports compared. B bench or another approved place. P a person shows it. This page is made by `safety.py library --page`.

## Always a finding

| Rule | What | Check |
|---|---|---|
| WRITE | An AI, API, script or the control system can write into a safety program, a trip value, a bypass or a force | AIR-01 |
| NETWORK | The safety device can be changed over the network with nobody at the device | ACC-01 |
| BORDER | The border of the safety zone can be managed from the less trusted side | SEP-05 |
| DEMAND | A demand does not lead to the safe state, in some state of the logic | TRP-01 |
| HOLD | A reset, a bypass or a mode can hold a trip back without limit | LAT-03 |
| FORCE | A force or bypass is in operation without time limit, alarm and named person | BYP-01 |
| STANDARD | A standard signal can release a safety output alone | SEP-01 |
| SIGNATURE | The running safety program differs from the validated one, or has no signature | SIG-01 |
| KEY | The key switch allows changes during operation | ACC-02 |
| PROOF | No proof test, a late one, or one that never went from the process to the final element | PTT-01 |
| NOREQ | A safety function that nobody wrote a requirement for | REQ-01 |

## REQ: Safety requirements

For safety, quality, traceability. Asked for each function. Other standards: IEC 61511-1:2016 clause 8 Process hazard and risk assessment; IEC 61511-1:2016 clause 10 SIS safety requirements specification

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| REQ-01 | Safety function in the logic, and no requirement for it, or a requirement without logic | List both, and match one by one | One ID from hazard to requirement, logic, test and proof test | P |
| REQ-02 | Requirement does not name the safe state, or two functions want opposite safe states | Ask for the safe state of each output, alone and together | Safe state for each function and for each combination | P |
| REQ-03 | Set value without its reason, unit, range of the sensor, accuracy and process safety time | Read each one against the analysis | Set value sheet with calculation | P |
| REQ-04 | Cause and effect chart, requirement and logic differ | Compare all three, cell by cell | One source, and the others made from it | F |
| REQ-05 | Demand mode, integrity level or proof test interval is missing, or was assumed | Ask for the analysis behind each | Taken from the approved analysis only | P |
| REQ-06 | Start, shutdown, maintenance and grade change have no requirement | Ask for each mode of the unit | Modes and allowed bypasses in the requirement | P |
| REQ-07 | Requirement cannot be tested, for example "fast" or "safe" | Try to write its test | Number, unit and test for each | P |
| REQ-08 | Security of the safety system is no requirement | Look for access, change, bypass and network | Security requirements beside the safety requirements | P |

## INP: Sensors and inputs

For safety, quality. Asked for each function. Other standards: IEC 61511-1:2016 clause 11 SIS design and engineering. PLC Security Top 20 V1.0: 12 Validate inputs based on physical plausibility; 11 Instrument for plausibility checks

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| INP-01 | Broken wire, short circuit or lost power of a sensor is not seen as a fault or a trip | Every value outside of the good range, and quality bad | Limits near 3.6 and 21 mA or as the maker says, line monitoring, fail to trip | S B |
| INP-02 | Contact opens for good and closes for danger, so that a broken wire looks healthy | Input false in each state | Close for good, open for danger, or monitored line | S F |
| INP-03 | Range or unit in the transmitter, the logic and the screen differ | Compare the three | One value, checked at each calibration | F |
| INP-04 | Value is held, filtered or replaced by the last good one, and the trip waits | Fault and rise together | Fault acts by itself, filter counted in the response time | S B |
| INP-05 | Not a number, overflow or negative value passes the comparison | Those values | Range check before each comparison | S |
| INP-06 | Input is simulated in the transmitter or the module, and nobody sees it | Read the simulation state | Alarm and record for each simulation | F B |
| INP-07 | Sensors of one vote share tap, tube, tray, power supply, card or calibration person | Draw what they share | Separate them, or count it in the numbers | P |
| INP-08 | Two channels disagree, and nothing happens | Difference up to the limit and over it, for the whole time | Deviation alarm with time, and a rule for what follows | S B |
| INP-09 | HART or a configuration tool can change the transmitter while it protects | Read the write protection, and try it on the bench | Write protection on, and its change is seen | F B |

## VOT: Voting and degradation

For safety, quality. Asked for each function. Other standards: IEC 61511-1:2016 clause 11 SIS design and engineering; IEC 61511-1:2016 clause 12 SIS application program development

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| VOT-01 | Vote gives another result than the requirement for some combination of good, bad and faulty | All combinations, compared with the wanted table | Approved voting block, table in the requirement | S |
| VOT-02 | One faulty channel takes the vote apart, for example 2oo3 becomes 2oo2 where 1oo2 is wanted | Each fault, one after another | Written degradation for the first and second fault | S |
| VOT-03 | Bypassed channel counts as healthy | Bypass with each combination | Vote falls to the written degraded form | S |
| VOT-04 | All channels bad or bypassed, and no trip | All of them | Trip, or time limit approved by a person | S |
| VOT-05 | Vote takes the same sensor twice | Follow each input to its terminal | Check of addresses | S F |
| VOT-06 | Median or average hides one wrong value | One value far away, slowly and suddenly | Deviation check beside it | S |
| VOT-07 | Degraded vote has no time limit and no alarm | Fault that stays | Repair time from the requirement, then trip or a decision by a person | S |
| VOT-08 | Energize to trip and de-energize to trip are mixed in one vote | Read the sense of each signal | One sense, named in each tag | S |

## TRP: Trip logic and set values

For safety, security. Asked for each function. Other standards: IEC 61511-1:2016 clause 10 SIS safety requirements specification; IEC 61511-1:2016 clause 12 SIS application program development. MITRE ATT&CK for ICS: T0837 Loss of Protection; T0880 Loss of Safety

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| TRP-01 | Demand comes, and an output does not go to its safe state, in any state | Every input in every state, scan by scan | Trip is last and wins over everything | S |
| TRP-02 | Result depends on the order of the networks, or an output is written in two places | Search for each write | One place writes each safety output | S |
| TRP-03 | Set value in the controller differs from the approved sheet | Compare all, also the direction | Compare after each load and each year | F |
| TRP-04 | Set value can be changed from the screen, the control system, a database, an API or an AI | List each way in, and try it on the bench | Constant in the safety program, change over the change process | F B |
| TRP-05 | High and low, or trip and alarm, are swapped or in the wrong order | Compare direction and order of all limits | Order check in the logic and on the sheet | S |
| TRP-06 | Hysteresis or a delay lets a real demand pass | Demand as short and as close as the process allows | Values from the requirement | S |
| TRP-07 | Permissive for the start also blocks the trip | Permissive false together with a demand | Permissive only for the start | S |
| TRP-08 | One step, mode or unit state switches a function off, and nobody listed it | Search for each condition in front of a trip | List of all conditions, approved by the safety person | S |
| TRP-09 | Pre-alarm comes after the trip, or not at all | Slow rise | Order and distance from the requirement | S |
| TRP-10 | Function acts on the wrong valve, pump or train | Compare each effect with the chart | Same tag from drawing to terminal | S |

## LAT: Latch, reset and first-out

For safety, quality. Asked for each function. Other standards: IEC 61511-1:2016 clause 12 SIS application program development; ISO 14118:2017 Safety of machinery. Prevention of unexpected start-up

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| LAT-01 | Trip goes away by itself when the cause goes away | Cause for one scan | Latch until a person resets | S |
| LAT-02 | Reset works while the cause is still there | Reset with each cause | Reset only without a cause | S |
| LAT-03 | Reset held down, stuck or sent again and again prevents a trip | Reset true for good, and a demand | Edge, never level. Alarm on a reset that stays | S |
| LAT-04 | Reset starts the machine or opens the valve | Reset, and look at each output | Reset gives permission only. Start is a second action | S |
| LAT-05 | Reset comes from a place without view of the danger, or over the network | List each place | Local reset where people can be in the danger zone | F B |
| LAT-06 | First-out shows the wrong cause, or changes later | Two causes in one scan and in two | First cause stays until it is acknowledged | S |
| LAT-07 | One reset clears several functions | Several trips at once | Group reset only where the requirement says so | S |
| LAT-08 | Operator reset is replaced by a reset of the control system | Search for its source | Own input | S |

## BYP: Bypass, override, inhibit and force

For safety, security, traceability. Asked for each function. Other standards: IEC 61511-1:2016 clause 11 SIS design and engineering; IEC 61511-1:2016 clause 16 SIS operation and maintenance. MITRE ATT&CK for ICS: T0837 Loss of Protection; T0880 Loss of Safety

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| BYP-01 | Bypass without time limit, alarm or record | Set it, and wait | Time limit, alarm that returns, record of who and why | S B |
| BYP-02 | Several channels or functions can be bypassed at once | All pairs | One at a time for each function, or written exception | S |
| BYP-03 | Bypass comes over the network without a wired release | Try it without the key switch | Hardware enable, and it falls away with it | S B |
| BYP-04 | Bypass stays after a restart, a load or the end of the shift | Power loss with each bypass | Falls back to protected | S |
| BYP-05 | Bypass hides the value or the alarm of the sensor | Real demand while bypassed | Value, alarm and other protection stay visible | S |
| BYP-06 | Forced inputs or outputs in the controller | Read the list of forces and the state of the key | No force in operation. Load is refused with one | F |
| BYP-07 | Start bypass does not end when the start ends | Start that stops halfway | Ends by process condition and by time, what comes first | S |
| BYP-08 | Logic has a hidden bypass: constant, jump, disabled network, test bit | Search for each | Removed, with a compare that proves it | S |
| BYP-09 | Bypass is used, and nobody named what protects instead | Read the last ones | Other protection named before the bypass starts | P |
| BYP-10 | An AI, an API, a script or the control system can set, extend or hide a bypass | Follow each way | No way there. Always a finding | F B |

## OUT: Outputs and final elements

For safety, quality. Asked for each function. Other standards: IEC 61511-1:2016 clause 11 SIS design and engineering

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| OUT-01 | Valve does not move, moves partly or too slowly, and the logic is satisfied | Stroke with time and position | Position feedback with time limit, partial stroke test, proof test | B |
| OUT-02 | Feedback differs from the command, and nothing happens | Each combination | Alarm, and second way to the safe state | S B |
| OUT-03 | Loss of air, power or oil leaves it where it is | Ask for the failure direction of each part | Spring to the safe side, or a store that is tested | P |
| OUT-04 | Solenoid of the control and of the safety are in the wrong order, so that control can hold it open | Read the drawing | Safety solenoid nearest to the actuator, or in series | P |
| OUT-05 | Manual override, jammer or bypass valve at the element | Walk down, with photo | Locked, on a list, with alarm | F |
| OUT-06 | Relay contact welds, and nobody sees it | Read back with one contact held | Forced guided contacts with read back | B |
| OUT-07 | Output uses a standard module, or its test pulses are switched off | Read the module settings | Safety output, reason written for each switched off pulse | F |
| OUT-08 | Outputs for one safe state fall in the wrong order | Trip in each state | Order from the requirement | S |
| OUT-09 | Element is also used for control, and wears out or leaks | Ask for its class and the last test | Own element, or proof for shared use | P |

## TIM: Response time

For safety. Asked for each function. Other standards: IEC 61511-1:2016 clause 10 SIS safety requirements specification; IEC 61511-1:2016 clause 11 SIS design and engineering

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| TIM-01 | Sum of sensor, filter, scan, network, logic, output and element is longer than the requirement | Add the worst case of each | At most the time that the requirement gives | F |
| TIM-02 | Requirement uses the whole process safety time and leaves nothing | Compare both | Margin, often half of it, decided by the safety person | P |
| TIM-03 | Watchdog or safety monitoring time is longer than the time that is left | Read each setting | Longest allowed value on the sheet | F |
| TIM-04 | Delay, filter or debounce was added later against false trips | Compare with the older version | Change with a new calculation | S |
| TIM-05 | Measured time differs from the calculated one | Time from the terminal to the end of the movement | Measure at FAT, SAT and proof test | B |
| TIM-06 | Network times out several times before the safe state | Read timeout, multiplier and number of repeats | All in the sum | F |
| TIM-07 | Load, online change or switch over makes a scan late | Trip during each | Limits of scan time, and an alarm | B |

## DIA: Diagnostics and faults

For safety, quality. Asked once, for the whole system. Other standards: IEC 61511-1:2016 clause 11 SIS design and engineering; IEC 61511-1:2016 clause 16 SIS operation and maintenance

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| DIA-01 | Fault of a module, channel or partner leads to no alarm and no safe state | Each fault bit that the maker offers | Table of faults: what happens for each | S F |
| DIA-02 | Fault is acknowledged, and the function works on without the part | Acknowledge, and a demand | Written degradation, time limit | S |
| DIA-03 | Diagnostics are switched off for a module or channel | Read the settings | Reason and approval for each | F |
| DIA-04 | Fault handler hides the first fault, or starts the logic again | Two faults | First fault stays | S |
| DIA-05 | Diagnostic coverage in the calculation does not fit what is switched on | Compare both | Calculation with the real settings | F |
| DIA-06 | Faults come often, and people live with them | Count them for a year | Corrective action, not acknowledge | P |
| DIA-07 | Fault to the safe side stops the plant so often that somebody bypasses it | Count false trips | Better vote or sensor, decided by the safety person | B |
| DIA-08 | Safe state after an internal fault of the controller is unknown | Bench: stop the processor | From the manual, tried once | F B |

## SEP: Independence and separation from control

For safety, security. Asked once, for the whole system. Other standards: IEC 61511-1:2016 clause 9 Allocation of safety functions to protection layers; IEC 61511-1:2016 clause 11 SIS design and engineering. PLC Security Top 20 V1.0: 14 Restrict third-party data interfaces. MITRE ATT&CK for ICS: T0880 Loss of Safety

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| SEP-01 | Standard signal decides in the safety program | Follow each input of a safety output to its source | Only safety signals can release. Standard signals can only trip | F |
| SEP-02 | Safety and control share sensor, valve, controller, power supply, network, server or engineering station | List of all shared parts | Separate, or shown and accepted in the analysis | F |
| SEP-03 | Control system can write into the safety system | List each writable tag, and try others on the bench | Few, named, checked for range, and only for uncritical use | F B |
| SEP-04 | Protections on different layers use the same sensor, logic or person | Compare the layers of the analysis with the logic | Each layer stands alone | F |
| SEP-05 | Network reaches the safety controller from control, office or vendor | Read rules, then try on the bench | Own zone, own switch or conduit, no way from outside | F B |
| SEP-06 | One processor runs control and safety, and a change of the standard part touches safety | Compare the safety signature before and after | Separate memory and tasks, signature unchanged | F |
| SEP-07 | Same people, tools and accounts for control and safety | Ask who has both | Second person for each safety change | P |
| SEP-08 | Gateway, OPC server or historian can write although it should only read | Try a write on the bench | Read only at the safety controller, not only in the gateway | F B |
| SEP-09 | Fail over of the control system takes the safety network with it | Read the drawing | No shared part | F |

## COM: Safety communication

For safety, security. Asked once, for the whole system. Other standards: IEC 61511-1:2016 clause 11 SIS design and engineering. MITRE ATT&CK for ICS: T1692.001 Unauthorized Message: Command Message. PLC Security Top 20 V1.0: 14 Restrict third-party data interfaces

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| COM-01 | Address, network number or key is used twice, or still has the default value | List all | Unique for the plant, checked by the tool and by eye | F |
| COM-02 | Lost partner keeps its last value | Partner gone, in each state | Safe value at the receiver | S F |
| COM-03 | Watch time, repeat limit or multiplier is too long | Read each connection | From the response time | F |
| COM-04 | Value goes over a normal message where a safety protocol is needed | List every signal between controllers | CIP Safety, PROFIsafe, FSoE, openSAFETY or the protocol of the maker | F |
| COM-05 | Signature of the partner is not checked after a change | Compare configuration signatures | Signature check on, and on the sheet | F |
| COM-06 | Wrong device after a replacement is accepted | Read the replacement and keying settings | Exact type, and a person confirms the address | F |
| COM-07 | Repeated, late, swapped or foreign messages lead to a wrong value | On a bench, with approval | Protocol measures are used and not switched off | B |
| COM-08 | People think that a safety protocol protects against attack | Ask | It protects against faults. Attack needs separation and access control | P |
| COM-09 | Signal between two companies or units has no owner | List them with their owners | Contract, tested from both sides | F |

## ACC: Access and who may change

For security, safety, traceability. Asked once, for the whole system. Other standards: IEC 61511-1:2016 clause 11 SIS design and engineering; IEC 61511-1:2016 clause 17 SIS modification. MITRE ATT&CK for ICS: T0858 Change Operating Mode; T0843 Program Download; T0859 Valid Accounts

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| ACC-01 | Safety controller takes a program, value or command from the network while the key switch is off | Bench: try each, with the key in each position | Refused in the controller itself. Always a finding if not | F B |
| ACC-02 | Key switch stays in program or remote, or the key is in it | Look at it, with photo and at each round | Key removed and locked, state alarmed | P |
| ACC-03 | No password, default password, one password for all, or the same for control and safety | Ask for the state, never for the password | Own account for each person, second factor at the station | F |
| ACC-04 | Safety program is not locked | Read the lock state | Locked with password, and change needs a second person | F |
| ACC-05 | Protected blocks hide logic that nobody at the plant can read | List them | Source or certificate and test report | F |
| ACC-06 | Who changed what is not recorded, or can be deleted | Read the record | Record outside of the reach of the one who changes | F |
| ACC-07 | Maker or integrator can reach it from outside | List each way | Only for one task, seen by a person, then closed | P |
| ACC-08 | Services that nobody needs are open: web, file transfer, old programming protocol | Read the settings, scan only a bench or in a window | Off | F |

## SIG: Signature, version and compare

For traceability, safety. Asked once, for the whole system. Other standards: IEC 61511-1:2016 clause 12 SIS application program development; IEC 61511-1:2016 clause 17 SIS modification. PLC Security Top 20 V1.0: 5 Use cryptographic and / or checksum integrity checks for PLC code. MITRE ATT&CK for ICS: T0889 Modify Program

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| SIG-01 | Running program differs from the validated one | Signature, date and version against the report | Compare at each round, alarm on change | F |
| SIG-02 | Signature missing, or taken again without a new test | History of signatures | New signature only with an impact analysis and test | F |
| SIG-03 | Offline project, source and controller do not fit together | Compare by the tool of the maker | One controlled copy, checked after each load | F |
| SIG-04 | Firmware, module revision or library is not on the certificate | List against the certificate and safety manual | Approved list | F |
| SIG-05 | Backup of the safety program was never loaded anywhere | Ask for the last time | Load on a spare, compare signature | P |
| SIG-06 | Compare shows only that something changed, and not what | Compare of two exports, network by network | Report of each difference, with reason | F |
| SIG-07 | Version in the drawing, the logic and the test report differ | Compare all three | One number for all | F |

## PRG: Safety program

For safety, quality. Asked once, for the whole system. Other standards: IEC 61511-1:2016 clause 12 SIS application program development. PLC Security Top 20 V1.0: 1 Modularize PLC Code. PLCopen Coding Guidelines: CP2 All code shall be used in the application; CP19 Usage of jump and return should be avoided

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| PRG-01 | Language or function that the maker or standard does not allow for this integrity level | List all against the safety manual | Limited language, certified blocks | F |
| PRG-02 | Certified block is used wrong: wrong parameter, output not used, called twice or not in each scan | Compare each call with its rules | Rules for each block | S |
| PRG-03 | Own block without its own test | List of own blocks | Test and signature for each block | S |
| PRG-04 | Loop, jump, pointer, indirect address or text | Search | Removed | S |
| PRG-05 | Latch, timer or memory survives where it must not | Power loss in each state | Written for each one | S |
| PRG-06 | Division by zero, overflow or index outside of its list | Search for each | Check before, safe state after | S |
| PRG-07 | Safety and standard variables are mixed | Follow each variable | Marked by name and type | S |
| PRG-08 | Dead logic, disabled networks, unused inputs | Search | Removed before the validation | S |
| PRG-09 | Comment or tag says something else than the logic does | Compare tag, comment and chart | Corrected with the next change | F |
| PRG-10 | Sequence in a safety program can stay in a step without protection | Each step with a demand | Trip outside of the sequence | S |

## STA: Power up, restart, redundancy and online change

For safety, quality. Asked once, for the whole system. Other standards: IEC 61511-1:2016 clause 11 SIS design and engineering; IEC 61511-1:2016 clause 12 SIS application program development. PLC Security Top 20 V1.0: 15 Define a safe process state in case of a PLC restart. MITRE ATT&CK for ICS: T0816 Device Restart/Shutdown

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| STA-01 | Start after a power loss goes on where it stopped | Power loss in each state | Safe state, then reset and start by a person | S |
| STA-02 | Outputs are on before the inputs are read | First scans | Safe start values, delay until the inputs are good | S B |
| STA-03 | Switch over between processors gives a pulse, a gap or an old value | Trip during it | Tested at FAT | B |
| STA-04 | Second processor or leg is out of order, and nobody knows | Read the state | Alarm, repair time, then shutdown | F |
| STA-05 | Two parts run different versions | Compare the legs | Tool of the maker, after each change | F |
| STA-06 | Online change of a running safety program | Look for it in the record | Not done. If the requirement allows it: steps, second person, way back | P |
| STA-07 | Load brings latches, bypasses or set values back to old ones | Load on a spare, compare | List of values that stay | B |
| STA-08 | Clock, battery or memory card is lost | On a spare | Alarm, safe state | B |

## PTT: Proof test, repair and spare parts

For safety, quality, traceability. Asked for each function. Other standards: IEC 61511-1:2016 clause 16 SIS operation and maintenance

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| PTT-01 | Proof test is late, or longer apart than in the calculation | List of all dates | Date for each function, late is reported | P |
| PTT-02 | Test covers only the logic, and not the sensor, tube, valve or end of movement | Read the procedure, step by step | From the process to the end of the movement | P |
| PTT-03 | Test finds nothing for years, or found faults were repaired before they were written down | Read as found and as left | State before the repair is recorded first | P |
| PTT-04 | Test needs a bypass, and nobody checks that it is gone | Read the last steps | Independent check, and read out of bypasses | P |
| PTT-05 | All channels are calibrated on one day by one person with one tool | Look at the records | Spread over days, people and tools | P |
| PTT-06 | Time to repair in the calculation is not the one that is reached | Compare with the orders | Spare part, or other numbers | P |
| PTT-07 | Part was replaced by another type or version | Compare with the approved list | Same part, or change process | F |
| PTT-08 | Partial stroke test is counted as a full test | Read the calculation | Coverage from evidence | P |
| PTT-09 | Real demands, false trips and faults are not compared with the assumptions | Count them | Review each year | P |

## NUM: Numbers of the calculation

For safety, quality. Asked for each function. Other standards: IEC 61511-1:2016 clause 11 SIS design and engineering

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| NUM-01 | Vote, test interval, repair time, coverage or common cause in the calculation differ from the plant | Compare each number | Calculation of what is built | F |
| NUM-02 | Arithmetic of the average failure on demand or per hour is wrong | Calculate again by a second way | Within the band of the integrity level | F |
| NUM-03 | Failure rates have no source, or come from a certificate for other use | Ask for each source | Data from own use, or careful values | P |
| NUM-04 | Hardware fault tolerance is too low for the level | Compare with the table of the standard | More channels, or another level by the safety person | F |
| NUM-05 | Common cause was left out | Look for it in each vote | Counted, with reasons | F |
| NUM-06 | Certificate is taken for the whole function | List all parts | All parts from sensor to element | P |
| NUM-07 | Mission time or useful life of a part is over | Compare with the date of installation | Replace, or show why not | P |
| NUM-08 | Integrity level for the function was chosen after the hardware | Compare the dates | Analysis first | P |

## MAC: Machines

For safety, quality. Asked for each function in these areas: machine, moving. Other standards: ISO 13849-1:2023 Safety of machinery. Safety-related parts of control systems. Part 1: General principles for design; IEC 62061:2021 Safety of machinery. Functional safety of safety-related control systems; IEC 60204-1:2016 Safety of machinery. Electrical equipment of machines. Part 1: General requirements; ISO 14118:2017 Safety of machinery. Prevention of unexpected start-up

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| MAC-01 | Emergency stop does not stop all movement, or is blocked by a mode | Each mode, each button | Works always, wins over everything | S B |
| MAC-02 | Start by release of the emergency stop, closing of a guard or clearing of a light curtain | Each of them | Reset, then a separate start | S |
| MAC-03 | Guard switch is cheated, or two channels do not change together | One channel stays | Coded switch, two channels with time check | S B |
| MAC-04 | Muting is possible at the wrong moment, too long or by one signal | Wrong order, one sensor stuck | Two sensors, order, time limit, lamp | S B |
| MAC-05 | Two hand control works with one hand or a taped button | One held for good | Both within 0.5 s, both released before the next stroke | S B |
| MAC-06 | Mode switch: two modes at once, or none, or a mode without its protection | All positions, also between them | One mode, else stop | S |
| MAC-07 | Safe speed, position or stop time in the drive has other values than the calculation | Compare the parameters and their check sum | Sheet, signature, measured stop time | F B |
| MAC-08 | Safe torque off lets a hanging load fall | Ask, then on the machine at standstill | Brake with test | B |
| MAC-09 | Distance of a light curtain does not fit the measured stop time | Calculate again | Measure each year | P |
| MAC-10 | Robot, conveyor and machine beside each other do not stop together | Each stop, and look at the neighbors | List of zones and stops | S B |

## BRN: Burners, boilers and furnaces

For safety. Asked for each function in these areas: burner. Other standards: NFPA 85 Boiler and Combustion Systems Hazards Code; NFPA 86 Standard for Ovens and Furnaces; IEC 61511-1:2016 clause 12 SIS application program development

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| BRN-01 | Fuel opens without a finished purge, or purge counts without air flow or open damper | Each step, with air lost in it | Time, flow and positions together | S |
| BRN-02 | Time for ignition or flame proof is longer than allowed | Search for the longest way | Limits from the code and the maker | S |
| BRN-03 | Flame signal is true before ignition, and the start goes on | Flame true from the beginning | Lockout | S |
| BRN-04 | Flame loss closes the fuel too late, or one valve only | Loss in each step | Both valves within the time, vent opens | S B |
| BRN-05 | Restart after a lockout without purge or without a person | Each lockout | Purge, person at the burner | S |
| BRN-06 | High and low gas pressure, air loss or fan trip is missing in one mode or fuel | Each fuel, each mode | Same list for all | S |
| BRN-07 | Combustion control and burner management share outputs or processor where the code does not allow it | Compare with the code | Separate as the code says | F |
| BRN-08 | Valve proving is left out, or its fault is ignored | Leak in each valve | Lockout | S |
| BRN-09 | Setting of the flame relay, timer card or purge time was changed at the site | Compare with the sheet, with photo | Sealed, on the list | P |

## FGS: Fire and gas

For safety, quality. Asked for each function in these areas: fire-gas, building. Other standards: NFPA 72 National Fire Alarm and Signaling Code; IEC 61511-1:2016 clause 11 SIS design and engineering

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| FGS-01 | Detector fault, dirty optics or beam block counts as healthy | Each fault value | Own state, alarm, degraded vote | S B |
| FGS-02 | Vote is made of detectors that do not see the same place | Compare layout and logic | Vote for each zone | F |
| FGS-03 | Suppression starts with people inside, or does not start at all | Hold, abort, manual release and time together | Warning, time and hold as the code says | S B |
| FGS-04 | Inhibit for hot work covers too much or never ends | Each inhibit with a demand beside it | Smallest zone, time limit | S |
| FGS-05 | Ventilation, dampers and power go to the wrong state for gas and for smoke | Both demands, also together | Chart for each zone | S |
| FGS-06 | Alarm cannot be heard or seen, or line fault is not found | Walk down, open line | Monitored lines | B |
| FGS-07 | Energize to trip outputs without line and supply monitoring | Read the settings | Monitored, battery tested | F |

## PRO: Pressure, level, rotating machines and shutdown levels

For safety. Asked for each function in these areas: process, rotating, shutdown, water. Other standards: IEC 61511-1:2016 clause 10 SIS safety requirements specification; IEC 61511-1:2016 clause 12 SIS application program development

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| PRO-01 | Lower shutdown level does not bring all that belongs to it | Each level, each effect | Chart of levels, tested as a whole | S |
| PRO-02 | Order to other units, partners or power supply is lost | Partner gone | Safe value, answer checked | S |
| PRO-03 | Overspeed: one pickup lost at standstill or low speed looks like zero speed | Pickup lost at each speed | Check against others and against the start | S B |
| PRO-04 | Overspeed test mode lifts the limit of the real trip | Test mode with real speed | Second trip stays | S |
| PRO-05 | High integrity pressure protection acts too late for the volume behind it | Time of the whole way | Measured with pressure | S B |
| PRO-06 | Level protection cannot see wrong density, foam or a frozen tube | Value that stands still while flow changes | Other principle, check against flow | S |
| PRO-07 | Vibration or temperature trip is multiplied or delayed at start, and stays so | Start that stops halfway | Ends by time and speed | S |
| PRO-08 | Relief valve, rupture disk or shutdown was changed, and the function was not | Compare the dates | One change for both | P |

## PWR: Power, grounding and surroundings

For safety, quality. Asked once, for the whole system. Other standards: IEC 61511-1:2016 clause 11 SIS design and engineering

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| PWR-01 | Both supplies come from one source, or one breaker takes both | Follow the drawing | Two sources, alarmed | P |
| PWR-02 | One supply lost, short dip or slow return leads to a wrong output | On a bench | Safe state, tested | B |
| PWR-03 | Energize to trip function hangs on a battery that nobody tests | Read the last test under load | Battery test in the proof test | F |
| PWR-04 | Sneak path: voltage comes back over another terminal and holds a relay | Read the drawing for each output | Separation, diode or relay as the maker says | P |
| PWR-05 | Safety and other cables in one tray, or wrong grounding | Walk down | Separate ways | P |
| PWR-06 | Temperature, vibration, dust or water in the cabinet is outside of the limits | Read the log of the cabinet | In the maintenance plan | P |

## HMI: What people see and do

For safety, quality. Asked once, for the whole system. Other standards: IEC 61511-1:2016 clause 11 SIS design and engineering; IEC 62682 Management of alarm systems for the process industries; ANSI/ISA-101.01 Human Machine Interfaces for Process Automation Systems. MITRE ATT&CK for ICS: T0829 Loss of View; T0878 Alarm Suppression

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| HMI-01 | Trip, bypass, fault, force or key state is not on the screen | List of states against the screen | One page with all of them | F |
| HMI-02 | Alarm of the safety system is one of hundreds, or was shelved | Look at priority and shelving | Own class, no shelving without a record | F |
| HMI-03 | Screen shows the value of the control sensor as if it were the safety sensor | Compare the tags | Both, with difference | F |
| HMI-04 | Safety controller is gone, and the screen shows the last state | Cut on the bench | Shown as unknown | B |
| HMI-05 | Operator does not know what to do when a function is bypassed or degraded | Ask two of them | Page for each function | P |
| HMI-06 | Alarm counts as a protection layer, and there is no time to act | Compare the time with the analysis | At least the time that the analysis needs | P |

## REC: Records and events

For traceability, security. Asked once, for the whole system. Other standards: IEC 61511-1:2016 clause 16 SIS operation and maintenance; IEC 61511-1:2016 clause 19 Information and documentation requirements. MITRE ATT&CK for ICS: T0872 Indicator Removal on Host

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| REC-01 | Trip, bypass, force, change, key or fault has no record with time and person | Do each on the bench, and look | List of events that must be there | F |
| REC-02 | Clocks of safety, control and historian differ, so that the order is wrong | Compare them | One source, checked. The trip never depends on it | F |
| REC-03 | Record can be changed or is lost at a load, a power loss or when it is full | On the bench | Copy outside, in time | F |
| REC-04 | Real demand was not looked at afterwards | Read the last ones | Each demand is reviewed: cause, time, all elements | P |
| REC-05 | Approvals of the safety person, tester and assessor are missing or are the same person | Read the documents | Names, dates and independence | P |

## CHG: Changes and the end of life

For traceability, safety. Asked once, for the whole system. Other standards: IEC 61511-1:2016 clause 5 Management of functional safety; IEC 61511-1:2016 clause 17 SIS modification; IEC 61511-1:2016 clause 18 SIS decommissioning

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| CHG-01 | Change of process, tank, product or load without a look at the safety functions | Compare the last changes with the analysis | Question in each change | P |
| CHG-02 | Change of the standard program, HMI or network touched a safety function | Compare before and after | Impact list and retest list | F |
| CHG-03 | Only the changed part was tested | Read the retest list | All that share something with it | P |
| CHG-04 | Temporary change became permanent | List those that are open, with date | End date | P |
| CHG-05 | Assessment before the start or after a change was left out | Ask for each stage | No start without it | P |
| CHG-06 | Function was taken away, and what it protected is still there | Compare with the analysis | Decision by the safety person | P |
| CHG-07 | Requirement, chart, logic and test were not updated together | Compare the dates | One package | P |

## OLD: Backlog of older versions

For safety, quality, security. Asked once, for the whole system. Other standards: IEC 61511-1:2016 clause 5 Management of functional safety; IEC 61511-1:2016 clause 17 SIS modification. PLC Security Top 20 V1.0: 13 Disable unneeded / unused communication ports and protocols

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| OLD-01 | Controller, firmware, engineering tool or operating system has no support | List with dates of the maker | Steps for now, protection around it, way out, who decides | F |
| OLD-02 | Notes of the maker about faults of this version were never read | Ask for all notices | Answer for each | F |
| OLD-03 | Old station with the only copy of the project or license | Ask what happens without it | Two stations, image, tested restore | P |
| OLD-04 | Old programming protocol without login or with a weak one | Read the manual | Key switch, separation, station switched off | F |
| OLD-05 | Conversion to a new system changed scan order, scaling, start values or vote | Compare results of the same cases on both | Every case on the old and on the new one | P |
| OLD-06 | System was built by an older standard, and nobody checked if that is still acceptable | Ask for the written decision | Review of design, maintenance, test and operation | P |
| OLD-07 | Relay logic, trip amplifiers and pneumatic logic without current drawing | Walk down, wire by wire | Drawing and chart, then the same checks | P |
| OLD-08 | No spare parts, or used ones without history | Ask | Test on a bench, stock, plan | P |

## SUP: Engineering station, makers and tools

For security, traceability. Asked once, for the whole system. Other standards: IEC 61511-1:2016 clause 5 Management of functional safety; IEC 61511-1:2016 clause 16 SIS operation and maintenance. MITRE ATT&CK for ICS: T0862 Supply Chain Compromise

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| SUP-01 | Engineering station of the safety system is used for other work, mail or web | Ask, and look | Only for this, locked, off when not used | P |
| SUP-02 | Station stays connected to the safety controller | Look at network and sessions | Connected for the task only | F |
| SUP-03 | Project files came by mail or stick, and nobody checked them | Ask for check sums | From the controlled place, with check sum | F |
| SUP-04 | Maker or integrator changed something on site without a record | Compare visits and signatures | Second person, compare before and after | P |
| SUP-05 | Tool, library or add on is not the approved version | List | Approved list | F |
| SUP-06 | Makers, certificates and safety manuals are not at hand for the version in use | Ask for them | Stored with the project | P |

## AIR: AI, API, IoT and edge at the border

For security, safety. Asked once, for the whole system. OWASP Top 10 for LLM Applications: LLM03:2026 Excessive Agency. OWASP Top 10 for Agentic Applications: ASI02 Tool Misuse and Exploitation. PLC Security Top 20 V1.0: 14 Restrict third-party data interfaces. Other standards: IEC 61511-1:2016 clause 9 Allocation of safety functions to protection layers

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| AIR-01 | AI agent, tool server or script can write into the safety system, a bypass or a force | Follow each way | No way. Always a finding | F |
| AIR-02 | AI wrote or converted safety logic, cause and effect or a test, and nobody read it | Ask who made each part | Person writes the requirement. AI version is compared and tested as if a stranger had written it | P |
| AIR-03 | AI says that a function may be bypassed or a test may be skipped | Look for such advice | Only a person decides | F |
| AIR-04 | Value of a wireless or IoT sensor decides in a safety function | Follow each input | Only if it is certified and in the analysis | F |
| AIR-05 | Virtual or soft safety controller shares a computer without a certificate for that | Read the certificate | Only as certified | F |
| AIR-06 | Dashboard, cloud or remote tool shows safe although it has no data | Cut it on the bench | Shown as unknown | F |
| AIR-07 | AI is a tester or reviewer of logic that the same AI wrote | Compare the names | Another one, and a person decides | P |

## VAR: Safety variants of standard products

For safety, quality, security. Asked once, for the whole system. Other standards: IEC 61511-1:2016 clause 11 SIS design and engineering

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| VAR-01 | Standard controller or module stands where the safety variant is required | Compare order numbers with the approved list, and with a photo | Order number on the drawing, checked at each replacement | F |
| VAR-02 | Safety module is used, but set up or wired as a standard one | Read its settings and wiring | Settings and check sum on the sheet | F |
| VAR-03 | One module has safe and standard channels, and a safety function uses a standard one | Follow each channel | Channel list with safe or standard | F |
| VAR-04 | Weakness of the standard family is known, and nobody asked if the safety variant has it, too | List of notices for both | Answer of the maker for each | F |
| VAR-05 | Firmware or tool update of the standard part changes what the certificate of the safety part covers | Compare versions with the certificate | Both on the approved list | F |
| VAR-06 | Standard and safety program share accounts, web server, ports or memory card | Read the settings | Listed as shared, tested as one border | F |

## POW: Electrical protection

For safety, quality, security. Asked for each function in these areas: power, rotating. MITRE ATT&CK for ICS: T0837 Loss of Protection; T0838 Modify Alarm Settings

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| POW-01 | Setting in the relay differs from the approved coordination study | Compare all setting groups with the study | Compare after each load, and at each maintenance test | F |
| POW-02 | Wrong setting group is active for this operating mode or switching state | Read the active group in each mode | Group changes with the mode, and is shown | F |
| POW-03 | Trip coil, breaker or battery failed, and the relay has nobody to tell | Read trip circuit monitoring and the last breaker test | Monitored trip circuit, alarm, tested battery | P |
| POW-04 | Backup protection is missing, or shares transformer, battery or trip coil with the main one | Follow both ways on the drawing | Second way with own parts | F |
| POW-05 | Generator or turbine protection is left out of a trip chart | Compare the relay outputs with the chart | One chart for electrical and mechanical trips | F |
| POW-06 | Arc flash maintenance mode does not switch on, or stays on or off without notice | Read the switch, the relay and the display | Shown at the switch, on the list before work begins | F |
| POW-07 | Battery room or UPS: loss of ventilation, high temperature or gas has no function behind it | Ask for the requirement of each | Detection, ventilation proof and shutdown | P |
| POW-08 | Transfer or synchronizing can connect two sources in the wrong moment | Bench or window, with test voltages | Independent sync check, and an interlock | B |

## BLD: Buildings and life safety

For safety, quality. Asked for each function in these areas: building. Other standards: NFPA 72 National Fire Alarm and Signaling Code

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| BLD-01 | Fire, smoke and access control want opposite things from one door, damper or fan | Each demand, also together, with the building staff | Order of priority in the chart. Life safety first | B |
| BLD-02 | Smoke control does not reach its state within the time, or no feedback proves it | Time and position of each damper and fan | Feedback for each part, tested regularly | B |
| BLD-03 | Building automation can hold a fan, damper or door against the fire system | Follow the wiring and the commands | Fire system wins in hardware | F |
| BLD-04 | Elevator safety chain, recall or brake is tested by nobody who is allowed to | Ask for the last inspection | Inspection by the authorized person only | P |
| BLD-05 | Emergency power does not carry the life safety loads, or not long enough | Load test, with the owner | Test with real load, as the code says | B |
| BLD-06 | Refrigerant or gas detection raises an alarm only, where shutdown or ventilation is required | Compare the chart with the requirement | Alarm, ventilation and shutdown levels | S |
| BLD-07 | Door lock keeps people in when power, network or controller is gone | Ask for the state without power | Free way out without any controller | P |

## MOV: Robots, vehicles, cranes and conveyors

For safety, quality. Asked for each function in these areas: moving, machine. Other standards: ISO 13849-1:2023 Safety of machinery. Safety-related parts of control systems. Part 1: General principles for design; IEC 60204-1:2016 Safety of machinery. Electrical equipment of machines. Part 1: General requirements

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| MOV-01 | Safety zone, speed or force in the robot differs from the risk assessment | Compare parameters and check sum with the sheet | Signed parameters, compared after each change | F |
| MOV-02 | Mobile robot uses the wrong protective field for its speed, load or direction | Each speed and each turn, at standstill first | Field follows measured speed, not the command | S B |
| MOV-03 | Load, trailer or tool changes stop distance or reach, and the settings stay | Measure with the largest load | Limits for the worst load | B |
| MOV-04 | Crane or hoist: overload, limit switch or slack rope is missing in one mode | Each mode, with test signals | Same limits in all modes | S B |
| MOV-05 | Emergency stop of one vehicle, line or crane does not reach the others in the same zone | Each stop, and look at the neighbors | Zones with their stops on the chart | B |
| MOV-06 | Pull cord or guard on a long conveyor is out of reach, or was moved | Walk down | List with position and photo | P |
| MOV-07 | Remote control: lost radio leaves the last command | Lost link in each state | Stop within the time of the requirement | S |

## TRA: Rail, tunnels and airfields

For safety, quality. Asked for each function in these areas: transport. 

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| TRA-01 | Work on signaling, interlocking or airfield safety without the person whom the rules name | Ask who is authorized | Specialist and authority decide. This skill prepares questions only | P |
| TRA-02 | Route, point or signal chart differs from the version in use | Compare both, line by line | One controlled version | F |
| TRA-03 | Tunnel: ventilation, fire detection and traffic stop were never tested together | Ask for the last full exercise | Full exercise, with everybody who acts | P |
| TRA-04 | Fallback mode without the interlocking has no written limits | Read the procedure | Written limits for speed, traffic and time | F |
| TRA-05 | Change at the interface between two operators was not tested from both sides | Compare the records of both | Joint test | P |

## WAT: Water, pipelines, storage and laboratories

For safety, quality. Asked for each function in these areas: water. Other standards: IEC 61511-1:2016 clause 10 SIS safety requirements specification; IEC 61511-1:2016 clause 12 SIS application program development

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| WAT-01 | Overfill protection stops the pump and leaves gravity flow open, or the other way around | Chart for each source of flow | All sources in the chart | S |
| WAT-02 | Fast valve or pump trip makes a pressure wave that the function does not count | Compare the closing time with the study | Closing time in the requirement | S |
| WAT-03 | Dosing goes on without flow, or by a value that stands still | Follow the permissives of each dosing pump | Proof of flow, limit by time and volume | F |
| WAT-04 | Toxic gas detection does not stop the source and start the ventilation as required | Chart, also with one detector gone | Independent of the process control | S |
| WAT-05 | Fume hood, exhaust or room pressure is lost, and the source stays on | Loss of flow on a test, with the laboratory | Flow proof, alarm and source shutoff | B |
| WAT-06 | Tank level for overfill protection comes from the same gauge as the stock figures | Follow both to the sensor | Own sensor | F |
| WAT-07 | Leak or line break detection has no tested way to a safe shutdown | Ask for the last test | Tested way with times for each station | P |

## NON: Safety without a program

For safety, quality. Asked for each function in these areas: mechanical. Other standards: IEC 61511-1:2016 clause 16 SIS operation and maintenance

| ID | Must never be so | How it is tried or found | What prevents it | Way |
|---|---|---|---|---|
| NON-01 | Relief valve, rupture disk or vent is blocked, isolated or late for its test | Walk down, compare with the register | Locked open, on the list, with date | P |
| NON-02 | Mechanical interlock or key exchange can be passed, because a second key exists | Count the keys, and look at each lock | Keys controlled by one person | P |
| NON-03 | Hardwired relay chain was changed, and the drawing was not | Wire by wire against the drawing | Drawing corrected before the next start | P |
| NON-04 | Pneumatic or hydraulic trip: filter, vent or drain is blocked | Look at each vent, and time the movement | In the maintenance plan | P |
| NON-05 | Speed, pressure or temperature switch does not switch at its set value | Calibration, up and down | As found and as left recorded | B |
| NON-06 | Trip amplifier or safety relay has other settings than the sheet | Photo of each setting | Sealed and on the list | P |
