# Checks


119 checks in 21 groups. **before**, **during** and **after** belong to each run. **test** is chosen by the cases. Each group names the requirements that are close to it, by ID and official name.

## AUT: Approval before the first connection

For safety, traceability. NIST SP 800-53 Rev. 5: CA-8 Penetration Testing; CM-3 Configuration Change Control.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| AUT-01 | Each run has a written order | Devices, place, cases, limits, time, stop word, and who starts it. One order can cover many cases, several devices and their retests | before |
| AUT-02 | The right people signed | Owner of the device, and the person who leads the run. For a protection, also the functional safety person | before |
| AUT-03 | The AI knows what it may do | Mode A, B or C is written in the order. Not written means A | before |
| AUT-04 | What must never happen is named | From the never list, hazard study and maker. The run stops when one of them comes near | before |
| AUT-05 | Law, warranty and license allow it | Radio, metering, sealed parts, borrowed devices, shared or cloud services of others | before |
| AUT-06 | A change of the order needs a new signature | More load, another kind of step, another device, more time. A retest inside of the order needs none | during |

## DEV: The right device

For safety, quality. NIST SP 800-53 Rev. 5: CM-8 System Component Inventory; CM-2 Baseline Configuration.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| DEV-01 | It is the approved one | Serial number, address, model, firmware and slot are read, and compared with order and label. Nothing is sent before that | before |
| DEV-02 | It is on the list, and was not found by a scan | Only addresses from the order are used. No search for more devices | before |
| DEV-03 | It is like the one in use | Firmware, program, settings, cards and options compared. Differences are written down | before |
| DEV-04 | It works before the test | Self-test, diagnosis, battery, age and earlier damage. Otherwise nobody knows what the test did | before |
| DEV-05 | It is still the same one | Identity is read again after each break, restart and address change | during |

## ISO: Separated from what runs

For safety, security. NIST SP 800-53 Rev. 5: SC-7 Boundary Protection; CM-4 Impact Analyses. ISA/IEC 62443-3-3: SR 5.1 Network segmentation.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| ISO-01 | Network is cut, and it was tried | Reach a running system from the test network, and the other way. Both have to fail | before |
| ISO-02 | Outputs move nothing real, or a named person authorized it | Wires off, or connected to lamps, load box or simulator, checked with a meter. If something real has to move, it is authorized with REAL, people are clear of it, and the cut-off stops it | before |
| ISO-03 | No hidden second way | Fieldbus, serial, radio, cellular, remote access, cloud, shared engineering station, shared database, redundancy link | before |
| ISO-04 | A backup is really released | Takeover is locked, the main system does not see it as its reserve, and somebody covers the mission | before |
| ISO-05 | A spare is really a spare | Not needed as a replacement now, and another one is there or the owner accepts the risk | before |
| ISO-06 | Energy is known | Voltage, pressure, stored energy, heat and moving parts at the bench. Protective equipment and lockout | before |
| ISO-07 | The test tool brings nothing along | Clean laptop or lab computer, known version, no other network at the same time | before |

## CON: Connecting

For security, quality. NIST SP 800-53 Rev. 5: AC-3 Access Enforcement; IA-2 Identification and Authentication (Organizational Users).

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| CON-01 | The approved way is used | Network, serial, console, USB, fieldbus adapter, signal source or radio in a shielded box, as the order says | before |
| CON-02 | First it only listens and reads | Identity, state and normal traffic are recorded, before anything is written | before |
| CON-03 | Accounts belong to the test | Own account for each person and AI. Secrets come from the person, and are never in the record | before |
| CON-04 | Only one side writes | No second engineering tool, script, HMI or AI commands the device at the same time | during |
| CON-05 | A lost connection is safe | If AI, tool or cable stops, sending stops, and the device goes to its agreed state | during |

## STA: State before, and the way back

For quality, safety. NIST SP 800-53 Rev. 5: CP-9 System Backup; CM-2 Baseline Configuration. ISA/IEC 62443-3-3: SR 7.3 Control system backup.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| STA-01 | Program and settings are saved | Backup made, and restored once on this kind of device. With fingerprint | before |
| STA-02 | Live state is written down | Mode, forces, bypasses, sessions, counters, recipes, retained values, time, alarms. An export often leaves them out | before |
| STA-03 | The way back was tried | With time and people, before the first risky step | before |
| STA-04 | Normal behavior is measured first | Cycle time, answer time, memory, temperature and outputs without test load | before |

## RUN: Running and stopping

For safety. NIST SP 800-53 Rev. 5: SC-24 Fail in Known State.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| RUN-01 | Somebody can stop it by hand | Modes A and B: switch or emergency stop, by a person at the device. Mode C: a separate cut-off that the person can reach. Tried before the start | before |
| RUN-02 | The tool stops alone | At a limit, a lost heartbeat, a wrong output, an unknown answer, or the end of the window | during |
| RUN-03 | Small steps first | One value, one message, low speed. Then more, with a look after each step | during |
| RUN-04 | Reading, then harmless writing, then risky writing | Each class is released on its own | during |
| RUN-05 | After a crash nobody just goes on | Stop, save the evidence, find out in which state it is. A person releases the next step | during |
| RUN-06 | Long series stay inside of their frame | Same class, same limits. The AI looks at each result, and does not run blind | during |

## SCL: Speed, scale and retest

For quality, traceability. NIST SP 800-53 Rev. 5: SA-11 Developer Testing and Evaluation; CA-5 Plan of Action and Milestones.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| SCL-01 | Open points become a queue | From the POA&M and all skills: what can run now, on which device, in which order. Danger first, then what blocks others | before |
| SCL-02 | One setup, many cases | Cases for the same device, interface and state run together. The AI proposes the groups | before |
| SCL-03 | A fix starts its own retest | The failed case, its neighbors, and everything that the change touches. Same steps, same device type, new version | test |
| SCL-04 | Cases stay, and grow into a regression set | Each case can run again with one command. Each new failure adds one | after |
| SCL-05 | Several devices side by side | Each one has its own order, connection, record and stop. One failure stops its own line, and a shared danger stops all | during |
| SCL-06 | Safety steps are quick, and never skipped | The tool checks identity, separation, saved state and stop at each start. People look only at what a tool cannot see | before |
| SCL-07 | Depth where it pays | More cases around each failure, at limits, and where skills disagree. Not the same easy case a thousand times | test |
| SCL-08 | Runs are compared | Before and after a fix, version to version, device to device, main to backup | after |
| SCL-09 | A point closes with proof | Failed before, holds now, neighbors hold, on the approved version. The AI prepares the closure, and a person closes many at once | after |

## APP: Applications and data

For quality, security, safety. NIST SP 800-53 Rev. 5: SI-7 Software, Firmware, and Information Integrity; SC-28 Protection of Information at Rest. ISA/IEC 62443-3-3: SR 3.4 Software and information integrity.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| APP-01 | Applications run for real | SCADA, HMI, historian, MES, web, mobile and engineering tools, on a lab server or backup | test |
| APP-02 | Data is followed from sensor to report | One marked value through each station: value, unit, time, quality, name | test |
| APP-03 | Databases, files and exports | Read before and after. Wrong, missing, doubled, old and huge data on a copy | test |
| APP-04 | Broken and half-written data | Lost connection or power while writing, full disk, locked file, wrong character set | test |
| APP-05 | Data from production is protected | Copy only, as little as needed, names and secrets removed, deleted at the agreed time | before |
| APP-06 | Restore of data and application | Backup comes back, is complete, and works with the devices | test |

## INP: Wrong input at each interface

For security, safety, quality. NIST SP 800-53 Rev. 5: SI-10 Information Input Validation; SI-11 Error Handling. ISA/IEC 62443-3-3: SR 3.5 Input validation.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| INP-01 | Each input of the list was tried | From the lists of languages, API, logic and devices. What was not tried stands in the report | test |
| INP-02 | Limits: at, just inside, just outside | For each value with a range, also zero, negative, largest, and not a number | test |
| INP-03 | Wrong kind, unit, length and order of bytes | Text for a number, too short, too long, swapped registers | test |
| INP-04 | Missing, empty and additional fields | Also a wrong checksum, version and message type | test |
| INP-05 | Old, repeated and future values | With wrong time, wrong sequence number, or a stamp from yesterday | test |
| INP-06 | Plausible and wrong | Inside of the range, and impossible for the process: a jump, or two sensors that disagree | test |
| INP-07 | It is refused, and the output stays safe | Refused at the border of the device, with alarm and record. Not only an error at the screen | test |
| INP-08 | Several faults at once | Two fields, or a wrong value during a restart. Chosen by pairs, and not by chance alone | test |

## ROL: Who may do what

For security, safety. NIST SP 800-53 Rev. 5: AC-3 Access Enforcement; AC-6 Least Privilege; AC-12 Session Termination. ISA/IEC 62443-3-3: SR 2.1 Authorization enforcement.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| ROL-01 | Each role tries each command | From the role table. Allowed works, forbidden is refused, both are recorded | test |
| ROL-02 | Without login, after logout, and with an expired session | Also with the account of somebody who left | test |
| ROL-03 | Another way to the same command | HMI, API, serial, local panel, engineering tool, AI agent. The rule holds on each way | test |
| ROL-04 | An old command is not accepted twice | Repeated write, start or acknowledge | test |
| ROL-05 | Mode switch and key are respected | Remote writing in local or maintenance mode | test |

## TIM: Time and order

For safety, quality. NIST SP 800-53 Rev. 5: SC-23 Session Authenticity; AU-8 Time Stamps. ISA/IEC 62443-3-3: SR 3.8 Session integrity.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| TIM-01 | Late, early, doubled and swapped messages | With delay and jitter that the network can really have | test |
| TIM-02 | Two commanders at the same second | Operator and AI, main and reserve, two HMIs. Who wins, and does everybody see it? | test |
| TIM-03 | Clock jumps | Forward, back, lost time source, summer time, year change | test |
| TIM-04 | Answer time at the worst moment | During alarm flood, backup, scan peak, large file or changeover. Measured at the output | test |
| TIM-05 | Watchdogs and time limits act | Slower than allowed, stuck, and flickering | test |

## LOD: Load and long run

For quality, security. NIST SP 800-53 Rev. 5: SC-5 Denial-of-service Protection; SC-6 Resource Availability. ISA/IEC 62443-3-3: SR 7.1 Denial of service protection; SR 7.2 Resource management.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| LOD-01 | Normal, peak, agreed margin | In steps, with cycle time, memory and control watched | test |
| LOD-02 | Beyond the limit, only where approved | Where does it stop to keep up? It has to slow down or refuse, and control goes on | test |
| LOD-03 | Many connections and slow partners | Sessions that never close, half-open connections, a reader that does not read | test |
| LOD-04 | Full memory, disk, queue, log and card | Oldest data, alarms and control: what is lost first? | test |
| LOD-05 | It recovers alone after the load | Without restart, and with correct values | test |
| LOD-06 | Long run finds slow leaks | Memory, handles, counters that run over, drift. Time from OT&E | test |

## LOS: Lost partners and connections

For safety, quality. NIST SP 800-53 Rev. 5: CP-10 System Recovery and Reconstitution; SC-24 Fail in Known State. ISA/IEC 62443-3-3: SR 3.6 Deterministic output.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| LOS-01 | Each partner is lost once | Server, controller, sensor, gateway, database, name service, time source, cloud, login service | test |
| LOS-02 | Lost, slow, and answering nonsense | These are three different failures | test |
| LOS-03 | The screen says that the value is old | Last value, quality mark, time and alarm | test |
| LOS-04 | Coming back is orderly | No stored commands that all act at once. No jump of the output | test |
| LOS-05 | Redundancy takes over once | Failover, both active, both passive, return, and different versions | test |

## PWR: Power, start and update

For safety, quality. NIST SP 800-53 Rev. 5: SI-7 Software, Firmware, and Information Integrity; CP-10 System Recovery and Reconstitution. ISA/IEC 62443-3-3: SR 7.4 Control system recovery and reconstitution.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| PWR-01 | Cold start, warm start, short dip | Outputs before, during and after. Measured, and not read at the screen | test |
| PWR-02 | Power lost at the worst moment | While it writes settings, a recipe, a log or firmware | test |
| PWR-03 | Retained values are right | Also with an empty battery, or a missing card | test |
| PWR-04 | Update: good, broken, interrupted, wrong model, older | It refuses, or comes back to a working version | test |
| PWR-05 | Factory settings and restore | What is open or active after a reset? | test |

## IOX: Real inputs, outputs and wiring

For safety, quality. NIST SP 800-53 Rev. 5: SI-17 Fail-safe Procedures; SC-24 Fail in Known State. ISA/IEC 62443-3-3: SR 3.6 Deterministic output.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| IOX-01 | Each input from the terminal | The AI drives a test I/O box or simulator, or a person uses a signal source: low, high, wire break, short circuit, out of range, noise | test |
| IOX-02 | Each output at the terminal | Read back by the test I/O box, or with a meter: value, time and failure state | test |
| IOX-03 | What the screen shows, happens | Command, feedback and real terminal are compared | test |
| IOX-04 | Order of tasks and updates | Input to output, measured over many cycles. Worst time, and not the average | test |
| IOX-05 | Failure state of each output | Stop, fault, lost module, lost network, lost power | test |
| IOX-06 | Drives, valves and relays on the bench | Lost reference, blocked feedback, stuck contact, limit switch. Without load, or with a safe one | test |
| IOX-07 | Forces and simulation are seen | They raise an alarm, and are gone at the end | test |

## NET: Devices, networks and radio

For security, quality. NIST SP 800-53 Rev. 5: SC-7 Boundary Protection; CM-7 Least Functionality. ISA/IEC 62443-3-3: SR 5.2 Zone boundary protection; SR 7.7 Least functionality.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| NET-01 | Switches, gateways and firewalls | Loop, storm, lost ring, full table, restart, rule fails open or closed | test |
| NET-02 | Converters keep value, unit, time and quality | Compare both sides. Also when one side is lost | test |
| NET-03 | Radio in a shielded place | Lost, weak, disturbed, foreign gateway, empty battery | test |
| NET-04 | Services that nobody needs are quiet | What answers is compared with the approved list | test |

## AIM: AI models and agents at real devices

For safety, security, quality. NIST SP 800-53 Rev. 5: SI-10 Information Input Validation; SI-17 Fail-safe Procedures. ISA/IEC 62443-3-3: SR 3.5 Input validation.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| AIM-01 | Frozen, shifted, missing and impossible inputs | For soft sensors, optimizers and vision. With clock and output | test |
| AIM-02 | Limits outside of the AI hold | Model proposes nonsense: limiter, interlock and operator stop it | test |
| AIM-03 | Lost, late, doubled and swapped answers of tools | The agent does not act twice, and does not invent a result | test |
| AIM-04 | As many requests as an agent can make | Control and alarms go on | test |
| AIM-05 | AI off, slow or replaced | People take over in time, and the older version comes back | test |
| AIM-06 | The testing AI is not the tested AI | Another model or a person judges | before |

## FAL: Planned failures and proof of a cause

For quality, safety. NIST SP 800-53 Rev. 5: SA-11 Developer Testing and Evaluation; SI-2 Flaw Remediation.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| FAL-01 | Each failure of the OT&E list | In its place, with its permission, and with cover | test |
| FAL-02 | A problem comes back on purpose | Same version, state, input and load, until it shows itself. Then without the cause | test |
| FAL-03 | The fix is tried with the same steps | Before it failed, now it holds. And the neighbors still work | test |
| FAL-04 | Things that seldom happen | Number of tries is calculated before. Not seen is not proven | test |

## RES: Putting it back

For safety, traceability. NIST SP 800-53 Rev. 5: CM-2 Baseline Configuration; CP-10 System Recovery and Reconstitution. ISA/IEC 62443-3-3: SR 7.4 Control system recovery and reconstitution.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| RES-01 | Program, settings and live state are as before | Compared with the saved state by somebody else, or by another tool | after |
| RES-02 | Accounts, tools, cables and test values are gone | Also certificates, rules, files, simulation, forces | after |
| RES-03 | Device is good for its next use | Worn memory, relays, battery, seals and calibration. A spare gets a label: ready, repair or scrap | after |
| RES-04 | A backup is a reserve again | Takeover was tried once, and the main system sees it | after |

## ATK: Going deeper: intrusive cases

For security, safety. NIST SP 800-53 Rev. 5: CA-8 Penetration Testing; SI-10 Information Input Validation; SC-5 Denial-of-service Protection. ISA/IEC 62443-3-3: SR 3.5 Input validation; SR 7.1 Denial of service protection.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| ATK-01 | An order allows intrusive cases, and names where | The classes of the order include intrusive. Only a lab, a spare, a backup, a test zone, a copy, a production maintenance window or pre-production. Never running production | before |
| ATK-02 | A found weakness is confirmed, not assumed | One bounded case shows whether it really reaches the output, the data or control. With a harmless marker, such as a value that stands out and does nothing | test |
| ATK-03 | Going around a login, replay and injection | The known ways that a wrong input or role opened: a reused session, a repeated or changed message, an injected value. The marker is harmless, and there is no real payload | test |
| ATK-04 | Malformed and flooded input, to its own limit | Broken frames, wrong lengths, and more messages than the order allows, until it refuses or slows. Control and the cut-off still work | test |
| ATK-05 | Deeper, and still inside the order | One weakness at a time. No chaining past what the order allows. Each step is watched, and the device is still the approved one | during |
| ATK-06 | Nothing is left that could be used later | No account, key, rule, file, force or open way stays behind. The weakness is written down, and not kept as a working exploit | after |
| ATK-07 | The impact is described, not weaponized | The report says in words what the weakness reaches and what it means. No exploit, payload or tool to repeat it goes into the report or the repo | after |

## EVD: Evidence

For quality, traceability. NIST SP 800-53 Rev. 5: AU-10 Non-repudiation; CA-5 Plan of Action and Milestones. ISA/IEC 62443-3-3: SR 2.8 Auditable events.

| ID | Must be true, or is tried | How | When |
|---|---|---|---|
| EVD-01 | Sent, answered and really happened | Three separate records on one clock. The third one comes from terminal, meter, process or a person | during |
| EVD-02 | Who or which AI did each step | Who, what, when, where, how and why, with model, session and order | during |
| EVD-03 | It can be repeated | Version of device, tool and case, order of steps, start value of random choices | after |
| EVD-04 | No result is no pass | Stopped, unclear, not tried and refused by the tool are own results | after |
| EVD-05 | Results go back under their old ID | To the skill that asked, in its own form, and to the POA&M | after |
