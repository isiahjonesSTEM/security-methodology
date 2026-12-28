# Method

## From an open question to a closed point

| Step | Example |
|---|---|
| Point of another skill | Can a setpoint outside of its limits reach the output? |
| Feature | Setpoint, 0 to 100, over Modbus |
| Case | Send 101 |
| Expected answer | Refused |
| What really happened | Output at the terminal, read by an I/O box, did not change |
| Result | Pass, on version 2.1 of a spare |
| Closed | By a person, when all cases of the point hold |

## Places, and what is shown first

Running production is no place here. The tool refuses it, and also each address that stands in the table `plant`.

| Place | On top of the proofs for each device |
|---|---|
| `lab` Test lab or bench | nothing |
| `spare` Approved spare production device | `replaceable` |
| `backup` Real backup system | `released`, `cover` |
| `zone` Planned stop or test zone | `safe-state`, `permission` |
| `copy` Copy or simulator | only `separated`. It never closes a point |
| `maintenance` Production maintenance window | `window`, `safe-state`, `cover` |
| `preprod` Pre-production, factory or staging | `not-live` |

| Proof | What is shown | Holds for | Needed for |
|---|---|---|---|
| `separated` | Nothing running can be reached from here, and the device cannot be reached from there. Tried from both sides: network, fieldbus, serial, radio, remote access, power | 2 days | each run |
| `stop` | A person cut it off by hand, and it stopped. Modes A and B: at the device. Mode C: from where the person is, without the AI or the tool | 1 day | each run |
| `label` | Label, serial number and slot were read at the device, and agree with the order | 30 days | devices without `identify` |
| `saved` | Program, settings and live state are saved: mode, forces, bypasses, sessions, counters, retained values, time, alarms | 7 days | classes write and risky |
| `as-used` | Watchdogs, limits, alarms and protections are on, as in use | 30 days | classes write and risky |
| `normal` | Normal behavior was measured without test load | 30 days | classes write and risky |
| `energy` | Voltage, pressure, stored energy, heat and moving parts are known, and people are protected | 7 days | classes write and risky |
| `way-back` | The way back was tried, with time and people | 90 days | class risky |
| `replaceable` | It is not needed as a replacement now, and another one is there | 7 days | its place |
| `released` | The backup is out of its duty, and its takeover is locked | 1 day | its place |
| `cover` | Somebody or something else covers the mission or protection until the end time | 1 day | its place |
| `safe-state` | The process is in a safe state, and stays there | 2 days | its place |
| `permission` | The owner allowed this zone or stop, with its last point to turn back | 2 days | its place |
| `window` | The maintenance window is approved, with a start and an end time, and a way to abort to a safe state before it ends | 1 day | its place |
| `not-live` | The system is confirmed not in production: not connected to a live process, and nothing relies on it | 1 day | its place |

A proof counts when it was tried or seen. Paper is recorded, does not count, and is a finding. It ends when its days are over, and when device, place or link changes. After a change of the software, state and normal behavior are saved again.

## The order

Owner and leader sign. With a protection, the functional safety person signs, too, for the mode and for every case. It takes different people. The signature stands on the order, its devices, their addresses, and each risky and intrusive case. If one of them changes, it is signed again. A new case of the class read or write does not need a new signature, because its limits are already in the order. This is what makes volume and retests fast.

The order names which classes may run: `read`, `write`, `risky`, and `intrusive`. **Intrusive cases run only when the order lists `intrusive`,** and only in a lab, on a spare, on a backup, in a test zone, on a copy, in a production maintenance window, or in pre-production. A maintenance window is the real production device while the process is down, in a safe state, with energy and moving parts under control and people protected. Its outputs move something real only after a named person authorized it with `decide REAL`, and somebody else compares the device before it goes back into service. Running production is never a place.

| Limit | Means | If empty |
|---|---|---|
| `per_second` | Messages a second to one device | 20 |
| `sends` | Messages to one device in one run | 1000 |
| `together` | Connections at once | 1 |
| `seconds` | Length of one run | 300 |

**Guards** are readings that must not change: an output next to it, a pressure, a mode. They are read before the first step and after each case. If one moves, every device stops.

## What stops a run

| What | Then |
|---|---|
| Somebody uses `stop`, or the time is over | It stops before the next message |
| Another device answers than the approved one | Nothing is written. A person looks, with `resume` |
| The device does not answer any more after a case | The case fails, this device stops, the others go on. Power, update, failure and lost connections get 30 seconds to come back |
| A guard moves | Everything stops |
| The tool itself has a fault | This device stops. That is no result of the device |

The stop of the tool works through the tool. **The cut-off of the person does not:** a switch, a relay or a cable, tried before each day of testing.

## Results

| Result | Means |
|---|---|
| `pass` | Answer and effect are as expected, and somebody or something looked at another place than the answer |
| `fail` | One of them is not |
| `unclear` | A refusal was expected, and nothing came back. Or nobody could see what happened |
| `unseen` | The answer is right, and nobody looked |
| `stopped`, `not-sent` | Not tried. That is no pass |
| `flaky` | It failed before, and passes now without any change |
| `old` | Device, interface or case changed after it |

Each try stays in the record. Reading does not need a second look, because nothing should change.

## Retest and closing

`change` names devices, fixed cases, touched interfaces and the new version. If nobody says what it touches, everything on these devices runs again. `retest` puts what failed first, then what is touched, then the neighbors.

A point can close when each of its cases passes, on the version in use or with the difference written down, not on a copy, on each model that the point names, and when the neighbors of a fix hold. A person closes it, also many at once. The person names the points that were looked at: at least one in ten, each one that failed before, and each one of a protection. A later change opens it again.

## Causes

A cause is shown by two cases in the same place and state: with it, the problem comes. Without it, it does not come. One of them alone proves nothing. The third case is the fix.

## Going deeper: intrusive cases

Dynamic testing is intrusive by nature. It does not stop at a wrong value that is refused. When a case shows a weakness, it goes deeper to confirm what the weakness really reaches: it reuses a session, repeats or changes a message, injects a value, sends malformed frames, or floods an interface to its own limit. These are the intrusive cases, and they are part of this skill.

What keeps them safe is not holding back, but the frame around them:

- They run only when the order lists the `intrusive` class, signed by the owner and, for a protection, the functional safety person.
- They run only on a lab device, a spare, a released backup, a copy, in a test zone, in a production maintenance window, or in pre-production. Never on running production.
- They use a harmless marker, such as a value that stands out and does nothing. No real payload, and no real secret where a marker would do.
- A person can cut it off at any moment, and the always-a-finding rules still hold: the device cannot reach running control, a protection or a plant address, and nothing runs outside the order. Where the test needs real output movement, a named person authorizes it in that place with `decide REAL` (the owner, or the functional safety person for a protection); an output that moves when nobody ordered it is still a finding.
- One weakness at a time. The case does not chain further than the order allows.
- Nothing is left that could be used later: no account, key, rule, file, force or open way. The weakness is written down in words, not kept as a working exploit.
- The report says what the weakness reaches and what it means. No exploit, payload or tool to repeat it goes into the report or the repo.
