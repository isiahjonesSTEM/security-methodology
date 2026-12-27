# What looks right and is wrong

The same few conditions hide in every language and interface, each in another dress. Use this when you read logic, code or an interface by hand. The IDs lead to the test: `never_list.py library PAIR-01`.

## Ladder Diagram (LD)

| Looks like | What happens | See |
|---|---|---|
| Two rungs, each right, with the same coil | The last one wins. The interlock in the first has no effect | WRITE-01 |
| Set in one routine, reset in another | The routine with the reset is not called in one mode | WRITE-02, WRITE-03 |
| A contact of its own output across start | It starts by itself if the output is kept over a power loss | START-01 |
| An interlock contact in the open rung, none in the close rung | One direction is locked, the other is not | PAIR-01, PAIR-02 |
| A normally closed contact for a stop button that is wired normally closed | It is read twice inverted, or a broken wire looks like not pressed | TRIP-07 |
| A counter without a one-shot | It counts in every scan while the contact is on | TIME-02 |
| A rung that somebody made always false | The logic behind it is dead, and nobody sees that in operation | WRITE-06 |

## Function Block Diagram (FBD)

| Looks like | What happens | See |
|---|---|---|
| A loop drawn back to an input | It uses the value of the last scan. The order of the blocks decides, and moving a block changes it | TIME-04 |
| `ENO` or an error output that is connected to nothing | The block failed, and its old value goes on | VALUE-01, LINK-05 |
| Two blocks into one output, joined by a line | Only one is taken, or both are joined by OR | WRITE-01 |
| A selector between auto and manual | The output jumps, or old demands wait in the other branch | VALUE-12, STEP-08 |
| A limit block after the integrator | The integrator behind it goes on adding up | VALUE-13 |

## Structured Text (ST)

| Looks like | What happens | See |
|---|---|---|
| `IF a THEN x := TRUE; END_IF;` | A latch without a way off | WRITE-02 |
| `CASE` without `ELSE` | A step number that is not there does nothing, for ever | STEP-01, STEP-02 |
| `IF Level = 50.0` | It never comes true | VALUE-09 |
| `a / b` with whole numbers | The rest is cut off, and zero stops the controller | VALUE-08 |
| A timer inside `IF` | It stands still when the branch is not taken, and still says done | WRITE-03 |
| `WHILE` that waits for an input | The input is not read again in this scan. The watchdog ends it | START-06 |
| `RETURN` at the top for a mode | Everything below keeps its last values | WRITE-03 |
| `INT` for milliseconds, tenths or totals | It becomes negative after 32,767 | VALUE-08, VALUE-15 |
| An index from a screen | Another value is overwritten | VALUE-16 |

## Sequential Function Chart (SFC)

| Looks like | What happens | See |
|---|---|---|
| Action qualifier `S` | It stays on after the step, until somebody writes `R` | WRITE-02 |
| Two ways out of a step that can be true together | The standard takes the first. OpenPLC and Beremiz take both, and two steps are active that exclude each other | STEP-01 |
| An action that counts or adds | Some platforms run it once more after the step has ended | TIME-02 |
| A transition that asks only for a feedback | Without it, the step never ends | STEP-02 |
| Two branches with one transition each | One goes on, the other is forgotten | STEP-06 |
| Two transitions that can be true together | The left one wins, or both, depending on the maker | STEP-01 |
| No step for stop and abort | Outputs of the last step stay | STEP-04 |

## Instruction List (IL)

It was removed from IEC 61131-3 in 2025, and many plants still run it.

| Looks like | What happens | See |
|---|---|---|
| A jump over a block | Its outputs and timers keep their last state | WRITE-03 |
| An accumulator that is used after a call | It holds something else now | VALUE-01 |
| `S` and `R` far apart | A latch without a sure way off | WRITE-02 |

## Vendor blocks, IEC 61499 and safety logic

| Looks like | What happens | See |
|---|---|---|
| A motor block with its interlock input left open | It counts as released | TRIP-01 |
| A block whose version changed with the library | Another default, other limits | LIFE-08, START-08 |
| Events that arrive in another order | The value of one and the event of another | TIME-04, TIME-03 |
| A standard signal used in the safety program | The protection is only as good as that signal | TRIP-05, TRIP-09 |
| A safety block that is reset automatically | The machine starts when the door closes | TRIP-02, TRIP-03 |

## Protocols and signals between devices

| Looks like | What happens | See |
|---|---|---|
| A register number from the manual | It starts at 1 there, and at 0 in the message | LINK-02 |
| Two registers for one number | High and low word are swapped, or read at two moments | LINK-02, TIME-03 |
| A value that arrives every second | The gateway repeats its last one, and the device is dead | LINK-01 |
| A write with an answer | The gateway answered, not the device | LINK-05 |
| A command bit instead of a pulse with a number | It is lost, or acts twice | LINK-03 |
| Broadcast to all stations | Nobody answers, and one did not hear it | LINK-05 |
| A second master for a test | Both write | LINK-07, PAIR-06 |
| "Hold last value" as default | A lost line looks like a quiet plant | TRIP-07, LINK-06 |

## Where PLC, IoT, API and AI meet

| Looks like | What happens | See |
|---|---|---|
| A smart sensor instead of a wired one | It sleeps, updates itself, and speaks through a cloud | MEET-04, MEET-06, MEET-08 |
| A PLC with an API of its own | Every program that reaches it can write every tag | MEET-02, LINK-08 |
| A container beside the control program | It takes the time of the scan | MEET-03 |
| Low-code flow between broker, database and controller | Nobody checks range or age, because every box is simple | MEET-01, LINK-01 |
| Advice from a model, and "accept all" | After a week, nobody reads it | AI-02, MEET-01 |
| A model that learns from the values it changed | It proves itself right | MEET-05 |
| PLC code from an assistant | It compiles, and has no answer for a broken wire. It may name a block that does not exist | AI-04 |
| A service account for everything | The log cannot say if it was a person, a script or an AI | MEET-07 |
| Status 200 from a gateway | It has the message. The device may not | LINK-05 |
| A queue that never loses anything | It delivers the stop command tomorrow | LINK-04 |
| Each part has a certificate | Nobody tried them together | MEET-09 |

What an API, application, model, agent or device does wrong by itself belongs to its own skill.

## Screens, scripts and alarms

| Looks like | What happens | See |
|---|---|---|
| A green valve | Green is the command, not the valve | SEE-01 |
| An input field with limits | The controller takes any number from another tool | SEE-08, VALUE-06 |
| A script that waits before it sends stop | The screen was closed, and the stop never comes | SEE-08 |
| An alarm with a long delay | It was the only way to stop the flood | SEE-04, VALUE-11 |
| A copied picture | One button still belongs to the other pump | SEE-03 |

Conditions from code in C or Python, such as memory errors, belong to the skills of these languages. The rules of MISRA C and SEI CERT C that come closest are in [`coding-standards.md`](../../../Programming_Languages/c-security-defect-testing/references/coding-standards.md).
