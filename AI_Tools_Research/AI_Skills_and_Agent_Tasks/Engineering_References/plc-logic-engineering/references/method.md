# Method

## Begin at the end

A list of vulnerabilities says what somebody could use. It does not say what would happen, and it is silent about everything that goes wrong without anybody. Most of what hurts people, product and plant is ordinary: a stuck valve, a wrong unit, a restart, a bypass that stayed. An attacker looks for the same places, because they work.

So the order is turned around:

1. What does this unit do, and what is the worst that can really happen?
2. Which states lead there? They must never happen.
3. What can bring them: a mistake, a failure, a person in a hurry, somebody on purpose? The answer changes the cause, not the state.
4. What prevents each one, and who tried to get past it?
5. What does that prevention share with the thing that it guards?

Vulnerabilities and patches still matter. They are one of the ways in question 3, and [`weakness-prevention`](../../weakness-prevention) handles them.

## Three sources for the list

- **The library:** states that are forbidden almost everywhere, by kind of element.
- **The people:** what is special here. Nobody else knows it.
- **The logic itself:** `look` finds pairs that look opposite, and names that sound like a bypass.

## What each result is worth

| Result | Says | Does not say |
|---|---|---|
| A way was found | The logic allows it | That the plant gets there. Check the way |
| No way in the logic | Every state of this logic was tried, on the time steps that are named | Anything about wiring, device, other writers, or numbers between the tried ones |
| Not seen in a search | It ended early, or never came near | That it cannot happen |
| Not seen in a recording | It did not happen then, or was shorter than the time between two rows | That it cannot happen |
| Somebody tried and could not | It holds on this device, in the tried ways | That there is no other way |

Only the last one, by somebody who did not build it, makes a condition `shown`.

## How the search works

`prove` reads the logic and builds a model of one scan. From the first scan on, it tries every combination of the inputs that can have an influence, and remembers each new state. Numbers are tried at zero, at the ends of their type, and just below, at and above each limit in the logic and the condition. A scan takes no time. Between two scans, time stands still, moves by one step, or jumps to where the next timer ends. In every state, the power can also be lost: only what is kept survives.

- **Physically impossible inputs are tried too,** such as open and closed at once. A broken wire or a wrong message makes them.
- **The shortest way comes first,** with the fewest inputs on.
- **A search that shows nothing says so.** If one part of the condition was never true, or a signal never moved, the names may be wrong.
- **For conditions that the plant decides,** such as a valve that does not answer, the question is the reaction. Give the signal `fault`. Then it searches for a case where the fault does not come in time.
- Whole numbers wrap when they are stored. The middle of a calculation is not cut, and controllers differ there.
- The reader was compared with the open-source compiler matiec: 300 random programs in Structured Text, and 300 random drawings or lists for each of ladder, FBD, SFC and Instruction List, more than 280,000 scans together, no difference. The comparisons are in the test kit.
- For charts, matiec does not follow the standard when several steps use the same variable, or for R on a named action. There, only the rules of the standard were used, and no second opinion was at hand.
- Random ladder programs were written in the formats of Rockwell, Siemens, Arduino, AutomationDirect Do-more and CLICK. They act the same.
- 600 published ladder programs of a research project on hidden attacks were compared with the Structured Text that was published with them. 569 act the same. In 31, that text has another order of rungs than the drawing, and with the same order they act the same, too.

## Interdependencies

A condition rarely stays where it is. `shared` compares the signals and the `depends` column of all elements. It shows what one supply, network, device or measurement takes with it, and names each protection that shares something with what it guards. A shared part is not always wrong. It can fail to the safe side. Functional safety shows that, or changes it.

`next` names the skills that go deeper: the logic language, the peripheral, the protocol, verification, validation, corrective action. Several of them do not exist yet. Then a person takes it.

## Chains

`shared` shows what fails together. `chain` shows what acts on each other. PLC programs, IoT devices, APIs and AI are no longer separate: an assistant writes the logic, a device sends its value through a cloud, a model changes a setpoint. Each part can be right, and the chain wrong.

The tool follows `feeds` from each AI, API, IoT device and edge program to the last element. For each way it lists the stated checks: who sent it, is it possible, how much and how fast, is it fresh, does a person release it. Two answers go on the punch list: a way on which nothing is checked, and a loop without a limit for the rate.

The other four skills of this family will add the inside of their parts to the same list. Their conditions then stand on the same way, and one test follows it from the first sender to the last device.

## After a correction

Search and test again. So does everything that shares a signal, a block or a supply with it. A correction of one condition often opens another: the valve that never gets both commands now gets none.
