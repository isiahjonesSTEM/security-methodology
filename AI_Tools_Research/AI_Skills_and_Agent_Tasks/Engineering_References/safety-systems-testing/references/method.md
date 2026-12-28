# Method

## The question

A safety function is right if it brings the unit to its safe state **every time, in time, and also when something is wrong**. Wrong can mean: a part failed, somebody bypassed it, the control system does the opposite, power went away, or somebody outside changed a value. The effect is the same, so all of them are looked at together.

A function is a chain: process, sensor, input, logic, output, final element, process. It is as good as its weakest part. That is why a clean search of the logic never closes a function.

## Four ways of looking

| Way | Letter | What it does | What it is worth |
|---|---|---|---|
| Compare | F | Requirement, chart, set values, versions, times, tests and state against each other | Finds what does not fit. Says nothing about whether the source is true |
| Search | S | Tries every input in every state of the logic, scan by scan | `HAPPENS` is certain for the logic. `no way in logic` holds for the logic that was read, and nothing else |
| Test | B | Somebody or an AI tries it on real equipment under a signed order | The only proof that wires, parts and movement do it |
| Person | P | A person shows a document, a place or a practice | As good as the evidence that is attached |

Most checks need more than one way. A check that needs both a search and a bench stays open until both were done.

## The states of a check

| State | Means |
|---|---|
| problem | It was found. It stays until it was looked at again |
| tested | It was tried on real equipment, and did not happen |
| searched | No way in the logic. The bench has nothing to add, or was not asked for |
| stands by | One way is done, and another one is still missing |
| shown | A person or a file showed it, with evidence |
| old | It was right before a change. It has to be repeated |
| accepted | The functional safety person decided for a limited time |
| open | Nobody has looked |

## The search

It is the search of `plc-logic-engineering`. Inputs that are compared with a limit get values below, at and above it. Each comparison needs only one value for each of its answers, so this skill gives fewer values and loses none of the answers. The evals compare both on random logic.

Bypassed demands are not reported as failures of the trip, because a bypass is allowed to do that. They are looked at in the group BYP: is there a time limit, an alarm, one at a time?

What the search does not know:

- **Blocks of a maker.** Certified blocks for votes, muting or two-hand control are closed. Logic behind them is `not looked at here`.
- **Hardware behavior.** Diagnostics of the I/O, passivation, watchdogs and the switch over of a redundant pair are tested on the bench.
- **Time below one scan,** and the time of networks and devices.

## The response time

It adds the slowest sensor of the function, the logic (`logic_s`: filter, two scans, network with its repeats), outputs and the slowest final element. It compares the sum with the requirement, and the requirement with the process safety time. More than half of the process safety time is a question, because sensor, plant and people need the rest.

The sum is only as good as its times. Times from a data sheet are for a new part. The bench measures the real one from the sensor to the end of the movement.

## The failure numbers

For each stage with its vote, by two ways that do not share code:

1. The simplified equations, with common cause (`beta`), diagnostic coverage of the proof test, repair time and life.
2. Following the years: the failure probability of each channel over time, with each proof test, and the average of it.

If they are apart by more than a little, one of the inputs is outside of what the equations are good for. Then somebody calculates it with a qualified tool.

- `lambda_du` is the rate of dangerous undetected failures for each hour. It comes from the certificate or from your own records, with the source in `note`. Never from memory.
- `coverage` is the part of these failures that the proof test really finds. A partial stroke does not find what only a full one finds. What it does not find grows until the end of `life_years`.
- The band says what the number fits. **It is no integrity level.** That also needs the systematic side, the hardware fault tolerance, the software, the people and an assessment.

## Always a finding

Eleven things are findings, whatever the reason. The functional safety person looks at each one, and is the only one who can accept it: in writing, with a reason and evidence, for at most one year. It stays in the report with the name.

## Who decides

| Step | Who |
|---|---|
| The list of functions, and what has no place here | Functional safety person |
| Order, mode and cases for real equipment | Functional safety person, with the owner and the leader |
| Access and misuse | Security person, and the functional safety person if a protection is touched |
| Who tests whom | Quality person |
| Close a safety item, or let the AI close or retest it | Functional safety person, each time |
| Accept what is always a finding | Functional safety person only |
