# File formats

Lists are CSV or JSON. Dates are `2026-12-31`.

## Elements

| Column | Contents |
|---|---|
| `id`, `what`, `kind`, `consequence`, `built_by` | Required |
| `kind` | `valve`, `motor`, `pump`, `reversing`, `heater`, `tank`, `pair`, `source`, `redundant`, `group`, `mode`, `command`, `protection`, `sensor`, `setpoint`, `timer`, `counter`, `pid`, `sequence`, `controller`, `program`, `interface`, `hmi`, `alarm`, `system`, and for what comes from outside the logic `ai`, `api`, `iot`, `runtime` |
| `consequence` | `injury`, `environment`, `equipment`, `product`, `downtime`, `data`, `small`. It gives the order and the severity |
| `signals` | `name=SIGNAL; name=SIGNAL`. The names on the left are in the conditions. On the right: a tag, or tags with `NOT`, `AND`, `OR` and comparisons, such as `demand=Level > 95` |
| `limits` | `low=0; high=100; max_step=20; seconds=12`. `seconds` replaces the time of conditions that have one |
| `safety` | `yes` or `no`. A protection counts as `yes` unless you say `no` |
| `depends` | Supplies, networks, devices and blocks that it needs, separated by `;` |
| `guards` | For a protection: the elements that it protects |
| `feeds` | The elements that get values, commands or code from it. `chain` follows them |
| `checks` | What it checks of what it receives: `who`, `range`, `rate`, `age`, `person` |
| `language`, `parts`, `where`, `owner` | As in the other skills |

`library ID` shows the names that a condition needs, such as `open_cmd AND close_cmd`. A name with `?` may be missing.

## Your own conditions

| Column | Contents |
|---|---|
| `element`, `never`, `because`, `said_by` | Required. In the words of the person who said it |
| `test` | How somebody tries to make it happen. Required, except for `procedural` |
| `prevent` | What would prevent it, if somebody knows |
| `when`, `seconds` | The condition in signals, and how long it may last |
| `class` | `technical`, `partial` or `procedural` |
| `rule` | A design rule, such as `FLOW` |

## Conditions in signals

`AND`, `OR`, `NOT`, `XOR`, comparisons and arithmetic, and:

| Word | True when |
|---|---|
| `RISE(x)`, `FALL(x)`, `CHANGED(x)` | x came, went or changed since the last scan or row |
| `PREV(x)` | The value before |
| `STILL(x)` | x did not change. With `seconds`: frozen for that long |
| `JUMP(x, 5)` | x moved by more than 5 in one step |
| `FALL_VALUE(x)` | A number became smaller |
| `CHATTER(x, 6)`, `COUNT(x, 10)` | x changed at least 6 times, or came at least 10 times, within `seconds` |
| `ACTIVE(steps)` | How many of `steps=S1,S2,S3` are on |
| `FIRST()` | The first scan after power came |

## Logic

| File | `look` | `prove` |
|---|---|---|
| Structured Text (`.st`, `.scl`, `.txt`) | Yes | `PROGRAM` and `FUNCTION_BLOCK` with their declarations. BOOL, whole numbers, REAL, TIME, arrays with one dimension, IF, CASE, FOR, WHILE, REPEAT, TON, TOF, TP, R_TRIG, F_TRIG, SR, RS, CTU, CTD, own blocks |
| Rockwell `.L5X` | Rungs and Structured Text | Copy a routine of Structured Text into a program with its declarations |
| PLCopen `.xml` | Coils, outputs, steps, transitions, Structured Text | The same |

`--values "Level=0,50,101; Mode=0,1,2,9"` chooses the numbers to try. `--grid` sets the time step in milliseconds. `--seconds` limits the search.

## Recordings

CSV with `,`, `;` or tab. The first column is the time, in seconds or as `2026-12-31T08:00:00`. Each other column is a signal, with the name that you gave in `signals`. An empty cell keeps the last value.
