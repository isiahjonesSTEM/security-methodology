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
| Structured Text (`.st`, `.txt`) | Yes | `PROGRAM` and `FUNCTION_BLOCK` with their declarations. BOOL, whole numbers, REAL, TIME, arrays with one dimension, IF, CASE, FOR, WHILE, REPEAT, TON, TOF, TP, R_TRIG, F_TRIG, SR, RS, CTU, CTD, own blocks |
| Siemens `.scl` | Yes | The same. Timers of STEP 7 (`TON_TIME`, `.TON(`) are refused |
| Siemens `.awl`, `.stl` | `=`, `S`, `R`, divisions, `CC`. Local data and addresses from registers are left out | No |
| TIA Portal block as `.xml` | Ladder and FBD: `Coil`, `SCoil`, `RCoil`, `Sr`, `Rs`, `Div`, conditional calls. SCL. Statement lists and GRAPH are named as not read | No |
| TwinCAT `.TcPOU` | Structured Text of body, methods, actions and properties | The body, without methods |
| PLCopen `.xml` | Coils, outputs, steps, transitions, Structured Text, Instruction List | Programs in Structured Text, with their declarations and global variables |
| IEC 61131-10 `.xml` (`<Project>`) | Structured Text, Instruction List, coils of ladder. The rest is named as not read | No |
| Rockwell `.L5X`, `.L5K` | Rungs and Structured Text. FBD and SFC are named as not read | Copy a routine of Structured Text into a program with its declarations |
| OpenPLC Editor 4 `.ld`, `.fbd`, `.il` | Coils and outputs | Its `.st` files |
| AutomationDirect `.txt` | `OUT`, `SET`, `RST`, `DIV` after `STR` | No |

One file is searched at a time. If a program uses own blocks from other files, put them together in one `.st` file. PLCopen exports of several programs are searched as they are.

`platforms` lists what to export from each platform. To add one, add it to `assets/platforms.json` and a reader to `scripts/platforms.py`, with a real file that shows it works.

`--values "Level=0,50,101; Mode=0,1,2,9"` chooses the numbers to try. `--grid` sets the time step in milliseconds. `--seconds` limits the search.

## Recordings

CSV with `,`, `;` or tab. The first column is the time, in seconds or as `2026-12-31T08:00:00`. Each other column is a signal, with the name that you gave in `signals`. An empty cell keeps the last value.
