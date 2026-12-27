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
| Structured Text (`.st`, `.txt`) | Yes | `PROGRAM`, `FUNCTION_BLOCK` and `FUNCTION` with their declarations. BOOL, whole numbers, REAL, TIME, STRING, arrays with one dimension, IF, CASE, FOR, WHILE, REPEAT, `__TRY`, TON, TONR, TOF, TP, R_TRIG, F_TRIG, SR, RS, CTU, CTD, own blocks and functions |
| PLCopen `.xml` | Yes | Ladder, FBD, SFC, Structured Text, Instruction List, with own blocks, lists of names (enumerations) and global variables |
| TIA Portal block as `.xml` | Yes. GRAPH: steps and ways only. STL is named as not read | Ladder, FBD and SCL. Contacts, coils, edges, flip-flops, comparisons, arithmetic, `Move`, timers |
| Siemens `.scl` | Yes | Yes |
| Siemens `.awl`, `.stl` | `=`, `S`, `R`, divisions, `CC` | No |
| TwinCAT `.TcPOU` | Structured Text of body, methods, actions and properties | The body, without methods |
| Rockwell `.L5X`, `.L5K` | Rungs, Structured Text, outputs of FBD, steps of SFC | Ladder from the main routine through each `JSR`, FBD with logic, comparisons and arithmetic, Structured Text. L5K has no presets of timers |
| Arduino PLC IDE `.plcprj` | Yes | Ladder, FBD, Structured Text, Instruction List |
| AutomationDirect CLICK `.csv` | Coils, divisions, pointers | Ladder from `main.csv` through each `call`: contacts, edges, comparisons, coils, copy, fill, math, timers, counters, shift registers, loops with a fixed count |
| AutomationDirect Do-more and DirectSOFT `.txt` | `OUT`, `SET`, `RST`, `DIV` after `STR` | Contacts, comparisons, `NOT`, `OUT`, `SET`, `RST`. Each program and task alone |
| Instruction List `.il` | Yes | Without jumps |
| OpenPLC Editor 4 `.ld`, `.fbd` | Coils and outputs | Export PLCopen XML |
| IEC 61131-10 `.xml` (`<Project>`) | Structured Text, Instruction List, coils of ladder | No |

**Names.** `Motor.Run` and `DB1.Start` may be written like that in `signals`. In the answers they are `MOTOR_RUN` and `DB1_START`. Names that nothing declares get the type that their use shows, and names that nothing writes are inputs.

**Steps of a chart** are written as `Step3.X`, for example `steps=Idle.X,Fill.X,Drain.X`. Then two steps that are active together are searched for.

**What is not understood.** An instruction or block that is not known marks what it writes. Each condition that depends on it gets no answer, and the reason is named.

**CLICK.** The CSV has the columns `marker` and `A` to `AF`. Subroutines stand beside it in the folder `subroutines`, and belong to the same search. Use the addresses in `signals`, such as `open_cmd=Y001; close_cmd=Y002`. A contact is read once in a rung, and a contact after a branch is read when its output is reached. A division by zero gives 0 and does not stop the controller.

One file and one program is searched at a time. Export the blocks that a program uses into the same file.

`platforms` lists what to export from each platform. To add one, add it to `assets/platforms.json`, a reader to `scripts/platforms.py` and a translator to `scripts/makers.py`, with a real file that shows it works.

`--values "Level=0,50,101; Mode=0,1,2,9"` chooses the numbers to try. `--grid` sets the time step in milliseconds. `--seconds` limits the search.

## Recordings

CSV with `,`, `;` or tab. The first column is the time, in seconds or as `2026-12-31T08:00:00`. Each other column is a signal, with the name that you gave in `signals`. An empty cell keeps the last value.
