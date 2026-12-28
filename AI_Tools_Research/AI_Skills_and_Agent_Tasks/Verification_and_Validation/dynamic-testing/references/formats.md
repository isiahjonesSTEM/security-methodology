# File formats

Tables are CSV with a header, or JSON with a list. Order of columns does not matter. Several entries in one field are divided by `;`. **Bold** columns are needed. A table can be loaded again: what changed is updated, and results that it touches become `old`.

## people

Who takes part. One line for each role.

| Column | Contents |
|---|---|
| **who** | Name |
| **role** | `owner`, `leader`, `operator`, `witness`, `functional-safety`, `security`, `quality`, `scribe` |
| company | As the name says |
| until | Last day |

## devices

What is tested, and what helps to look.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **what** | In words |
| **place** | `lab`, `spare`, `backup`, `zone`, `copy`, `maintenance`, `preprod` |
| **owner** | Who releases it |
| **model** | Maker's name for it |
| serial | From the label |
| firmware | Version on it now |
| in_use | Version in the plant |
| differs | What is not as in the plant |
| safety | `yes` if it is a protection |
| outputs | `none`, `off`, `box`, `simulator`, `load-box`, `real`: what its outputs are connected to. `real` needs a named person to authorize it in that place, with `decide REAL` |
| spares | How many others are there |
| identify | Reading that shows which device it is: `NET> read holding 100 => 4711` |
| uptime | Reading of its running time. Shows a quick restart |
| alarm | Reading that shows its alarm: `BOX> read input 5 => 1` |
| site | As the name says |

## links

Ways to a device.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **device** | ID |
| **kind** | `tcp`, `udp`, `serial`, `http`, `websocket`, `modbus-tcp`, `modbus-rtu`, `sqlite`, `file`, `tool`, `tool-server`, `person` |
| **address** | See `tools.md` |
| wait | Seconds to wait for an answer. 2 if empty |
| login | Header for a secret. `Authorization: Bearer {secret}` if empty |

## interfaces

Features of the target that take something in.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **device** | ID |
| **what** | In words |
| **request** | Steps, with `{field}` where a value goes, and `{run}` for something new each time |
| **good** | What is expected for a good value |
| for | IDs of the points that its cases close |
| class | `read`, `write`, `risky` or `intrusive` (a found weakness, confirmed with a harmless marker) |
| wrong | What is expected for a wrong value. `refused` if empty |
| watch | Where the effect is seen: `STEP => WHAT`. After a wrong value, it has to be unchanged |
| carries | `yes` if others use the value. Then unit, time and quality are tried, too |
| once | `yes` if the same command must not count twice. Put `{run}` into the request |
| reset | Steps that put it back after each case |
| neighbors | Interfaces that a change here can touch |
| crosswalk | `Standard: ID Name; ID Name | Standard: ...` |

## fields

Values in a request.

| Column | Contents |
|---|---|
| **interface** | ID |
| **name** | As in the request |
| **kind** | `number`, `register` (whole number in 16 bits), `text`, `choice`, `switch` |
| min | As the name says |
| max | As the name says |
| step | Smallest difference |
| longest | For text |
| choices | For choice, with `;` |
| good | A normal value |

## roles

Who may use a feature.

| Column | Contents |
|---|---|
| **role** | The secret is `DYN_SECRET_ROLE` in the environment. `nobody` has none |
| **interface** | ID |
| **allowed** | `yes` or `no` |

## cases

What is tried. `make` writes many of them.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **device** | ID |
| **steps** | See `SKILL.md`, part 3 |
| **expect** | What is expected from the last step |
| what | In words |
| interface | ID of the feature |
| about | `normal`, `limit`, `type`, `length`, `missing`, `old`, `twice`, `pair`, `role`, `order`, `load`, `lost`, `power`, `update`, `io`, `quality`, `data`, `ai`, `failure`, `cause`, `control`, `fix`, `other` |
| class | The tool makes it higher when a step writes |
| watch | Where the effect is seen. Only reading |
| closes | IDs of points |
| reset | Steps that put it back |
| crosswalk | As above |

## orders

What may run. Signed by people.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **what** | In words |
| **devices** | IDs, also of the I/O box |
| **mode** | `A`, `B` or `C` |
| **classes** | `read;write;risky;intrusive`. An intrusive case runs only when this lists `intrusive` |
| **from** | `2027-01-31 08:00` |
| **until** | At most three months later |
| **stop** | Stop word |
| **cutoff** | How a person cuts it off, without the tool |
| **back** | Way back |
| cases | IDs, interfaces, `SETPOINT*` or `*`. All, if empty |
| per_second | As the name says |
| sends | As the name says |
| together | As the name says |
| seconds | As the name says |
| guards | Readings that must not move: `BOX> read input 4 => unchanged` |

## points

Open questions of other skills. `collect` writes them.

| Column | Contents |
|---|---|
| **id** | ID of the other skill |
| **skill** | Name of the skill |
| **what** | In words |
| part | What it is about |
| models | Models that all have to be tried |
| watch | As the name says |
| place | As the name says |
| crosswalk | As above |

## plant

Addresses that run in the plant.

| Column | Contents |
|---|---|
| **address** | IP address |
| **what** | What it is |

## leftovers

What the test brought along.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **device** | ID |
| **what** | Account, certificate, rule, file, force, cable |
| kind | As the name says |

## Files of other skills

`collect --from FILE --skill NAME` takes any CSV with `id` and one of: `must_never_happen`, `what`, `question`, `requirement`, `what_changed`, `text`, `topic`. What it finds in `how_to_try`, `how`, `watch`, `expected`, `official_name` becomes the way to try it.

## Files that it writes

| Command | Files |
|---|---|
| `plan --out` | `cases-to-write.csv`, `bench-sheet.md` |
| `share --out` | `results-for-SKILL.csv` for each skill that asked, and the files in `assets/handoffs.json` |
| `report --out` | `dynamic-report.md`, `dynamic-report.json`, `dynamic-cases.csv`, and the attribution of every step |

Beside the record `d.db`, a run makes `d.db.DEVICE.lock`, and `stop` makes `d.db.stop`.
