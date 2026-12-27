# File formats

Tables are CSV with a header, or JSON with a list. Order of columns does not matter. Several entries in one field are divided by `;`. Dates are `YYYY-MM-DD`, and times `YYYY-MM-DD HH:MM`, all in one time zone. **Bold** columns are needed.

## missions

What the site has to achieve.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **what** | In the words of the operators, with numbers and duration |
| **never** | What must never happen |
| **owner** | Who owns it |
| users | For whom |
| length | How long |

## tasks

Tasks that decide about a mission.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **mission** | ID |
| **what** | The task |
| **consequence** | What happens if it fails |
| user | Who does it |
| start | What starts it |
| end | When it is done |
| critical | `no` if the mission can live without it. Otherwise yes |
| safety | `yes` if a failure can hurt somebody. The task is then always critical |

## issues

Critical operational issues.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **conclusion** | `effective`, `suitable`, `survivable` or `safe` |
| **question** | With a question mark |
| **tasks** | IDs |
| conditions | `season: summer, winter; load: full; shift: day, night`. Each level has to be seen |

## measures

How a question is answered.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **issue** | ID of the question |
| **what** | In words |
| **type** | `hours`, `starts`, `value`, `availability` or `person` |
| **basis** | `required`, `derived`, `own` or `none` |
| systems | Needed for hours and availability |
| counts | Which failures count for hours: `mission` (normal), `essential` (also mission) or `all` |
| source | ID of the requirement or calculation |
| min | Smallest good value. For starts and availability a share, such as 0.95 |
| max | Largest good value |
| unit | For the report |
| confidence | 0.8 if empty |
| share | Share of values that has to fit. 1 if empty |
| number | How many values are planned |
| critical | `no` if the question can be answered without it |
| group_by | `shift`, `condition` or `user`: each group is looked at alone, too |
| claimed | What the supplier says |
| crosswalk | `Standard: ID Name; ID Name | Standard: ...` |

## definitions

What a failure is.

| Column | Contents |
|---|---|
| **class** | `mission`, `essential`, `other`, `not-counted` |
| **text** | In words |
| **example** | From this plant |

## systems

What is tested.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **what** | In words |
| **type** | One of the 12 types, see `library`. Never BMS alone |
| **built_by** | Company |
| like | Closest type, if yours is not there |
| safety | `yes` or `no`: is a protection in it? |
| partners | Connected systems |
| site | Where |

## people

Who takes part. One line for each role.

| Column | Contents |
|---|---|
| **who** | Name |
| **role** | `owner`, `ote-lead`, `user`, `observer`, `functional-safety`, `security`, `maintenance`, `builder`, `quality`, `authority`, `scribe` |
| company | Shows whether somebody belongs to the maker |
| shifts | `day, night` |
| until | Last day |

## places

Where events run.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **kind** | `lab`, `backup`, `test-zone`, `window`, `load`, `running` |
| **what** | In words |
| **version** | What runs there |
| systems | IDs. All, if empty |
| differs | What is not as in production |
| from | Window: start, `2027-01-31 22:00` |
| until | Window: end |
| turn_back | Window: last point to turn back |
| touches | Does it touch running control or a protection? `yes` or `no`. Backup and test zone need `no` before anything but watching and drills |

## events

What is done.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **what** | In words, without attack technique |
| **place** | ID |
| **kind** | `watch`, `drill`, `change`, `load`, `failure`, `attack`, `protection` |
| **issues** | IDs of the questions |
| phase | `early`, `first` or `later` |
| conditions | As in issues, what this event really has |
| opens | Which redundancy or reserve it takes away |
| on | Planned day |
| hours | Planned operating hours |
| practised | `yes` if the users trained exactly this |
| crosswalk | As in measures |

## baseline

What was accepted. `collect --operation` reads it from acceptance-testing.

| Column | Contents |
|---|---|
| **about** | Case, part or point |
| **what** | `baseline`, `condition`, `measured`, `decision` |
| **text** | What was accepted |
| owner | Who follows it |
| until | End of the limit |

## data

Results of an event.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **measure** | ID |
| **event** | ID. It has ended here |
| **on** | Day, inside of the event |
| value | For `value` |
| good | For `starts`, and 1 or 0 for `person` |
| total | For `starts`: tries. For `hours`: units side by side |
| hours | For `hours`: sum of all units |
| user | Who |
| shift | The shift of the event, if empty |
| condition | For groups |
| observed | For `person`: what was seen |
| source | Where the number comes from |
| evidence | File, from the folder of the table |

## times

What a system did.

| Column | Contents |
|---|---|
| **system** | ID |
| **event** | ID |
| **from** | `2027-01-31 22:00` |
| **to** | The same |
| **state** | `up`, `down`, `standby`, `planned`, `excluded` |
| why | Needed for `planned` and `excluded` |

## failures

Everything that failed, also if a restart helped.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **system** | ID |
| **event** | ID |
| **on** | Day and time |
| **what** | What the people saw |
| **kind** | `hardware`, `software`, `settings`, `people`, `network`, `supply`, `other` |
| **effect** | First class: `mission`, `essential` or `other` |
| task | Which task it hit |
| noticed_by | Name or role. `tool`, `log` or `nobody` is a finding |
| same_as | ID of the same failure before |
| covered_by | Which part took over |
| hours | Until it worked again |
| safety | `yes` if a protection is touched |
| evidence | File |

## bypasses

Protections and alarms that were off.

| Column | Contents |
|---|---|
| **id** | Your ID |
| **system** | ID |
| **kind** | `bypass`, `force`, `defect` or `alarm-off` |
| **from** | Day and time |
| until | Empty while it is open |
| reason | Why |
| approved_by | Name |
| meanwhile | What protected the people |

## checks

`plan --out` writes `check-sheet.csv`. Fill in `result` (`pass`, `fail`, `partial`, `na`, `deferred`), `observed`, `evidence` and `seen_by`. Deferred needs `owner` and `until`.

## What can be changed later

| Table | After it was loaded |
|---|---|
| Plan: missions, tasks, issues, measures, definitions, systems | Can change. The plan needs a new approval, and after the first result it is a finding |
| Places, events | Can change until the event begins. Proof and permission may end |
| Data, times | Never. Use `exclude` with a reason, and load a new line |
| Failures | Never. Two people use `score` |
| Bypasses | Only empty fields can be filled in |

## Files that it writes

| Command | Files |
|---|---|
| `plan --out` | `check-sheet.csv`, `observer-sheets.md`, `questions-for-users.md`, `measures-to-write.csv`, and empty tables for data, times, failures and bypasses |
| `share --out` | One file for each skill, see `assets/handoffs.json`, and `lessons-for-design.csv` |
| `report --out` | `ote-report.md`, `ote-report.json`, `ote-measures.csv`, and the attribution of every step |
