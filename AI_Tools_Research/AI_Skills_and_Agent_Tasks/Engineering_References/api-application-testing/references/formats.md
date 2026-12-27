# Formats

All tables are CSV in UTF-8. Several words in one cell are separated by `;`.

## Parts

| Column | Needed | Contents |
|---|---|---|
| `id`, `what` | Yes | Short name, and what it is |
| `types` | Yes | `SAR`, `EDR`, `HDR`, `NDR`, or several |
| `systems` | | `DCS`, `SCADA`, `BMS`, `SIS`, `PLC`, `HIST`, `ENG`, `IOT`, `VIRT`, `WEB`, or several |
| `has` | | Words from `apptest.py kinds` |
| `consequence` | Yes | `injury`, `environment`, `equipment`, `product`, `downtime`, `data`, `small` |
| `controls` | | `yes` if it moves something in the plant |
| `from_outside` | | `yes` if a user, vendor, cloud, tenant or other network reaches it |
| `feeds` | | The parts that get values, commands or files from it |
| `checks` | | `who`, `may`, `range`, `rate`, `age`, `person` |
| `safety` | | `yes` if it belongs to a protection. `SIS` always does |
| `level` | | 1, 2 or 3 of the OWASP verification standards |
| `built_by` | Yes | Who built or configured it. Somebody else tests it |
| `owner`, `where` | | Who decides, and where it can be tried |

## Rights

Expected: `function, role, expected, object`. `expected` is `yes` or `no`. `object` is `yes` if the function is used on something that belongs to somebody else. One role is `nobody`, for a caller without a login.

Seen: `function, role, got`. `got` is `allowed` or `refused`.

## Results of another skill

`id, result, observed, who, kind, where, evidence, fixed`. `id` is the one from the work file, such as `PLC-10|ISVS:3.4.3`. `result` is `pass` or `fail`. `kind` is `person` or `agent`. `fixed` is needed for a pass after a failure.

## Where

Begins with `development`, `test`, `staging`, `production` or `unknown`. Add the place after a colon: `test: bench 4`. A check on firmware, radio or ports needs a bench, a lab, a factory or a shielded room in it.

## Files that look reads

`apptest.py kinds` lists them. YAML is read by a small reader of this skill, so nothing has to be installed. It refuses anchors, tags and tabs instead of guessing. Save such a file as JSON.

## IDs

A check is written as `LIST:ID`, such as `API:API1:2023`, `ASVS:8.2.1` or `ISVS:3.4.3`. `*` stands for several in `plan` and `library`, and is limited to 25 checks in `test`.

| List | ID |
|---|---|
| ASVS, ISVS, SCVS | The number of the requirement. These lists have no titles for single requirements, so the chapter and section are named, and the check is in our own words |
| OT, CLIENT | The project only numbers its items. `OT1` and `C-1` are short forms used here |
| WSTG | Edition 4.2. It gives `WSTG-INPV-13` to two tests, so the second one is `WSTG-INPV-13b` here |
| WSTG-NEXT | The next edition, which is not released. Numbers differ from 4.2 and may still change. It is only shown with the word `next-edition` |
| PLANT | Written for this catalog, not by OWASP |
