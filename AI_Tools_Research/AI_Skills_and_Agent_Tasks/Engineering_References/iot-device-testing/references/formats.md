# Formats

All tables are CSV in UTF-8. Several words in one cell are separated by `;`. `devicetest.py kinds` lists every word.

## Parts

| Column | Needed | Contents |
|---|---|---|
| `id`, `what` | Yes | Short name, and what it is |
| `device` | For devices | One or several kinds. Empty for another part that a device reaches |
| `types` | | More types of ISA/IEC 62443-4-2 than those that come from `device`, `web` and `builtin-switch` |
| `systems`, `has` | | Where it is, and what it is made of |
| `maker`, `version` | | A new version starts all tests again, and ends decisions |
| `mounted` | | `cabinet`, `rack`, `field`, `machine`, `equipment`, `room` |
| `consequence` | Yes | `injury`, `environment`, `equipment`, `product`, `downtime`, `data`, `small`. The worst that can really happen |
| `controls` | | `yes` if it moves something. `outputs` in `has` says the same |
| `safety` | | `yes` for a protection. `RELAY`, `SAFETY` and `SIS` always are |
| `from_outside` | | `yes` if somebody from outside reaches it. `cellular` and `cloud` always do |
| `feeds`, `checks` | | The parts that it reaches or gives values to, and what it refuses by itself |
| `zones` | For network devices | All zones that it touches, the most protected one first |
| `managed_from` | For network devices | The zones from which it can be managed |
| `network_change` | For relays and safety devices | `firmware`, `settings`, `outputs`, or `none`. What can be changed over the network without a person at the device |
| `second_release`, `never_cut_list` | For `remote-disconnect` | `yes` or `no` |
| `support_until` | | End of support, as `2030-12-31` |
| `level` | | 1, 2 or 3 of ISVS. Without it, 3 for injury and environment, else 2 |
| `built_by`, `owner`, `where` | `built_by` | Who built or set it up does not test it, and does not decide |
| `app_part`, `ai_part`, `agent_part` | | The ID of the same thing in the other skills |

An empty cell or `?` in `zones`, `managed_from`, `network_change`, `second_release` and `never_cut_list` means that nobody knows. It is shown as `NOT KNOWN`.

## Properties

`properties --out` writes the sheet. People fill in `answer` with `yes`, `no` or `unknown`, and `how_known`. All 59 rows stay in it.

## Threats

`threat, official_name, from_property, mitigation, mitigation_name, level, there, how_known, who`. One row for each threat with each of its mitigations. IDs look like `TID-` and `MID-` with three digits. The release goes into `--release`.

## Settings

`setting, value, unit`, one file with the released ones, and one from the device. Numbers are compared as numbers. Another unit is its own question.

## Reach

`from, to, service, needed, limited_by`. `needed` is `yes`, `no` or `?`. Both ends are parts.

## Results of another skill, or for one

`id, result, observed, who, kind, where, evidence, fixed`, with the ID from the work file.

## Where

Begins with `development`, `test`, `staging`, `production` or `unknown`. Add the place after a colon: `test: bench 4`.

## IDs

A check is written as `LIST:ID`, such as `4-2:NDR-5.2`, `EN303645:5.3-9`, `WELMEC:D2`, `ISVS:3.4.3` or `PLANT:DVC-38`. The space in `NDR 5.2` can be written, too.

| List | ID |
|---|---|
| EN303645 | The number of the provision. Provisions have no titles, so the clause is named, and the check is in our own words |
| 8259A | The capabilities have names and no numbers. `8259A-1` is a short form used here |
| PLANT | Written for this catalog, not by OWASP, MITRE, ISA, ETSI or NIST |
