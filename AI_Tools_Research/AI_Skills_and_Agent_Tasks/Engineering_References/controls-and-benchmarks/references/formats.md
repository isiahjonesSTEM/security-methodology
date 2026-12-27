# File formats

Lists are CSV or JSON. More than one value in a cell is separated by `;`. Dates are `2026-12-31`.

## Items

| Column | Contents |
|---|---|
| `id`, `title` | Required |
| `setting`, `op`, `expected` | For items that an export can answer |
| `class` | `high`, `medium` or `low` |
| `nist`, `cci`, `iec`, `rule` | Numbers, or the design rule itself |
| `test` | What to try. If empty, the test of the design rule is used |
| `interface` | `yes` if it touches inputs or outputs. If empty, the tool decides from the parts of the system |
| `may_disrupt` | `yes` or `no`. If empty, the tool looks for words |
| `kind` | `technical`, `partial` or `procedural`. If empty, the tool decides, see the [method](./method.md) |
| `how`, `fix` | Where to look, and how to set it |

| `op` | True when the setting |
|---|---|
| `equals`, `one-of` | is that, or one of these |
| `at-least`, `at-most`, `between` | is a number in these limits. `between` needs two |
| `contains`, `not-contains` | has all, or none, of these |
| `present`, `absent` | is, or is not, in the export |

Capital letters do not matter. Also read: XCCDF (`.xml`, or the `.zip` of a STIG), `.ckl` and `.cklb`.

## Requirements

For `require`, as in `assets/requirements-template.csv`:

| Column | Contents |
|---|---|
| `standard`, `requirement` | Required. The ID only, such as `ISA/IEC 62443-4-1` and `SM-4` |
| `name`, `class` | The tool knows them for NIST SP 800-53 Rev. 5, CCI and ISA/IEC 62443-2-1:2024, 3-3, 4-1 and 4-2. For others, give the official name and the class |
| `action` | What a person does, in your own words |
| `owner` | Who does it |
| `items` | Items that carry it out, such as `Own-list/H-02` |

`manual-actions-for-people.csv` has `id`, `class`, `standard`, `requirement` with ID and official name, `what_a_person_does`, `supporting_evidence`, `owner`, `crosswalk`, and empty columns to fill in.

## Systems

`id`, `what`, `sources` and `set_by` are required. `sources` are the names given with `--source`, with `-` for spaces. `control` is `yes` unless you say `no`. `safety`, `where`, `parts` and `owner` as in the other skills.

## Exports for `read`

| Kind | Example | Name of the setting |
|---|---|---|
| Name and value | `PermitRootLogin no`, `net.ipv4.ip_forward = 0` | `PermitRootLogin` |
| INI and security policy | `[System Access]`, `MinimumPasswordLength = 14` | `System Access/MinimumPasswordLength` |
| Registry export | `"SMB1"=dword:00000000` | `HKLM\...\SMB1`, with `/` before the last name |
| JSON | `{"a": {"b": true}}` | `a/b` |
| CSV | columns `setting`, `value` | As written |
| Lines of a configuration | `no ip http server` | The whole line, with the value `configured` |

## Changes

`id`, `systems`, `setting` and `what` are required. `to` is empty for a setting that is removed. Add `from`, `made_by`, `approved_by`, `approved_on`, `reason`, and `item` for a POA&M item. The ID uses letters, digits, dots and dashes.

## Shared checks

`change-checks.json` is described in the [data format of the POA&M](../../../Workflow_and_Traceability/poam-and-traceability/references/data-format.md). The CSV files for the other skills use their own columns, with the check ID in `id`.
