# File formats

Lists are CSV or JSON. More than one value in a cell is separated by `;`. Dates are `2026-12-31`.

## Elements

| Column | Contents |
|---|---|
| `id`, `what` | Required |
| `does` | Words from `assets/README.md`. Empty means that all rules apply |
| `parts` | Languages, logic, operating systems, virtualization, peripherals, protocols and conduits as named on `INTERDEPENDENCIES.md` |
| `safety` | `yes` if people, the environment or the plant can be harmed when it fails |
| `where`, `stage` | Environment, and the stage for the validation plan |

## Parts

| Column | Contents |
|---|---|
| `id`, `name` | Required |
| `vendor`, `product`, `version` | As `refs.py names` shows them. Or `cpe` with a CPE 2.3 name |
| `also` | Other spellings, as `vendor/product` |
| `element` | Where it is used |
| `why`, `support_until`, `replaceable` | Why it is needed, the end of support, and `yes` or `no` for a replacement on site |
| `target_system`, `target_hardware`, `edition`, `software_edition`, `update` | From the CPE name, when it is given |

CycloneDX (JSON) and SPDX (JSON) files are read directly. Give `--element` for them.

## Findings

`id` and `what` are required. Give `cwe`, `cve` or `rule`, or more than one. `found_in` is `requirements`, `design`, `build`, `test`, `install` or `operate`. `element` and `where` say where it was found.

## Decisions

| Says | `--because` |
|---|---|
| `affected` | `in-range`, `shown`, `maker-says` |
| `not-affected` | `part-not-there`, `code-not-there`, `not-reached`, `not-controlled`, `protected`, `maker-says`, `shown` |
| `fixed` | `new-version`, `removed` |

The first five reasons for `not-affected` have the same meaning as the five justifications in VEX documents.

## Sources

| Name for `fetch` and `load` | Holds | Old after |
|---|---|---|
| `cwe`, `capec` | The lists of MITRE, as XML or ZIP | 180 and 365 days |
| `nvd:YEAR`, `recent`, `modified` | CVE records with CPE and CVSS, NVD format 2.0 | 30 and 8 days |
| `CVE-...` | One record from the NVD, or from the CVE list if the NVD has none | 30 days |
| `advisories:YEAR`, `ICSA-...` | CISA ICS advisories, CSAF 2.0 | 30 days |
| `advisory` (only `load`) | One CSAF 2.0 file of any maker | 30 days |
| `kev`, `epss` | Known use, and the chance of use | 7 days |

## For other skills

| File from `pass-on` | For |
|---|---|
| `requirements-for-verification.csv` | `verify.py collect --requirements` |
| `needs-for-validation.csv` | `validate.py collect --needs` |
| `checks-for-quality-control.csv` | Rows to add to the change checklist |
| `maintenance-for-quality-control.csv` | `qc.py maintenance` |
| `cases-for-corrective-action.csv` | `capa.py open` |
| `supplier-requirements.csv`, from `supplier --out` | The order, and the acceptance test |
