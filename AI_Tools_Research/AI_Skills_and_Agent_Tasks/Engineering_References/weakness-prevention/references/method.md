# Method

## Why it begins at the design

A list of known vulnerabilities describes products of others, after the event. It cannot show what a new design will get wrong, and a corrected version removes one defect, not its kind. The kinds are few, and most were known when the product was designed. So the useful question is not "which records are open?" but "which rule was missing, and who could have written it?"

| Asked today | Asked here |
|---|---|
| How many are open, and how high is the score? | Which rules hold, and which were never written? |
| Is it patched? | Can this kind still happen here, and what shows that it cannot? |
| Who attacks it? | Why does this function exist, and why can anybody reach it? |
| When did we find it? | Which earlier phase could have prevented it? |

## From a weakness to its rule

CWE orders weaknesses as a tree. Each of the 29 families in `assets/rules.json` names where it starts. A weakness belongs to the nearest family above it, so new entries of CWE find a rule without a change here. With CWE 5.1, all 957 active weaknesses do. Records from before 2016 often name a group instead. The nearest rule is given for 17 of these groups, with a warning.

Each family has a **first phase**: the earliest one in which a person can prevent it with reasonable effort. CWE also names phases, but mostly the time at which the mistake is made in code. The two can differ, and the first phase here is a judgment.

## When a rule holds

| Shown | By | Refused |
|---|---|---|
| Requirement | Anybody | Without `shall`, with words that cannot be measured, or a copy of the general rule |
| Design | Anybody | "Compliant", "done", "as designed" |
| Test | Somebody who showed neither design nor build. An AI needs another session | Without evidence, or before there is a requirement and a design |

A change of an earlier step removes the test. A finding removes it, too, and the report says so. A rule that a person left out comes back when a finding shows that it was needed.

**The share of findings that an earlier phase could have prevented** counts a finding when it was found in a later phase than the first phase of one of its rules. Compare it only within one project, counted the same way.

## Comparing parts

- Names have to be equal after small letters and underscores. A similar name is not a match, and is not silently dropped: the tool says which parts are not known.
- Versions are compared number by number. `1.10` is newer than `1.9`, `2.0rc1` is older than `2.0`, and `1.0.2k` is newer than `1.0.2`. If a letter stands where the other version has a number, nobody can say it safely, and the answer is `unsure`.
- Records can say "this software, running on that device". Both have to be there. If the other one is not on your list, the answer is `unsure`, with its name. Firmware counts as running on its own hardware.
- If a record is limited to an edition, system or hardware that you did not state, the answer is `unsure`.
- Records that the NVD has not worked on yet are matched by the names of the maker, and are always `unsure`.
- Withdrawn records are left out.

`not listed` means that this version is outside the ranges of the records that were read. It never means that the part is good.

## What CVSS, KEV and EPSS are used for

A CVSS vector describes how something is reached: from where, with which login, with whose help. That is turned into questions for the designer. The number is not shown. KEV and EPSS say how soon to protect what runs. The order of the list is: safety, known use, certain before unsure.

## Data and privacy

Downloads come over https from the official addresses in `scripts/refs.py`. NVD files are checked against their published SHA-256. Every file is limited in size, and XML with entities is refused. If a file is broken, the older copy stays. The tool sends only the address of a public file or one record ID. If even that ID is confidential, download whole years.
