# Method

## From a number to a test

A benchmark item, a CCI, a NIST control and a 62443-4-2 requirement often mean the same need in other words. The tool links each to one of the 29 design rules, because a rule has an owner, a phase and a test that can fail.

- NIST control to rule: `../weakness-prevention/assets/crosswalk.json`, written for this catalog. All reference skills share it.
- CCI to NIST control: the list of DISA, Revision 5.
- ISA/IEC 62443-4-2 and 62443-3-3 to rule: the requirements that each rule names.
- One requirement to the closest ones in the other standards: `closest` in the same file. CR 1.11 Unsuccessful login attempts leads to AC-7 Unsuccessful Logon Attempts.
- ISA/IEC 62443-2-1:2024, for the asset owner, is linked through the closest NIST controls. Most of what only people can show is there.
- Each is always shown with its ID and official name. Descriptions are in our own words.
- General controls such as `SA-8 Security and Privacy Engineering Principles`, `SA-11 Developer Testing and Evaluation` or `CM-6 Configuration Settings` belong to every rule. They do not choose one.
- An item without a rule needs its own test, or a person who gives it a rule. It is never dropped.

This is a link for reading. It is not an official mapping, and it does not show that meeting one requirement meets the other.

## Technical, partial, procedural

A test shows only what a system does. So each requirement has a class, as in the evidence map of ReadOnlyEnum v4:

- **Technical:** a test can show it met or not met. All requirements of ISA/IEC 62443-3-3 and 62443-4-2 belong here, and the NIST controls that the system alone carries out.
- **Partial:** a test shows a part, and people do the rest. An example is AC-2 Account Management: an export shows the accounts, and not whether somebody reviews them. The test is supporting evidence.
- **Procedural:** policy, training, places or people. No test is made, and the tool refuses one.

A CCI has the type that DISA gives it: technical, or policy. For policy, the class of its NIST control counts. For a NIST control that is not in the lists, the catalog of NIST says who carries it out: the system, the organization, or both.

A benchmark item is technical when an export or a look at the system can answer it, or when it brings its own test. Otherwise it has the class of its requirement. Set `kind` in your list where you know better.

Partial and procedural requirements become manual actions. Only a person finishes one, with what was seen, evidence, and a date of at most 13 months ahead. Then it is due again. A requirement counts as shown when all controls linked to it work. That is as good as the links: look whether something is missing.

## Why `set` is not `works`

A setting can be right and still not protect: another file overrides it, the service was not restarted, an old account is exempt, another interface has no such setting, or the version ignores it. So `works` needs three things: the value was read, somebody who did not set it tried what it has to stop, and nothing changed since.

## What can disturb control

The tool looks for words that often lead to trouble in a plant: lockouts, timeouts, restarts, removed services, expiring passwords, limits on traffic, scans, updates, encryption with old devices, and time jumps. On a control or safety system, each needs a trial with evidence before a person can approve it. The list is in `assets/change-checks.json`. It misses what nobody thought of, so ask the people who run the system.

## How a change is found

Two readings of the same system are compared line by line. For each difference, the tool looks for a planned change of that setting, on that system, to that value, with an approval dated no later than the reading. If one is missing, the difference becomes a change that nobody approved.

- A setting that is not in the benchmark counts, too.
- A change and its reversal between two readings cannot be seen. Read more often where that matters.
- Exports have to be made in the same way each time, or everything looks changed.

## The shared checks

A change is one thing, but security, safety, quality, users and maintenance each look at another side of it. When each keeps its own list, two do the same check, nobody does the third, and a failure in one does not reach the others. So there is one list, with one ID for each check, kept in the POA&M tracker:

1. `change` writes the list. The kind of system and setting decides which checks belong to it.
2. `share` gives each skill its part, in its own format, with the same IDs.
3. Each does its part, and records it in its own tool or in the tracker.
4. `collect` brings the results back. A result of the check `EFFECT` also answers for the benchmark item.
5. A failed check puts the change on the punch list, and holds its item open.

Whoever made the change passes none of its checks, whichever tool the result comes from. A safety check is passed only by a person. If the change is made again with another value, setting or system, it starts a new round, and older results no longer count.
