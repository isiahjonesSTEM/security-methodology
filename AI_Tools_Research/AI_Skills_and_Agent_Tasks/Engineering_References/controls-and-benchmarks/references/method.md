# Method

## From a number to a test

A benchmark item, a CCI, a NIST control and a 62443-4-2 requirement often mean the same need in other words. The tool links each to one of the 29 design rules, because a rule has an owner, a phase and a test that can fail.

- NIST control to rule: `assets/crosswalk.json`, written for this catalog.
- CCI to NIST control: the list of DISA, Revision 5.
- 62443-4-2 to rule: the numbers that each rule names.
- General controls such as `SA-8`, `SA-11` or `CM-6` belong to every rule. They do not choose one.
- An item without a rule needs its own test, or a person who gives it a rule. It is never dropped.

This is a link for reading. It is not an official mapping, and it does not show that meeting one requirement meets the other.

## Why `set` is not `works`

A setting can be right and still not protect: another file overrides it, the service was not restarted, an old account is exempt, another interface has no such setting, or the version ignores it. So `works` needs three things: the value was read, somebody who did not set it tried what it has to stop, and nothing changed since.

## What can disturb control

The tool looks for words that often lead to trouble in a plant: lockouts, timeouts, restarts, removed services, expiring passwords, limits on traffic, scans, updates, encryption with old devices, and time jumps. On a control or safety system, each needs a trial with evidence before a person can approve it. The list is in `assets/crosswalk.json`. It misses what nobody thought of, so ask the people who run the system.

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
