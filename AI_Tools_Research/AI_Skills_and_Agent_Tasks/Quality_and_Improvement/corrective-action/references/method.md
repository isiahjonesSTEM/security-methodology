# Method

## Security, safety and quality as one

| It starts as | And becomes |
|---|---|
| A rushed release (quality) | An open supplier access (security), and a line that stops while people stand beside it (safety) |
| A sensor out of calibration (quality) | A limit that is passed without an alarm (safety) |
| An update that closes a weakness (security) | A controller that restarts at the wrong moment (safety), or a report that is missing (quality) |
| A bypass for maintenance (safety) | A way around the control that somebody uses later (security) |

This is why each case is looked at three times, and why each action says what it does to all three. Conflicts are normal. They need a person who decides, not a skill that hides them.

## How the methods fit together

| Method | Where it is | Good for |
|---|---|---|
| 8D | The order of all steps, with containment first | Nothing is forgotten |
| Timeline and change analysis | `timeline` | What was different this time |
| Barrier analysis | `barriers` | Safety and security events, where several protections failed |
| Fishbone | The column `category` | Not looking only where it is easy |
| 5 whys | Causes that lead to causes | Getting from the symptom to something that can be changed |
| Fault tree | The column `gate` | Events that needed several things at once |

## What counts as a root cause

- It can be changed by the organization, or by somebody it has a contract with.
- It says exactly what was missing or wrong. "Communication" is a topic, not a cause.
- It was tested. With it the problem comes, and without it the problem stays away.
- It is not a person. If a person made a mistake, look for the conditions, the unclear screen, the missing time, and for the check that should have caught it.

## Combinations of causes

`all` means that every cause below was needed. `any` means that one was enough. From this the tool calculates the smallest combinations of root causes that are enough for the problem (minimal cut sets). An action has to break each of them. A combination of a single cause means that nothing else stood in the way: add a barrier.

## Strength of actions

An action that removes the cause works at night, in a hurry and with new people. A procedure or training works only while people remember it. Both can be right, but not alone. The order is the hierarchy of controls that is common in occupational safety, used here for security and quality, too.

## How long to wait

If something happened `n` times in `T` days before, and never in `d` days afterward, how likely is that if nothing had changed? The exact answer is `(T / (T + d))` to the power of `n`. The tool looks for the first `d` with 5% or less. `effect` uses the same test, also when it happened a few times afterward.

| Before | Quiet days needed |
|---|---|
| 2 in 180 days | 625 |
| 6 in 180 days | 117 |
| 15 in 180 days | 40 |

The fewer events there were, the longer it takes, because the old rate is not well known either.

A single event does not show how often it comes. Then the tool uses 90 days, and that is a convention, not a proof. Better: look for a number that moves earlier, such as warnings, near misses or failed logins.

## What the cases have in common

Look at the report every quarter. If the same answer comes in three cases or more, such as hurry, skipped checks or missing maintenance, stop treating the cases one by one. Few cases do not prove a pattern, but they are a good reason to look.

## Interviews

Ask people soon, alone, and without blame. Say why you ask. "What did you see, and what did you expect?" is better than "why did you do that?". Write down what they say, not what it means. An AI does not question somebody about a possible offense, and leaves talks about harm or injury to people.
