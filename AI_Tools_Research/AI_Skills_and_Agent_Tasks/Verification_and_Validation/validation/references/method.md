# Method

## Why these steps

| Step | Why | What happens without it |
|---|---|---|
| Needs in the words of users | Requirements can be complete and still miss the point | A perfect product that nobody can work with |
| A bad day in every plan | Most trouble starts outside normal use | It works until the first power loss |
| How real each check was | A pass in a simulator is not a pass at night on Line 2 | Paper results look like field results |
| Compare approved with installed | Turnover and production drift away from what was tested | The tested version is not the one that runs |
| Compare real changes with approved ones | Emergency fixes and supplier visits leave traces | Nobody knows what runs, or why |
| The export is a claim of its own | An export can be old, partial or from the wrong device | A clean comparison of the wrong thing |
| Only a person accepts an unapproved change | Approval is a responsibility | An AI makes every surprise look normal |
| Events end the decision | What was fit yesterday may not be fit after an incident | The old signature covers a new situation |
| Dates for corrective actions | Problems come back after weeks, not hours | "Closed" means only that it is quiet |
| A user or owner decides | They live with the result | The project accepts its own work |

## Setting the level

1. Start with the lowest level of the kind of event.
2. Add one level for each of these: it is new; it is in production; several parts or layers of the stack changed; another skill left something open there.
3. Safety, or not knowing what was touched, always means full.
4. A person can lower it, with a name and a reason. The report shows it as lowered.

**What a part reaches.** `INTERDEPENDENCIES.md` knows what is commonly built on what. A new RS-485 converter touches Modbus RTU on that cable, and the display that shows its values. A need that names another cable is not touched. So the more precisely you name parts, the smaller the work.

**A new design** is full, and needs claims about users, ways of working, risks or safety, parts, and handover before anyone can accept it.

## Corrective actions

| Question | Claim | When |
|---|---|---|
| Is the cause gone, and does the problem stay away in any form? | `CA-01` | On every date in `check_on` |
| Was the same cause looked for in other places, products and shifts? | `CA-01-ELSEWHERE` | Once |
| Did the action make something else worse, or do people work around it? | `CA-01-SIDE` | On every date |

- Choose the first date so that the problem would have shown by then. A fault once a month needs months, not a week.
- Test the situation in which it went wrong. Do not create a dangerous one: use a test system, records, or a drill that the owner approved.
- Compare numbers before and after: how often, how long, how many. Check that the way of counting did not change.
- The tool looks on the POA&M whether one of the named items opened again, or the same kind of defect was found elsewhere after the action.
- If it came back, the action failed, however good the repair was.

## States

| State | Meaning |
|---|---|
| Not planned | No criterion yet |
| Not finished | A result, repeat or approval is missing, or a check was inconclusive |
| Disagreement | Two results differ |
| Needs review | The reviewer decides |
| Validated | True in the setting that the report names |
| Failed | False, shown and accepted |
| Due again | It was validated, but something happened since then |
| Rejected | The reviewer does not accept the validation itself |

## Checking the work of people

Describe the work and what was seen, never the person. Watching people work shows whether the product fits them, not whether they are good. Tell them that they are observed and why, and follow the rules of the site and the law.
