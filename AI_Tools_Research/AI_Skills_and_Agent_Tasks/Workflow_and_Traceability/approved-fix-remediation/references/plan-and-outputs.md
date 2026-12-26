# Plan form and output files

## `remediation-plan.json`

A person fills this in. An unsigned form is refused, and one mistake stops the whole form before anything is recorded.

```json
{
  "decided_by": "Dana Lee",
  "decided_on": "2027-01-04",
  "fixes": [
    {
      "items": ["PL-0011", "PL-0012"],
      "what": "Network call without a timeout can wait forever",
      "fix_by": "ai",
      "found_in": "test, production: Line 2",
      "fix_in": "test, production: Line 2",
      "ai_in_production": "no",
      "reason": ""
    }
  ]
}
```

| Field | Write |
|---|---|
| `fix_by` | `ai`, `person`, or nothing to decide later |
| `found_in` | Every environment that has the problem now |
| `fix_in` | Every environment that gets the fix |
| `ai_in_production` | `yes` only to let the AI apply this fix in production |
| `reason` | Needed if the fix skips an environment that has the problem, or if `ai_in_production` is `yes`. Then say when, and how to undo it |

## Environments

`development`, `test`, `staging`, `production` and `unknown`. Add a detail after a colon to tell them apart: `production: Line 2`. Other names are refused, so a live system cannot be missed because it was called something else. Old systems still in use are production. `unknown` counts as production until a person says what it is, and a fix cannot be sent to it.

## Who can do what

| Step | Person | AI |
|---|---|---|
| Approve a fix | Yes | No |
| Choose who fixes it and where | Yes | No |
| Make a fix given to the AI | Yes | Yes |
| Make a manual fix | Yes | No |
| Apply it outside production | Yes | Yes, in the planned environments |
| Apply it in production | Yes | Only if a person allowed it for that item, after a passed test |
| Merge | Yes | No |
| Close | Yes, with a reason if an environment is missing | Only if a person allowed it, and the fix is in place everywhere it is needed |

A plan ends when its item opens again. A new approval needs a new plan.

## Output files

| File | Contents |
|---|---|
| `remediation-questions.md` | What the person has to choose |
| `applied-ID.json` | One fix: approver, plan, commit, retest result and how to undo it |
| `remediation.json` | All branches, and what was not applied and why |
| `approved-fixes-….md` | The pull request text for each branch |
| `approved-fixes-….patch` | The same change as one file, for any other tool |

The folder keeps itself out of git, because these files describe weaknesses.
