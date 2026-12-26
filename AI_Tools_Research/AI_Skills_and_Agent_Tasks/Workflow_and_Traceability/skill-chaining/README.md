# Skill chaining

`chain.py` passes a finding from one skill to another. Every link that depends on a pull request waits until a person has merged it.

## Use

```
python3 chain.py handoff --evidence evidence.json --needs defect-testing:sql --reason "why it is needed" --out handoffs
python3 chain.py route --folder handoffs
```

| Result | Meaning |
|---|---|
| `run` | The skill exists, and a person merged any pull request it depends on |
| `waiting` | A person has not decided the pull request yet |
| `needs_person` | No skill in `catalog.json` does this yet |
| `stopped` | A person rejected it, a bot merged it, the chain loops, or it reached six links |

`--no-wait` is for a next step that does not depend on the pull request.

## What a handoff holds

The chain ID, every earlier skill with its finding and pull request, the capability needed, the reason, and the finding with its file, line and commit.

## Limits

It decides what may run; it does not start skills. It reads GitHub only. It trusts the handoff files, so keep that folder writable only by your automation. It checks that a user account did the merge, but it cannot tell whether a person or a script was using that account. Branch protection with required reviews closes that gap.

[`GAPS.md`](./GAPS.md) says why, and what a person adds, how and where, to close each limit.
