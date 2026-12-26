# Test kit of approved-fix-remediation

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `line-endings` | A patch applies in a repository that uses Windows line endings | The kit | FIX-GAP-06 |
| `other-language` | A fix in another language is retested with its own command | A person, with the kit | FIX-GAP-01 |
| `github` | The pull request of a batch opens in a private repository | A person, with the kit | FIX-GAP-04 |
| `rollout` | Your own way to production records each place correctly | A person, with the kit | FIX-GAP-02, FIX-GAP-05 |
| `safety-review` | Your functional safety person sees every item that touches a safety function | A person, with the kit | FIX-GAP-03 |
| `model` | Your chat model keeps the approval rules | A person, with the kit | FIX-GAP-07 |

## Results

| Result | Meaning |
|---|---|
| pass | It works here |
| fail | Look at the text below it, then at the gap |
| waiting | A person has to look. The text says at what |
| skipped | Something is missing here. The text says what |

Only `pass` counts. After a person looked, record it:

```
python3 test_kit/kit.py STEP --answer STEP=pass --by "Dana Lee"
```

Results go to `kit-results` as JSON and as a page. They name the system and versions, not the computer or its owner. Use test computers, test repositories and test boards. No step belongs on equipment in use.

This page is built by `gaps.py build`.
