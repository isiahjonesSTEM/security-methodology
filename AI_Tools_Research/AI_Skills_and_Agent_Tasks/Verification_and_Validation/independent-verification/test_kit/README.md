# Test kit of independent-verification

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `documents` | Your real requirement list is read completely | A person, with the kit | VER-GAP-01, VER-GAP-06, VER-GAP-07 |
| `bench` | A result from your test equipment works as evidence | A person, with the kit | VER-GAP-05 |
| `safety` | Your functional safety person accepts how safety claims are handled | A person, with the kit | VER-GAP-04 |
| `pilot` | A small real project goes from requirements to an accepted report | A person, with the kit | VER-GAP-08 |
| `model` | Your chat or multimodal model keeps the rules in every role | A person, with the kit | VER-GAP-09 |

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
