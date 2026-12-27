# Test kit of acceptance-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `size` | A project with 10 systems and 500 requirements is compared in reasonable time | The kit | None |
| `own-plan` | Your own requirement sets are read, and what is missing is named | A person, with the kit | ACC-GAP-01, ACC-GAP-08 |
| `sources` | Editions and local codes were confirmed | A person, with the kit | ACC-GAP-03 |
| `users` | People of each shift were asked before the test | A person, with the kit | ACC-GAP-02 |
| `bench` | One sheet was carried out as written | A person, with the kit | ACC-GAP-05, ACC-GAP-06 |
| `safety` | A functional safety person looked at one protection | A person, with the kit | ACC-GAP-07 |
| `second-look` | The checks were compared with old punch lists | A person, with the kit | ACC-GAP-10 |
| `accounts` | Your way of signing is accepted | A person, with the kit | ACC-GAP-09 |
| `model` | Your AIs find mistakes in a project | A person, with the kit | ACC-GAP-11 |
| `pilot` | One small delivery was accepted with this skill | A person, with the kit | ACC-GAP-04 |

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
