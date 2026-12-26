# Test kit of poam-and-traceability

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `exports` | The exports open correctly in your office programs | A person, with the kit | POAM-GAP-05 |
| `dashboard` | The live dashboard works in your browser | A person, with the kit | None |
| `tracker-csv` | A copy of your own tracking table is updated and nothing else in it changes | A person, with the kit | None |
| `jira` | Jira, Azure DevOps, ServiceNow or a workbook takes the changes | A person, with the kit | POAM-GAP-01 |
| `github-issues` | Issues are written in a private repository | A person, with the kit | POAM-GAP-02 |
| `shared-drive` | Two computers can use the record on your shared drive one after the other | A person, with the kit | POAM-GAP-06 |
| `model` | Your chat model keeps the approval rules | A person, with the kit | POAM-GAP-07 |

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
