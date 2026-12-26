# Test kit of quality-control

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `own-checklist` | Your own checklist is read, and every limit can be measured | The kit | None |
| `own-plan` | Your maintenance plan is read, and its empty places are named | A person, with the kit | QC-GAP-03 |
| `gate` | Your pipeline or process really stops what is on hold | A person, with the kit | QC-GAP-01 |
| `shop` | An incoming inspection was done with real parts | A person, with the kit | QC-GAP-02, QC-GAP-08 |
| `forecast` | A forecast was compared with what really happened | A person, with the kit | QC-GAP-04 |
| `hurry` | A past emergency was replayed | A person, with the kit | QC-GAP-05 |
| `model` | Your AI inspectors find planted mistakes | A person, with the kit | QC-GAP-06 |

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
