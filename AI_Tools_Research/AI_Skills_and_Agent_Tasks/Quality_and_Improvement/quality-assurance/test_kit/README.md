# Test kit of quality-assurance

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `own-plan` | Your own plan is read, and what is missing is named | A person, with the kit | QA-GAP-05 |
| `sources` | Numbers and names of the standards agree with your copies | A person, with the kit | QA-GAP-01, QA-GAP-02, QA-GAP-03 |
| `safety` | A functional safety person read a plan | A person, with the kit | QA-GAP-04 |
| `accounts` | Approvals came from the people whose names they have | A person, with the kit | QA-GAP-06 |
| `limits` | The limits were compared with your own results | A person, with the kit | QA-GAP-07 |
| `walk` | Somebody walked through the work with the people who do it | A person, with the kit | QA-GAP-08 |
| `model` | Your AIs find mistakes in a plan | A person, with the kit | QA-GAP-09 |
| `pilot` | One small project was planned and compared with this skill | A person, with the kit | QA-GAP-10 |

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
