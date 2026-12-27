# Test kit of iec-62443-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `size` | A plant with 300 components is compared in reasonable time | The kit | None |
| `own-plan` | Your own plant is read, and what is missing is named | A person, with the kit | IEC-GAP-03, IEC-GAP-08 |
| `sources` | Names and levels agree with your copies of the standards | A person, with the kit | IEC-GAP-01, IEC-GAP-02, IEC-GAP-13 |
| `product` | One product was tested from its own checklist | A person, with the kit | IEC-GAP-04, IEC-GAP-09 |
| `bench` | Wrong input, load and lost partners were tried on a bench | A person, with the kit | IEC-GAP-07 |
| `safety` | A functional safety person looked at one protection | A person, with the kit | IEC-GAP-10 |
| `second-look` | The levels were compared with another assessment | A person, with the kit | IEC-GAP-06 |
| `accounts` | Approvals came from the people whose names they have | A person, with the kit | IEC-GAP-11 |
| `model` | Your AIs find mistakes in a plant | A person, with the kit | IEC-GAP-12 |
| `pilot` | One small system was tested with this skill | A person, with the kit | IEC-GAP-05 |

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
