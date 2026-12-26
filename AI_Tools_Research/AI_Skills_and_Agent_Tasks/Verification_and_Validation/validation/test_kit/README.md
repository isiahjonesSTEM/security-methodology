# Test kit of validation

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `exports` | An export of your devices is read completely | A person, with the kit | VAL-GAP-01 |
| `walkdown` | The export agrees with the device itself | A person, with the kit | VAL-GAP-02 |
| `schedule` | A change is noticed on the next planned run | A person, with the kit | VAL-GAP-03 |
| `users` | Real users tried one need in the real place | A person, with the kit | VAL-GAP-04 |
| `stages` | A FAT, SAT or UAT was run from the sheet | A person, with the kit | VAL-GAP-05 |
| `history` | A corrective action was judged with numbers from before and after | A person, with the kit | VAL-GAP-06 |
| `changes` | Your change list is read completely | A person, with the kit | VAL-GAP-07 |
| `reach` | The tool names what a past event really touched | A person, with the kit | VAL-GAP-08 |
| `pilot` | A real handover or change was validated to a decision | A person, with the kit | VAL-GAP-10 |
| `model` | Your chat or multimodal model keeps the rules in every role | A person, with the kit | None |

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
