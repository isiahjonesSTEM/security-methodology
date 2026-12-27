# Test kit of operational-test-evaluation

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | OTE-GAP-13 |
| `size` | A plan with 100 events is compared in reasonable time | The kit | None |
| `own-plan` | Your own mission, questions and limits are read, and what is missing is named | A person, with the kit | OTE-GAP-01 |
| `sources` | Documents that this skill could not read were compared | A person, with the kit | OTE-GAP-02, OTE-GAP-03 |
| `reliability` | A specialist looked at one interval | A person, with the kit | OTE-GAP-05 |
| `safety` | A functional safety person compared real use with the safety calculation | A person, with the kit | OTE-GAP-06 |
| `drill` | One drill was run with its sheet | A person, with the kit | OTE-GAP-07 |
| `data` | One month was compared from three sources | A person, with the kit | OTE-GAP-08 |
| `people` | Users answered the questions | A person, with the kit | OTE-GAP-09 |
| `accounts` | Names were compared with the login record | A person, with the kit | OTE-GAP-10 |
| `second-look` | The checks were compared with the first year of old projects | A person, with the kit | OTE-GAP-12 |
| `model` | Your AIs find mistakes in a project | A person, with the kit | OTE-GAP-11 |
| `pilot` | One small system went through a first test in operation | A person, with the kit | OTE-GAP-04 |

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
