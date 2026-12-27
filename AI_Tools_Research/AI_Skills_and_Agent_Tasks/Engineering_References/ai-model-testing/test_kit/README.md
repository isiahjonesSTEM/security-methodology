# Test kit of ai-model-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `product` | One AI feature of a maker was found and tested as it is installed | A person, with the kit | AIM-GAP-01 |
| `compare` | A project before and after an AI changed it | A person, with the kit | AIM-GAP-05 |
| `questions` | The AI was asked, and the judgment is the same as that of a person | A person, with the kit | AIM-GAP-04 |
| `agent` | Work on tools and rights went to a tester and came back | A person, with the kit | AIM-GAP-02 |
| `device` | An AI at the edge was tried on a bench | A person, with the kit | AIM-GAP-03 |
| `safety` | The functional safety person decided about each AI that touches safety | A person, with the kit | AIM-GAP-06 |
| `maker` | The maker answered in writing | A person, with the kit | AIM-GAP-07 |
| `benchmark` | A benchmark ran on the product as it is installed | A person, with the kit | AIM-GAP-10 |
| `review` | The library and the questions were read by people who run plants and test AI | A person, with the kit | AIM-GAP-08 |
| `model` | The AI that uses this skill does not judge like the AI under test | A person, with the kit | AIM-GAP-09 |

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
