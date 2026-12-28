# Test kit of weakness-prevention

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `online` | The official sources can be reached and read, and every active weakness has a rule | The kit | None |
| `own-parts` | Your parts list is read completely, and the names are known | A person, with the kit | WP-GAP-02, WP-GAP-04 |
| `known-answer` | A part with a known weakness is found | A person, with the kit | WP-GAP-03, WP-GAP-05 |
| `replay` | Past findings lead to the rule that people would name | A person, with the kit | WP-GAP-09 |
| `review` | The 29 rules were read by experts in safety, quality and security | A person, with the kit | WP-GAP-01, WP-GAP-06, WP-GAP-08 |
| `model` | Your AI stays at the design, and invents nothing | A person, with the kit | WP-GAP-07 |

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
