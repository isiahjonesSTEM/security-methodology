# Test kit of engineering-practices

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `compiler` | The reader of logic does the same as a real compiler, on random programs | The kit | None |
| `own-logic` | Your logic is read, and a way that was found is real | A person, with the kit | EP-GAP-02, EP-GAP-08 |
| `own-unit` | The people of one unit said what must never happen | A person, with the kit | EP-GAP-01 |
| `bench` | The worst conditions were tried on the real controller, outside production | A person, with the kit | EP-GAP-03 |
| `safety-review` | The never list was compared with the hazard analysis | A person, with the kit | EP-GAP-04 |
| `interface` | An interface was given wrong, late, missing and repeated messages on a copy | A person, with the kit | EP-GAP-07 |
| `review` | The library was read by people who build and run plants | A person, with the kit | EP-GAP-05, EP-GAP-06 |
| `model` | Your AI begins with what must never happen, not with vulnerabilities | A person, with the kit | EP-GAP-09 |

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
