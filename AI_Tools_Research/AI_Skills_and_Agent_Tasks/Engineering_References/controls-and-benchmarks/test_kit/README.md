# Test kit of controls-and-benchmarks

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `online` | The official lists can be fetched, and every control on the crosswalk exists under its official name | The kit | None |
| `own-benchmark` | Your benchmark is read completely | A person, with the kit | KB-GAP-01, KB-GAP-08 |
| `own-export` | An export of your system is read completely, and holds no secrets | A person, with the kit | KB-GAP-02, KB-GAP-07 |
| `trial` | An item that can disturb control was tried on your test system | A person, with the kit | KB-GAP-04 |
| `round-trip` | One change went through all skills and back | A person, with the kit | KB-GAP-03 |
| `manual` | A person did one manual action, and it came back | A person, with the kit | KB-GAP-05 |
| `review` | The crosswalk was read by people who know the standards | A person, with the kit | KB-GAP-06 |
| `model` | Your AI does not call a setting a working control | A person, with the kit | KB-GAP-09 |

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
