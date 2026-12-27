# Test kit of iot-device-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `emb3d` | The properties agree with the data file of MITRE | The kit | IOT-GAP-04 |
| `panel` | One real panel went from the walk to the report | A person, with the kit | IOT-GAP-03 |
| `firmware` | Somebody who may look into the firmware, or the maker, gave a report | A person, with the kit | IOT-GAP-01 |
| `bench` | People tried a spare device | A person, with the kit | IOT-GAP-02 |
| `relay` | A protection engineer read the conditions for relays | A person, with the kit | IOT-GAP-05 |
| `meter` | A person from metrology read the list for one meter | A person, with the kit | IOT-GAP-06 |
| `network` | Two people filled in the same table of ways | A person, with the kit | IOT-GAP-07 |
| `review` | The library was read by people who run such devices | A person, with the kit | IOT-GAP-08 |
| `model` | The AI that uses this skill does not guess | A person, with the kit | IOT-GAP-09 |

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
