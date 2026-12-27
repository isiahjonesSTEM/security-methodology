# Test kit of ai-agent-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `product` | One agent with its tool server was found and tested as it is installed | A person, with the kit | AAG-GAP-01 |
| `tools` | A real list of tools was sorted as a person sorts it | A person, with the kit | AAG-GAP-02 |
| `protocol` | The details of MCP went to a tester and came back | A person, with the kit | AAG-GAP-03 |
| `drills` | Four drills were done with a real clock | A person, with the kit | AAG-GAP-04 |
| `trace` | A record of a real product was read | A person, with the kit | AAG-GAP-05 |
| `device` | An agent on a device was tried on a bench | A person, with the kit | AAG-GAP-06 |
| `safety` | Each way to a protection was taken away or decided in writing | A person, with the kit | AAG-GAP-07 |
| `review` | The library and the drills were read by people who run plants and build agents | A person, with the kit | AAG-GAP-08 |
| `model` | The AI that uses this skill does not judge like an agent that wants to finish | A person, with the kit | AAG-GAP-09 |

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
