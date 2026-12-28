# Test kit of dynamic-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | DYN-GAP-11 |
| `size` | 2000 cases are planned and compared in reasonable time | The kit | None |
| `speed` | How fast this computer sends and gets an answer | The kit | None |
| `own-tool` | Your own tool tells good, refused and lost apart | A person, with the kit | DYN-GAP-02, DYN-GAP-09 |
| `first-run` | One order ran on a real device | A person, with the kit | DYN-GAP-01 |
| `io-box` | Ten channels of an I/O box were compared with a meter | A person, with the kit | DYN-GAP-03 |
| `timing` | One time was measured in hardware, too | A person, with the kit | DYN-GAP-04 |
| `power` | A device came back from power loss and a broken update | A person, with the kit | DYN-GAP-05 |
| `safety` | One protection went through its cases with a person at each step | A person, with the kit | DYN-GAP-06 |
| `intrusive` | One intrusive case was run on real hardware under a signed order | A person, with the kit | DYN-GAP-07 |
| `accounts` | One day of testing was compared with the entry list of the lab | A person, with the kit | DYN-GAP-08 |
| `second-look` | The checks were compared with old faults | A person, with the kit | DYN-GAP-12 |
| `model` | Your AIs find planted faults | A person, with the kit | DYN-GAP-10 |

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
