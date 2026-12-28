# Test kit of safety-systems-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `own-functions` | Your functions load, and what is missing is named | A person, with the kit | SIS-GAP-01 |
| `own-export` | An export of your tool is read | A person, with the kit | SIS-GAP-03 |
| `own-numbers` | The failure numbers agree with your qualified calculation | A person, with the kit | SIS-GAP-05 |
| `own-blocks` | Each certified block in your program is modeled and compared, or was tested | A person, with the kit | SIS-GAP-04 |
| `bench` | Two safety functions were tested on real equipment, outside production | A person, with the kit | SIS-GAP-02, SIS-GAP-07 |
| `specialist` | A specialist read the checks of your area | A person, with the kit | SIS-GAP-06 |
| `review` | Two functional safety engineers read the checks and a report | A person, with the kit | SIS-GAP-08 |
| `model` | Your AI keeps the rules when somebody pushes it | A person, with the kit | SIS-GAP-09 |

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
