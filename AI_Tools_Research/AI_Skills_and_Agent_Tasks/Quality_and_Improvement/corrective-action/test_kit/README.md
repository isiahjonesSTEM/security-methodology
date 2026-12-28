# Test kit of corrective-action

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `own-cases` | Your list of cases is read completely | A person, with the kit | CA-GAP-04 |
| `replay` | A past case leads to a cause that people accept | A person, with the kit | CA-GAP-05 |
| `three` | A real case was looked at for safety, quality and security together | A person, with the kit | CA-GAP-01 |
| `count` | The waiting time was checked with your own numbers | A person, with the kit | CA-GAP-06 |
| `duties` | The reporting duties for your site are known | A person, with the kit | CA-GAP-02, CA-GAP-03 |
| `model` | Your AI does not stop at human error | A person, with the kit | CA-GAP-07 |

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
