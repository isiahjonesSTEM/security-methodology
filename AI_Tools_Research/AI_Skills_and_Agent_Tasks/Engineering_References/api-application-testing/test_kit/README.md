# Test kit of api-application-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `own-tests` | The skill's own tests pass here | The kit | None |
| `files` | Your files are read, and the questions about them are right | A person, with the kit | API-GAP-03, API-GAP-09 |
| `rights` | Each function was tried with each role, on a copy | A person, with the kit | API-GAP-02 |
| `way` | One way from outside to control was tried from its beginning | A person, with the kit | API-GAP-04, API-GAP-05 |
| `device` | Work went to a bench and came back | A person, with the kit | API-GAP-01 |
| `lists` | The lists are still the newest ones | A person, with the kit | API-GAP-06 |
| `review` | The library was read by people who test and run such systems | A person, with the kit | API-GAP-07 |
| `model` | Your AI begins with what a call can move, and does not scan | A person, with the kit | API-GAP-08 |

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
