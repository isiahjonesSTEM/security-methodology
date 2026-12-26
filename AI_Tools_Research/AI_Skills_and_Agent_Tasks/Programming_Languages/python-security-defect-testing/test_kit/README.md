# Test kit of python-security-defect-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `reading` | The scanner finds the same defects here as on Linux | The kit | None |
| `surface` | Every module, builtin and syntax element of this Python is classified | The kit | PY-GAP-02 |
| `tls` | The local TLS lab starts here with its good and bad certificates | The kit | None |
| `differences` | The facts behind the platform checks are true on this system | The kit | None |
| `own-tests` | The skill's own tests pass here | The kit | PY-GAP-07 |
| `platform-api` | The platform, safety and access checks are right on a real project of yours | A person, with the kit | PY-GAP-01, PY-GAP-03, PY-GAP-04 |
| `other-host` | Code comes in from your own git server | A person, with the kit | PY-GAP-10 |
| `github` | A real pull request opens in a private repository | A person, with the kit | None |
| `model` | Your chat or multimodal model finds the labeled defects | The kit | PY-GAP-09 |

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
