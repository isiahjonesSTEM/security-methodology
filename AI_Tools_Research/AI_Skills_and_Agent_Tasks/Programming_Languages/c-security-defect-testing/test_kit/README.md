# Test kit of c-security-defect-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `reading` | The scanner finds the same defects here as on Linux | The kit | None |
| `headers` | Every function in this system's C headers is classified | The kit | None |
| `compiled` | The protections of a program built here are read correctly | The kit | None |
| `proof` | A proof program builds, runs and catches a memory defect here | The kit | None |
| `threads` | The thread checker catches a race here | The kit | None |
| `unset` | The memory checker catches a value read before it is set (clang on Linux) | The kit | C-GAP-03 |
| `own-tests` | The skill's own tests pass here | The kit | None |
| `platform-api` | The Windows, macOS or embedded checks are right on a real project of yours | A person, with the kit | C-GAP-01, C-GAP-02, C-GAP-06, C-GAP-07 |
| `firmware` | Your embedded compiler, its version and its output are recognized | A person, with the kit | C-GAP-04 |
| `hardware` | A proof that used stand-ins gives the same result on the real board | A person, with the kit | C-GAP-05 |
| `github` | A real pull request opens in a private repository | A person, with the kit | C-GAP-12 |
| `model` | Your chat or multimodal model finds the labeled defects | The kit | C-GAP-11 |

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
