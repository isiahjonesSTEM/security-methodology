# Test kit of kotlin-security-defect-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `reading` | The scanner finds the same defects here as on Linux | The kit | KT-GAP-05 |
| `names` | Every word and package of the Kotlin on this computer is classified | The kit | KT-GAP-14 |
| `compiled` | A class made here, and a finished app, are read correctly | The kit | None |
| `proof` | Proofs compile, run and catch a missing value, a wrong file, a stored object and an inline function here | The kit | None |
| `threads` | Proofs catch a deadlock, a lost update, a coroutine that cannot be stopped and a pattern that never ends here | The kit | None |
| `guard` | A proof that would leave this computer is stopped | The kit | None |
| `own-tests` | The skill's own tests pass here | The kit | None |
| `product` | The checks for your app, service or library are right on a real project of yours | A person, with the kit | KT-GAP-06, KT-GAP-07, KT-GAP-08 |
| `android` | The open parts and the life of your app were tried on an emulator or a test phone | A person, with the kit | KT-GAP-01 |
| `apple` | The shared code was run on a Mac | A person, with the kit | KT-GAP-02 |
| `target` | A proof gives the same result with the compiler of your target | A person, with the kit | KT-GAP-04 |
| `hardware` | A proof that used stand-ins gives the same result with the real device | A person, with the kit | KT-GAP-03 |
| `github` | A real pull request opens in a private repository | A person, with the kit | KT-GAP-17 |
| `model` | Your chat or multimodal model finds the labeled defects | The kit | KT-GAP-16 |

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
