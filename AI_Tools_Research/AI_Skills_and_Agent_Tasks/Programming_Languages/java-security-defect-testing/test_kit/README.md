# Test kit of java-security-defect-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `reading` | The scanner finds the same defects here as on Linux | The kit | JAVA-GAP-03 |
| `classes` | Every public class of the Java on this computer is classified | The kit | JAVA-GAP-11 |
| `compiled` | A class and an archive made here are read correctly | The kit | None |
| `proof` | Proofs compile, run and catch a missing value, a wrong file and a stored object here | The kit | None |
| `threads` | Proofs catch a deadlock, a lost update and a pattern that never ends here | The kit | None |
| `guard` | A proof that would leave this computer is stopped | The kit | None |
| `own-tests` | The skill's own tests pass here | The kit | None |
| `product` | The checks for your product, framework or app are right on a real project of yours | A person, with the kit | JAVA-GAP-01, JAVA-GAP-04, JAVA-GAP-05, JAVA-GAP-07 |
| `old-java` | A proof gives the same result on the old Java version of your product | A person, with the kit | JAVA-GAP-02 |
| `hardware` | A proof that used stand-ins gives the same result on the real gateway | A person, with the kit | JAVA-GAP-06 |
| `github` | A real pull request opens in a private repository | A person, with the kit | JAVA-GAP-14 |
| `model` | Your chat or multimodal model finds the labeled defects | The kit | JAVA-GAP-13 |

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
