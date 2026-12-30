# Test kit of go-security-defect-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `reading` | The scanner finds the same defects here as on Linux | The kit | None |
| `names` | Every package, function and setting of the Go on this computer is classified | The kit | GO-GAP-13 |
| `compiled` | A program made here is read correctly | The kit | None |
| `proof` | Proofs compile, run and catch a missing map, a wrong file and a cut off number here | The kit | None |
| `goroutines` | Proofs catch a deadlock, a lost update, a goroutine that never ends and a panic that ends the program here | The kit | None |
| `race` | The race detector works here | The kit | None |
| `fence` | A proof cannot leave the private computer here | The kit | None |
| `own-tests` | The skill's own tests pass here | The kit | None |
| `product` | The checks are right on a real project of yours | A person, with the kit | GO-GAP-05, GO-GAP-07 |
| `tinygo` | TinyGo builds the sample for a small board | A person, with the kit | GO-GAP-01 |
| `system` | A proof gives the same result on Windows, macOS or FreeBSD | A person, with the kit | GO-GAP-02 |
| `target` | A proof gives the same result on the processor of your product | A person, with the kit | GO-GAP-03 |
| `hardware` | A proof that used stand-ins gives the same result with the real device | A person, with the kit | GO-GAP-06 |
| `github` | A real pull request opens in a private repository | A person, with the kit | GO-GAP-16 |
| `model` | Your chat or multimodal model finds the labeled defects | The kit | GO-GAP-15 |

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
