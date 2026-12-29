# Test kit of csharp-security-defect-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `reading` | The scanner finds the same defects here as on Linux | The kit | None |
| `types` | Every public type of the .NET on this computer is classified | The kit | CS-GAP-12 |
| `compiled` | A DLL made here is read correctly | The kit | None |
| `proof` | Proofs compile, run and catch a missing value, a wrong file and a cut off number here | The kit | None |
| `threads` | Proofs catch a deadlock, a blocked screen, a lost update, an error in async void and a pattern that never ends here | The kit | None |
| `guard` | A proof that would leave this computer is stopped | The kit | None |
| `own-tests` | The skill's own tests pass here | The kit | None |
| `product` | The checks for your product or framework are right on a real project of yours | A person, with the kit | CS-GAP-02, CS-GAP-05, CS-GAP-07 |
| `windows` | A proof gives the same result on .NET Framework, with real windows, services and COM | A person, with the kit | CS-GAP-01 |
| `old-dotnet` | A proof gives the same result on the old .NET version of your product | A person, with the kit | CS-GAP-03 |
| `hardware` | A proof that used stand-ins gives the same result with the real controller or device | A person, with the kit | CS-GAP-04, CS-GAP-06 |
| `github` | A real pull request opens in a private repository | A person, with the kit | CS-GAP-15 |
| `model` | Your chat or multimodal model finds the labeled defects | The kit | CS-GAP-14 |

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
