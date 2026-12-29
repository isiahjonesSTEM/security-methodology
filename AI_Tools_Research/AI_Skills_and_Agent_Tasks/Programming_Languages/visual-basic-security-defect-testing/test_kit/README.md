# Test kit of visual-basic-security-defect-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `reading` | The scanner finds the same defects here as on Linux | The kit | None |
| `surface` | Every word of the language and of the runtime library on this computer is classified | The kit | None |
| `net` | Proofs of Visual Basic .NET compile, run and catch a missing value, a hidden error, a deadlock and an early end here | The kit | VB-GAP-12 |
| `vba` | Proofs of VBA and Visual Basic 6 code run in LibreOffice here | The kit | None |
| `script` | Proofs of VBScript and classic ASP run in the script host here | The kit | None |
| `guard` | A proof that would leave this computer is stopped | The kit | None |
| `own-tests` | The skill's own tests pass here | The kit | None |
| `office` | The same proofs give the same result in Microsoft Office | A person, with the kit | VB-GAP-01 |
| `vb6` | The same proof gives the same result in Visual Basic 6 | A person, with the kit | VB-GAP-02 |
| `windows-script` | Proofs of VBScript give the same result in the script host of Microsoft | A person, with the kit | VB-GAP-03 |
| `product` | The checks are right on a real macro, screen project or script of yours | A person, with the kit | VB-GAP-09 |
| `access` | Modules of an Access database are read after an export | A person, with the kit | VB-GAP-05 |
| `hmi` | A proof that used stand-ins for tags gives the same result in the simulation of the real product | A person, with the kit | VB-GAP-04 |
| `github` | A real pull request opens in a private repository | A person, with the kit | VB-GAP-16 |
| `model` | Your chat or multimodal model finds the labeled defects | The kit | VB-GAP-15 |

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
