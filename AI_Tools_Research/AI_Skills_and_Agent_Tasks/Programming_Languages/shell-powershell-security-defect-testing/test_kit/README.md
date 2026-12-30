# Test kit of shell-powershell-security-defect-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `reading` | The scanner finds the same defects here as on Linux | The kit | None |
| `surface` | Every command of the shells, PowerShell, Tcl and Expect on this computer is classified | The kit | None |
| `fence` | A proof gets a private computer here, and nothing leaves it | The kit | SH-GAP-07 |
| `shells` | Three proofs give the right result in every shell of this computer | The kit | SH-GAP-04 |
| `powershell` | Proofs give the right result in every PowerShell 6 or 7 of this computer | The kit | None |
| `tcl` | Proofs of Tcl and Expect run here | The kit | None |
| `batch` | Proofs of batch files run in Wine here | The kit | None |
| `own-tests` | The skill's own tests pass here | The kit | None |
| `windows-powershell` | The same proofs give the same result in Windows PowerShell 5.1 | A person, with the kit | SH-GAP-01 |
| `windows-batch` | Proofs of batch files give the same result in the cmd of Windows | A person, with the kit | SH-GAP-02 |
| `endpoint` | An endpoint or task refuses what it must refuse | A person, with the kit | SH-GAP-03 |
| `device` | The proofs run with the shell of your device | A person, with the kit | SH-GAP-05 |
| `delete` | A delete with everything below is written down and not carried out | A person, with the kit | SH-GAP-06 |
| `project` | The checks are right on real scripts of yours | A person, with the kit | SH-GAP-10, SH-GAP-11 |
| `github` | A real pull request opens in a private repository | A person, with the kit | SH-GAP-15 |
| `model` | Your chat or multimodal model finds the labeled defects | The kit | SH-GAP-14 |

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
