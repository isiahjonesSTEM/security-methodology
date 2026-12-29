# Test kit of javascript-security-defect-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `reading` | The scanner finds the same defects here as on Linux | The kit | JS-GAP-04 |
| `names` | Every public name of the Node.js on this computer is classified | The kit | JS-GAP-14 |
| `packages` | Packages and their versions are read from a project made here | The kit | None |
| `proof` | Proofs run and catch a missing value, a wrong file and a wrong number here | The kit | None |
| `time` | Proofs catch a program that is blocked, an update that gets lost and an error nobody handles here | The kit | None |
| `guard` | A proof that would leave this computer is stopped | The kit | None |
| `own-tests` | The skill's own tests pass here | The kit | None |
| `product` | The checks for your product, framework or flow are right on a real project of yours | A person, with the kit | JS-GAP-01, JS-GAP-02, JS-GAP-06, JS-GAP-07, JS-GAP-09 |
| `old-version` | A proof gives the same result on the old engine or version of your product | A person, with the kit | JS-GAP-03 |
| `browser` | A proof with the small page gives the same result in the real browser of your panel | A person, with the kit | JS-GAP-05 |
| `hardware` | A proof that used stand-ins gives the same result on the real gateway | A person, with the kit | JS-GAP-08 |
| `github` | A real pull request opens in a private repository | A person, with the kit | JS-GAP-17 |
| `model` | Your chat or multimodal model finds the labeled defects | The kit | JS-GAP-16 |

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
