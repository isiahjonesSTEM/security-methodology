# Gap closure

Every skill has gaps: things it does not check, and places where it was never tried. This shared tool keeps them in the open and shows a person how to close each one.

| File | What it does |
|---|---|
| `gaps.py` | Lists, builds, checks and closes gaps |
| `kit_runner.py` | What every test kit shares: steps, results and the report |

Each skill's folder holds:

- `gaps.json`, the source, and `GAPS.md`, the page made from it. Every gap says what is missing, **why** it is not in the skill, **what** to add, **how**, and **where**, down to the file and the name in it.
- `test_kit`, which runs on your computer and shows what works there.

A gap can also name a planned skill and what a person should put into it. `INTERDEPENDENCIES.md` collects these for each planned skill.

## Use

```
python3 gaps.py list
python3 gaps.py kit c-security-defect-testing
python3 gaps.py close c-security-defect-testing C-GAP-03 --by "Dana Lee" --evidence kit-results/kit-results.json
```

Only a person closes a gap. If the gap has a test kit step, the evidence has to show that the step passed. An AI may prepare the change and run the kit.

## Adding a gap

Add an entry to `gaps.json`, then run `gaps.py build` and `gaps.py check`. The check stops if a part is empty, a file does not exist, a planned skill is unknown, or a planned skill was finished and the gap was forgotten.

A name typed with `--by` is not checked against an account. The review of your pull request is.
