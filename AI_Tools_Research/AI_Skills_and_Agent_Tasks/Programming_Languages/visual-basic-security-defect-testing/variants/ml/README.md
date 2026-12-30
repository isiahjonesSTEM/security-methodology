# Variant for machine learning models

A classifier, ranker or anomaly model cannot follow instructions, so it gets data and a fixed format instead of a prompt.

| File | What it is |
|---|---|
| `finding.schema.json` | JSON Schema for one candidate. A model's output must match it before any other skill accepts it. |
| `samples.jsonl` | One labeled procedure per line: the code, whether it has a defect, which checks apply. |
| `export_training.py` | Turns your own tested results into training records, so a model learns from proven defects |
| `build_samples.py` | Rebuilds `samples.jsonl` from `../../evals/samples`. |

## Using it

1. Score code one procedure at a time.
2. Write each result in the format of `finding.schema.json`, with `result` set to `candidate`. A score is never a confirmation.
3. Give the candidates to an agent running `../../SKILL.md`, which tests them and asks a person.

## Teaching a model with your results

```
python3 variants/ml/export_training.py --results work/results/results.json \
    --code work/code --out training.jsonl
```

Modules, classes, forms, scripts, web pages, Visual Basic .NET code and macros inside of Office files are exported, each with its kind of Visual Basic. Only tested findings are exported, because only those have a known answer. Findings in cells, project files and compiled programs are counted and left out, because they are not code. The file contains your code, so keep it private.

## Limits

`samples.jsonl` is small and made by hand. Use it to test that a pipeline works and to compare models on the same cases. It is far too small to train on, and it must be kept out of training data or it stops being a fair test. Real decisions made by reviewers are the better training source, with the owner's permission.

Before relying on a model, measure its misses and false alarms on code from the same kind of project, and set the score limit from the cost of each.
