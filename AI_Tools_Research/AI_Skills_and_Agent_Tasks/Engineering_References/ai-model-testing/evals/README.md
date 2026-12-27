# Evals

```
python3 evals/run_evals.py
```

Takes less than a minute, and uses no internet. No AI is asked, and no model is loaded. Every plant, answer, file and person is invented. It checks that each list is whole and has the names of its edition. Each question gets invented right and wrong answers, from [`answers.json`](./answers.json), and has to tell them apart. Model files, tool servers, records and projects with planted mistakes have to be found, and clean ones must have no question. Scores of benchmarks have to be recorded with their doubts, and must not show a check. It tries to cheat: call a forbidden answer right, leave out a line, choose easier questions, test one's own AI, ask in the running plant, let an AI approve a version or pass a safety test, and change the record. The real tools for control logic, interfaces, verification, validation, corrective action and the POA&M read its files, and it reads theirs.

Some small files here look like harmful model files. They only name a function, are never loaded, and do nothing.
