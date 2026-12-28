# Test kit of sql-security-defect-testing

Shows what works on **your** computer, with your tools and your services. Run it wherever the skill was not tried yet. [`../GAPS.md`](../GAPS.md) says what to add when a step fails.

```
python3 test_kit/kit.py --list
python3 test_kit/kit.py
```

| Step | What it shows | Who does it | Gap |
|---|---|---|---|
| `reading` | The scanner finds the labeled defects here, too | The kit | None |
| `copies` | Which databases run here as private copies | The kit | None |
| `surface` | Every function, word, type and setting of the databases here is classified | The kit | None |
| `own-tests` | The skill's own tests pass here | The kit | None |
| `project` | The findings in a real project of yours are right | A person, with the kit | SQL-GAP-03, SQL-GAP-07 |
| `facts` | The query file works on your server, and its answer is understood | The kit | None |
| `engine` | Tests run on a real server of yours, and nothing stays there | A person, with the kit | SQL-GAP-01, SQL-GAP-02 |
| `dacpac` | Procedures are taken out of your dacpac or project file | A person, with the kit | SQL-GAP-05 |
| `tools` | SQL is found in the files of your HMI, historian, report or ETL tool | A person, with the kit | SQL-GAP-04 |
| `github` | A real pull request opens in a private repository | A person, with the kit | SQL-GAP-10 |
| `safety` | A functional safety person agrees with the safety findings | A person, with the kit | SQL-GAP-08 |
| `model` | Your chat or multimodal model finds the labeled defects | The kit | SQL-GAP-09 |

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
