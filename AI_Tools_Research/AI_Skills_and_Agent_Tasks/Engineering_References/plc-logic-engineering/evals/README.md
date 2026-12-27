# Evals

```
python3 evals/run_evals.py
```

Takes about a minute, and uses no internet. Every plant, signal and person is invented. It checks that each condition of the library has an effect, a cause, a test, a design rule and official names. It runs timers, edges, latches and counters, and searches logic with planted mistakes: each has to be found, its way has to work when it is played again, and the corrected logic must have none. It reads exports of ladder, SFC and Rockwell, and recordings. It tries to cheat: approve a list that nobody was asked about, call a clean recording a proof, test one's own work, test in production, let an AI pass a safety test, and change the record. The real tools for verification, validation, corrective action and the POA&M read its lists, and it reads theirs. Nothing is sent.

[`../test_kit/compare_with_matiec.py`](../test_kit/compare_with_matiec.py) and [`../test_kit/compare_drawings.py`](../test_kit/compare_drawings.py) compare the readers with a real compiler. They need matiec and gcc, so they are not part of the evals.

`tia-sample.xml` is an invented block in the XML format of TIA Portal. It was valid against the schema of the maker for V21.
