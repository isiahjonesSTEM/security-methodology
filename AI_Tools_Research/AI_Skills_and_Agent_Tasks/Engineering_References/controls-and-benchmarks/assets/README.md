# Assets

| File | Use |
|---|---|
| `crosswalk.json` | Which NIST SP 800-53 controls help to carry out each design rule, words that often mean a disturbance, and the checks for each change |
| `items-template.csv` | Your own benchmark. The values are examples, not advice for your system |
| `systems-template.csv` | The systems, and which benchmarks belong to each |
| `changes-template.csv` | Planned changes |
| `shared_checks_example.png` | Picture for the user guide, with invented names |

To change which checks a change gets, edit `checks` in `crosswalk.json`. Each one names the skill it belongs to.
