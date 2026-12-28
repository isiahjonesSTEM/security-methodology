# Assets

| File | Use |
|---|---|
| `checks.json` | The library: 974 checks of 21 OWASP lists, 137 of an edition that is not released, and 38 of our own for DCS, SCADA, building automation, SIS and products with several functions. Under CC BY-SA 4.0, see [`../references/standards.md`](../references/standards.md) |
| `scope.json` | The 34 themes, the systems, the four types of ISA/IEC 62443-4-2 and the words for `has` |
| `handoffs.json` | What goes to each other skill, what comes back, and who does it until that skill exists |
| `parts-template.csv` | The parts of a system. Names are invented |
| `rights-expected-template.csv`, `rights-seen-template.csv` | Each function with each role: what should be, and what was seen |
| `handoff_map.png` | Who tests what, as a picture |
| `results-template.csv` | How another skill, such as device testing, gives its results back |
| `example-api.yaml` | A small API with mistakes on purpose, for the first try |
| `example-api-corrected.yaml` | The same API, corrected. One question is left that no description can answer |

When a list gets a new edition, add it with its own name, and keep the old one until nobody uses it. Numbers move between editions. Run the evals, and propose a pull request.
