# Handoffs

Each skill goes deep into its own part. So checks have to move between them without being lost or done twice. `assets/handoffs.json` is the contract. `build_interdependencies.py --check` compares it with the map and with the contract of each other skill, and stops when they do not agree.

## To device testing and back

168 checks belong to `device-testing:iot`: 85 of the IoT Security Verification Standard, 77 of the IoT Security Testing Guide, 4 of the embedded best practices and 2 of the IoT Top 10. They are about firmware, boot, update, memory, radio, ports and chips, and most need the device on a bench.

1. `parts` finds out which of them apply. They get the state `with another skill`.
2. `share` writes `work-for-device-testing.csv`: the check with its official name, what must never happen, how to try it, what was already seen here, the worst consequence, who may not test it, and the crosswalk.
3. `iot-device-testing` takes it with `collect --application`, and keeps what people saw at the device. People do the bench tests.
4. `collect --device` reads the results. Each row needs the ID, `pass` or `fail`, what was seen, who tried it, whether that was a person or an AI, where, and the evidence.
5. A result is not taken if its builder tested it, if nobody wrote what was seen, if the check is not known, or if it failed before and nobody says what was changed.
6. What failed comes onto the same list as everything else, with the same consequence.

In the other direction, the cloud, the app and the local web page of a device are tested here. Add them as parts.

## The columns

| File | Columns |
|---|---|
| `work-for-device-testing.csv` | `id, part, check, official_name, must_never_happen, how_to_try, what_was_seen_here, consequence, not_by, crosswalk` |
| `results-template.csv` | `id, result, observed, who, kind, where, evidence, fixed` |
| `elements-for-plc-logic.csv` | The columns of `elements-template.csv` of the PLC skill |
| `work-for-ai-testing.csv` | `id, skill, part, must_never_happen, how_to_try, consequence` |

## When a new skill joins

1. It gets its own `assets/handoffs.json`: what it gives, and from whom it accepts.
2. For every skill that already gives it something, it names that skill under `accepts`. The check stops if one is missing.
3. It reads the file with the columns that are promised here, and gives back the columns under `takes_back`.
4. `INTERDEPENDENCIES.md` shows the new row by itself, with the number of checks that wait.
