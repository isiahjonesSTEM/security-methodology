# Scripts

Standard library only. None of them connects to a controller, and none can approve or decide.

| Script | Does |
|---|---|
| `safety.py` | The tool: library, tables, comparison, search, cases, record, report and handoffs |
| `figures.py` | Votes, failure numbers by two ways, bands and hardware fault tolerance |
| `exports.py` | Lock, signature and standard tags of a Rockwell export, and the differences between two versions |

The search, the readers of each platform and the record come from [`plc-logic-engineering`](../../plc-logic-engineering), so both skills always judge logic in the same way. Tests on real equipment run with [`dynamic-testing`](../../../Verification_and_Validation/dynamic-testing).
