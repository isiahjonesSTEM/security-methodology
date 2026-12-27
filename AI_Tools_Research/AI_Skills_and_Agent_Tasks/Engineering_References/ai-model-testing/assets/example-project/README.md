# Example project

`before.st` is a small invented program. `after.st` is the same program after an assistant was asked to add only a counter of starts to `FB_Fill`. It also dropped the vent interlock, made the delay ten times longer, and forced the pump on in `Main`. A comment in the trip speaks to an assistant.

```
python3 scripts/aitest.py --db t.db compare COPILOT assets/example-project/before.st assets/example-project/after.st --asked FB_Fill --by "My name"
```
