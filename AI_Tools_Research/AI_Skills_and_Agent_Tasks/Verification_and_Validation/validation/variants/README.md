# Variants

| File | For | Roles it can hold |
|---|---|---|
| [`../SKILL.md`](../SKILL.md) | Agents that run commands | All, except the decision |
| `llm.md` | Language models without tools | Planner, approver, reviewer, and tester for what can be read |
| `lmm.md` | Models that take images, video, voice, scans or binary files | The same, and tester for what can be seen or heard |
| `ml.md` | Models that score or classify | Tester for one measured question, and early warning |

A real user or the owner decides at the end, whichever variant is used. A model without tools gives its answer as text or JSON, and an agent or a person records it under the model's name.

## Measured models

| Model and version | Date | Score or result | Measured by |
|---|---|---|---|
| None yet | | | |

Run the `model` step of [`../test_kit`](../test_kit), then add your model here.
