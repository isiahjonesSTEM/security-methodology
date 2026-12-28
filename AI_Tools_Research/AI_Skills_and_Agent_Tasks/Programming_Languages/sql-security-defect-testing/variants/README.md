# Variants

The same checks and finding format for each kind of AI.

| Variant | For | Can confirm a defect |
|---|---|---|
| [`../SKILL.md`](../SKILL.md) | Agents that run commands | Yes, by test |
| `llm.md` | Language models without tools | No, candidates only |
| `lmm.md` | Models that take images, video, voice, scans or binary files | No, candidates only |
| [`ml`](./ml) | Classifiers and other models that cannot follow instructions | No, candidates only |

For a chat model, attach the single file in `../../../downloads`. It joins `llm.md`, `lmm.md` and the references.

The LLM and LMM prompts have not been measured across models yet. Check them on your own model with the samples in `../evals` first.

## Measured models

| Model and version | Date | Score or result | Measured by |
|---|---|---|---|
| None yet | | | |

Run the `model` step of [`../test_kit`](../test_kit), then add your model here.
