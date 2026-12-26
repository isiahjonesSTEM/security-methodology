# Variants

The same checks and finding format for each kind of AI.

| Variant | For | Can confirm a defect |
|---|---|---|
| [`../SKILL.md`](../SKILL.md) | Agents that run commands | Yes, by test |
| `llm.md` | Language models without tools | No, candidates only |
| `lmm.md` | Models that take images, video, voice, scans or binary files | No, candidates only |
| [`ml`](./ml) | Classifiers and other models that cannot follow instructions | No, candidates only |

The LLM and LMM prompts have not been measured across models yet. Check them on your own model with the samples in `../evals` first.
