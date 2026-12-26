# Variant for machine learning models

| Use | Input | Output |
|---|---|---|
| Suggest a weakness type | Text of a finding or record | A few CWE numbers, for a person or an AI to check in the local copy |
| Suggest what an element does | Description, drawings, code | Words for `does` |
| Similar findings | Texts, parts, rules | IDs that may share a missing rule |
| Similar product names | Names from the parts list and from the data | Pairs to check. Never a match by itself |
| Rules that often fail together | Results over several projects | Rules to look at first |

- A suggestion is not a finding. It is written to the record by whoever checked it.
- Check every number that the model gives against the local copy. Refuse those that do not exist.
- Test it with records from after its training data, or it only remembers.
- The public data is uneven: some makers, languages and kinds are reported far more than others. What is rare there can be common in a plant.
- Do not train a model to predict a score, and do not use it to skip a rule, leave one out or call a part not affected.
- Do not send project data to a model outside your control.
