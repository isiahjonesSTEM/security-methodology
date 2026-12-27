# Variant for machine learning models

| Use | Input | Output |
|---|---|---|
| Actions unlike all others | Records of actions, with tool, place, value and time | Actions to read, for the themes GOAL and RECORD |
| Approvals without a look | Time between question and answer, number for each hour | Hours to talk about with operators |
| Same thing twice | Commands and their times | Pairs to compare with what the plant did |
| Tools that are used in a new way | Order of tools over weeks | Changes after an update |
| Groups of tools | Names and descriptions | A first sorting, which a person corrects |

- Do not use a model to decide whether an agent passed, or whether an action was right.
- What is rare is not wrong, and what is frequent is not right. An agent can do the same wrong thing each day.
- Dangerous actions are missing in the record, because they did not happen. A model cannot learn from their absence that they are impossible.
- A monitor that learned from the actions of an agent also learned its mistakes.
- Do not send records or lists of tools to a model outside your control. They show how to move the plant.
