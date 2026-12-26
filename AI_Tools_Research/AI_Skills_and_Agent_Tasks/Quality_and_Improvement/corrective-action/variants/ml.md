# Variant for machine learning models

A model can find patterns in many cases, events and measurements. It cannot say why something happened.

| Use | Input | Output |
|---|---|---|
| Similar cases | Texts, parts, kinds, answers to the questions | IDs of cases to read first |
| Groups of findings that may share a cause | POA&M, defects, alarms, stops | A group for a person or an AI to open as a case |
| What was different | Values and settings before the event, and of quiet times | Fields to put on the timeline as `different` |
| Early signs | Alarms, near misses, failed logins, maintenance values | A reason to look before it happens |
| Notice that it came back | Data after an action | A reason to use `again` |

- What moves together is not a cause. Each hint becomes a `possible` cause that has to be tested.
- Test the model on past events that it did not see. Count what it missed, and its false alarms.
- Rare and severe events are missing in the data. A model that never saw one will call it unlikely.
- If the way of counting changed, or something was not reported, the model learns that, too.
- It cannot be analyst, challenger or closer, and it cannot lower the depth of a case.
- Remove names before training. Do not score people, shifts or sites by their mistakes, or nobody will report the next one.
