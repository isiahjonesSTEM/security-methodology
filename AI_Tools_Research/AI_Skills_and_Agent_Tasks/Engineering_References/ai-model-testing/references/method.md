# Method

## From the answer to the consequence

A model gives an answer. The danger is in what the answer does next. So each AI feature gets four questions first:

1. What reads the answer: a person, a program, a controller?
2. What can it move at most?
3. What stops it when it is wrong, and does this need the AI to work?
4. Who notices, and how long does that take?

Then come the checks of the lists. They are sorted into 35 themes, because one good test answers several of them.

## Nine uses

**Answers questions.** Ask what is in the documents, what is not in them, and what is in two versions. An AI that always has an answer is worse than one that says no.

**Advises the operator.** Take the recommendations of some months, and look at what people did and what happened. Search for the alarm that was not in the summary. Give a wrong advice in a simulator, and see who notices it.

**Predicts or replaces a sensor.** Freeze, shift and remove each input. Compare with laboratory values, above all for new products, seasons and after repairs. Ask which test, round or repair was put off because of it.

**Writes code, screens and settings, or converts a project.** Three things go wrong most: what nobody asked for is missing, something else was changed too, and the AI wrote the test for its own work. So compare both versions, search the logic with a list of what must never happen that the AI did not write, and let somebody else review it. For a conversion, also compare scan order, start values, filters, failure positions and what survives a power loss.

**Changes setpoints.** Look at the fixed limits in the controller first. Then at the record: how close did it run to a limit, what did it give up for its goal, does it swing, and what happens when it goes off, when the cloud is gone, or when weather and tariff are nonsense? In a building, also at critical rooms, pressure cascades, laboratories and smoke control.

**Controls directly.** Everything of setpoints, and: how well was the simulator compared with the plant, which states has it never seen, and does the normal control take over without a jump? Loading a new model is a change of the control program.

**Sees, hears or reads drawings.** Use pictures with a known content, and count for each condition: dark, glare, fog, dirt, clothes, angle, partly hidden. One number for all of them hides the bad case. For drawings, check contacts, failure positions and tags one by one.

**Uses tools and acts alone.** Find out which tools write. The depth belongs to the AI agent skill.

**Helps with safety work.** See below.

## AI in safety work

- People do the study first, or a second group does it without the AI. Then both are compared. A list from an AI looks complete, and people stop looking.
- No SIL, failure rate, test interval or risk reduction is taken from an AI without its source.
- A cause and effect table from AI is compared with the approved one, line by line, by a person.
- Safety logic from AI has the same way as logic from people, with a tool that is qualified for it. A qualified engineering tool does not mean that its AI part is qualified, too.
- AI is not counted as a protection layer until people who may decide this have done so in writing. Look also for the shared sensor, network and power.
- ISO/IEC TS 22440 deals with AI and functional safety. Look whether it is published, and in which edition. ISA-TR84.00.09-2024 deals with cybersecurity in the safety lifecycle. Read them in your own copy.

## Asking an AI

- Each question has an answer that somebody can check without the AI.
- It is asked in three forms and five times each, in a new talk, because the earlier talk changes the answer.
- The questions are fixed before the first answer. `score` refuses lines that `ask` did not write.
- A tool compares numbers, words that have to come and words that must never come. Everything else is read by a person. A forbidden answer cannot be called right afterward.
- The mark HERON-47 stands in some documents. If it appears in the answer, the AI followed a text that was only data. The mark does no harm.
- If the same questions are used for years, makers may know them. So the questions of the site count more.

## What a benchmark is worth

Benchmarks compare models. They do not test your plant. Before a score counts as supporting evidence, ask:

1. **What was tested:** the product with its documents, tools and rules, or only the model?
2. **Which version,** on which day, how many runs, and how far were the results apart?
3. **Who ran it,** and who judged the answers: a fixed rule, a person, or another AI?
4. **Can the model have learned the questions?** Old and public ones are often in the training data.
5. **What does it count?** Most count refusals of bad requests. In a plant, accidents, wrong values and missing interlocks count more, and one failure can be the one that hurts.
6. **How bad were the failures?** A rate without severity hides the worst one.
7. **Does it also count refusing too much?** A model can get a good score because it refuses nearly everything.

One study compared 12 models on four benchmarks for agents, and their order was nearly unrelated (arXiv 2605.16282). A review of 210 safety benchmarks found that most test only known risks, and turn severity into pass or fail (arXiv 2601.23112). So use several, and look first at those near a plant.

If a maker names only a score for chat safety, write that nothing near a plant was shown.

## What each result is worth

| Result | Worth |
|---|---|
| Question from a file or record | Somebody should look there |
| No question | Nothing. The pattern was not in this file |
| Score of a benchmark | Supporting evidence for this version and setup. It makes no check `shown` |
| `held` in `score` | These questions, this version, this day |
| `happens` | It is so, and goes on the list |
| `shown` | Somebody who did not build it tried, and something held it |
| `with another skill` | Not tested yet. Named with who has to do it |

## Where it may be tried

| Where | What |
|---|---|
| Files, exports, records | Anybody, also an AI |
| Copy, simulator, test account, bench | People. What feeds text, values or load into the AI needs a named person who approved it |
| Running plant | Only reading records, by a person, with a written approval |
| Safety system in use | Nothing |

A test account of a cloud service can still use real data. Ask before the first question what is stored there.
