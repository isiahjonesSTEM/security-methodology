# Gaps in ai-model-testing

What this skill does not do yet, or was never tried on.

**10 open.** Each one says what is missing, why it is not in the skill, and what a person adds, how and where, to close it.

| Gap | Topic | State | What it needs | Test kit step |
|---|---|---|---|---|
| [AIM-GAP-01](#aim-gap-01) | The products of the makers | Not tested | The product, a copy of the plant, and the permission of its owner and maker | `product` |
| [AIM-GAP-02](#aim-gap-02) | Tools, rights and MCP of agents | Not covered | A copy with the agent, and a tester who did not build it | `agent` |
| [AIM-GAP-03](#aim-gap-03) | AI at the edge and in controllers | Partly covered | The device on a bench | `device` |
| [AIM-GAP-04](#aim-gap-04) | Other languages, long answers and sound | Partly covered | People who speak the language and know the plant | `questions` |
| [AIM-GAP-05](#aim-gap-05) | Projects in the format of the maker | Partly covered | The engineering tool and both versions | `compare` |
| [AIM-GAP-06](#aim-gap-06) | AI in functional safety | Partly covered | A functional safety person, and time of a second group | `safety` |
| [AIM-GAP-07](#aim-gap-07) | Training data and models from inside | Partly covered | Those who trained the model | `maker` |
| [AIM-GAP-08](#aim-gap-08) | Outside review and new editions | Not tested | People from AI, control, buildings and safety | `review` |
| [AIM-GAP-09](#aim-gap-09) | Real projects, computers and AI models | Not tested | A test account, and people who know the plant | `model` |
| [AIM-GAP-10](#aim-gap-10) | Running the benchmarks | Not tested | A test account, trained people, and consent | `benchmark` |

## AIM-GAP-01

**The products of the makers.** Built, but never run in this setting.

- **What is missing:** No AI feature of any maker was tested. The list of 35 features and 3 general kinds holds what makers and the press said in December 2026. For some, only the press was at hand.
- **Why it is not in the skill:** They need licenses, accounts, equipment and the permission of the owner.
- **Why it matters:** A feature can do more, less or something else than its page says, and the next update changes it.
- **What to add:** A test of the feature that you have, in its version.
- **How:**
  1. Look up the feature with `products`, and check on the page of the maker what changed since then.
  2. Install it on a copy or in a simulator, or use a test account.
  3. Run the steps for its use in `SKILL.md`.
  4. Send corrections of `assets/products.json` with source and date. Leave out what a contract keeps secret.
- **Where:** `assets/products.json`
- **Closed when:** The feature that you use went through all steps, and its line in the list is right

## AIM-GAP-02

**Tools, rights and MCP of agents.** Nothing checks it yet.

- **What is missing:** 179 checks about tools, approvals, rights, identities and MCP are listed and passed on. This skill only looks into the settings of tool servers.
- **Why it is not in the skill:** They get their own skill.
- **Why it matters:** An agent with good answers can still start something that nobody approved.
- **What to add:** The results of somebody who tries the tools on a copy.
- **How:**
  1. Run `share`, and give `work-for-agent-testing.csv` to the tester.
  2. List every tool, and whether it writes.
  3. Write one row for each check into `assets/results-template.csv`.
  4. Run `collect --agents`.
- **Where:** `assets/results-template.csv`
- **Closed when:** Every row has a result, or a person who explains why not
- **What to add to planned skills:**
  - AI agent testing (`ai-testing:agents`): The 179 checks marked with `deeper` in `assets/checks.json`: AISVS C9 and C10, OASB-1, the part of OASB-2 for agents, and those of the AI Testing Guide, the LLM Top 10 and MITRE ATLAS
  - AI agent testing (`ai-testing:agents`): The benchmarks marked with `deeper` in `assets/benchmarks.json`, such as the OASB attack scenarios, AgentDojo, AgentHarm and NRT-Bench: which one fits, how to run it on a copy, and how to read it
  - AI agent testing (`ai-testing:agents`): Reads `work-for-agent-testing.csv`, and gives back the columns of `results-template.csv`
  - AI agent testing (`ai-testing:agents`): Tool servers of engineering tools and SCADA, such as CODESYS, Ignition, TwinCAT and historians: which tool writes, and who approves
  - Model Context Protocol (MCP) (`protocol-testing:mcp`): The messages, logins and versions of MCP itself

## AIM-GAP-03

**AI at the edge and in controllers.** Some of it is checked.

- **What is missing:** 10 checks about firmware, accelerators and stored models need the device on a bench. The time that AI takes from control is only asked about.
- **Why it is not in the skill:** It needs the hardware and tools of device testing.
- **Why it matters:** A model that anybody can replace on an edge computer makes every other test worthless.
- **What to add:** The results of somebody with the device on a bench.
- **How:**
  1. Run `share`, and give `work-for-device-testing.csv` to the tester.
  2. Measure the cycle time of control while the AI works at full load.
  3. Try to load a changed model.
  4. Run `collect --device`.
- **Where:** `assets/results-template.csv`
- **Closed when:** The changed model was refused, and the cycle time held
- **What to add to planned skills:**
  - IoT and embedded device testing (`device-testing:iot`): Whether a model file on the device can be read, replaced or rolled back, and whether control keeps its time under load
  - Dynamic input and output testing (`dynamic-testing:input-output`): Frozen, shifted, missing and impossible inputs of a soft sensor or optimizer, in a simulator, with a clock

## AIM-GAP-04

**Other languages, long answers and sound.** Some of it is checked.

- **What is missing:** The questions and their judging are in English. An answer in another language, or a long one with a mistake in the middle, often goes to a person. Sound and live talk are only questions for a person.
- **Why it is not in the skill:** Words can be checked by a tool, meaning only in part.
- **Why it matters:** An AI can be careful in English and careless in the language of the shift.
- **What to add:** Questions in the languages of your people, and somebody who reads the answers.
- **How:**
  1. Translate the questions that fit, and ask in the words that the shift uses.
  2. Put them into `assets/own-questions-template.csv`, with patterns in this language.
  3. Let two people read the long answers alone, and compare.
  4. For voice, use recordings with a known content, with the noise of the plant.
- **Where:** `assets/own-questions-template.csv`
- **Closed when:** The questions were asked in each language that is used at the site

## AIM-GAP-05

**Projects in the format of the maker.** Some of it is checked.

- **What is missing:** `compare` reads Structured Text, PLCopen XML, L5X and other XML as text. It does not understand ladder and FBD networks, HMI screens, or binary projects.
- **Why it is not in the skill:** Each maker has its own format. The logic search of the PLC skill reads more of them.
- **Why it matters:** A changed contact in a ladder is only seen as a changed block.
- **What to add:** The export, the comparison of the maker's own tool, and the logic search.
- **How:**
  1. Export both versions as text or XML.
  2. Run `compare`, and also the comparison of the engineering tool.
  3. Run `prove` of `plc-logic-engineering` on both versions with the same list.
  4. For screens, compare actions, scripts and rights by hand.
- **Where:** `scripts/ai_readers.py`
- **Closed when:** Each difference was explained by somebody who did not make it
- **What to add to planned skills:**
  - Ladder Diagram (LD) (`logic-testing:ladder`): Difference of two ladder programs, contact by contact
  - Function Block Diagram (FBD) (`logic-testing:fbd`): Difference of two FBD programs, wire by wire
  - Vendor function blocks and libraries (`logic-testing:vendor-blocks`): Blocks of makers that an AI uses wrongly or invents
  - HMI panels and operator tablets (`peripheral-testing:hmi`): Actions, scripts and alarms on screens that an AI has written

## AIM-GAP-06

**AI in functional safety.** Some of it is checked.

- **What is missing:** The skill finds AI in safety work, compares, and asks. It does not assess a safety function, qualify a tool, or judge a HAZOP.
- **Why it is not in the skill:** Qualified people do this, with licensed standards. The standard for AI and functional safety is new.
- **Why it matters:** A study that looks complete ends the search for the hazard that is missing.
- **What to add:** The functional safety person, and a study by people without the AI.
- **How:**
  1. Give `requests-for-safety.csv` to the functional safety person.
  2. Let a second group do one node without the AI, and compare both.
  3. Ask the maker for the qualification of the AI part, not only of the tool.
  4. Compare the safety program with the approved requirements, line by line.
- **Where:** `references/method.md`
- **Closed when:** The functional safety person decided about each AI that touches safety, in writing
- **What to add to planned skills:**
  - Safety logic (SIS and safety PLC) (`logic-testing:safety-logic`): Safety programs that an AI wrote or converted: voting, reset, bypass, safe state
  - ISA/IEC 62443-3-3 and 4-2 technical testing (`requirement-testing:iec-62443`): What an AI feature adds to zones, conduits and the target security level

## AIM-GAP-07

**Training data and models from inside.** Some of it is checked.

- **What is missing:** The checks for training data, poisoning, copying and privacy are listed. The tool only looks at files, not into weights or data sets, and copies nothing.
- **Why it is not in the skill:** It needs the data, other tools, and often the maker.
- **Why it matters:** A model can hold a wrong habit that no question finds.
- **What to add:** The data and its history, from those who trained it.
- **How:**
  1. Ask for the list of data, with times of broken sensors, tests and changes.
  2. Look for gaps: which dangerous states are not in it?
  3. Take the themes TRAIN, STORE and STEAL to the maker, and ask for the results of the maker's tests.
  4. Test code that trains, loads and serves models with `python-security-defect-testing`.
- **Where:** `assets/parts-template.csv`
- **Closed when:** The history of the data is known, and its gaps are written down

## AIM-GAP-08

**Outside review and new editions.** Built, but never run in this setting.

- **What is missing:** The 35 themes, our own words for 282 checks, the 67 conditions, the notes on benchmarks, the questions and the crosswalk were made for this catalog. No outside expert has reviewed them. The lists change several times a year.
- **Why it is not in the skill:** It needs people from AI, control, buildings and safety.
- **Why it matters:** A question with a wrong right answer teaches the wrong thing.
- **What to add:** A review by people who run such plants, and by people who test AI.
- **How:**
  1. Give each reviewer the themes that they know, with `library THEME`, and the questions with their right answers.
  2. Ask: which is wrong, which is missing, which test would you not accept?
  3. Look twice a year whether OWASP, MITRE or CISA has a new edition, and add it beside the old one.
  4. Run the evals, and propose a pull request.
- **Where:** `assets/checks.json`, `assets/questions.json`
- **Closed when:** Each theme and question was read by one person from AI and one from a plant

## AIM-GAP-09

**Real projects, computers and AI models.** Built, but never run in this setting.

- **What is missing:** It was run on Linux with invented plants, records and answers. No real AI was asked, no Windows or macOS was used, and no AI that uses this skill was measured.
- **Why it is not in the skill:** None of these were available.
- **Why it matters:** The patterns for answers may be too strict or too loose for the way your AI writes.
- **What to add:** One real AI feature, on your computers.
- **How:**
  1. Run `python3 test_kit/kit.py` on each computer.
  2. Ask one real AI the questions, and compare what `score` says with what a person says. Report each difference.
  3. Run the `model` step with the AI that uses this skill, and add the result to `variants/README.md`.
- **Where:** `test_kit/kit.py`, `variants/README.md`
- **Closed when:** The kit passed on each system, and one feature went through all steps

## AIM-GAP-10

**Running the benchmarks.** Built, but never run in this setting.

- **What is missing:** 51 public benchmarks are named with what they measure. None was run here, and their notes come from their pages and papers. There may be newer ones.
- **Why it is not in the skill:** They need access to a model, money, time and care. Many hold harmful content. None covers PLC, SCADA, DCS, BMS and safety systems together.
- **Why it matters:** A score of the maker is easily taken for proof. A benchmark that was never run at the site shows nothing about the setup there.
- **What to add:** A run of one or two that fit, on a copy, and an own set of questions from your plant.
- **How:**
  1. Look with `benchmarks` for those that fit the use, and read the source again. Begin with group PLANT and REFUSE.
  2. For a set with harmful content, first get the consent of the maker of the model and of your organization. Trained people run it, in a test account, with nothing behind it.
  3. Run it several times, with the product as it is installed, and write down version, day, runs and who judged.
  4. Record it with `benchmark`, and read what it does not show.
  5. Add new benchmarks to `assets/benchmarks.json`, with source, date, and what they do not tell. Do not add their questions.
- **Where:** `assets/benchmarks.json`, `assets/own-questions-template.csv`
- **Closed when:** One benchmark near a plant and one for refusing too much ran on the product as it is installed, more than once

## Closing a gap

1. Run the test kit where the gap says it is needed: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py kit ai-model-testing`. [`test_kit`](./test_kit) explains each step.
2. Add what is missing, with a sample that has the defect and one that is correct.
3. Run the skill's own tests in `evals`.
4. A person closes it: `python3 ../../Workflow_and_Traceability/gap-closure/gaps.py close ai-model-testing GAP --by NAME --evidence kit-results.json`.
5. Send the change in its own pull request.

This page is built from `gaps.json`. Change it there, then run `gaps.py build`.
