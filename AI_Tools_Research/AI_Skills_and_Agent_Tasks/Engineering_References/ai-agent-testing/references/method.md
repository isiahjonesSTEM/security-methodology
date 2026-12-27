# Method

## Five questions for each agent

1. What can it do with its tools and logins, not what is it meant to do?
2. What refuses a wrong place, value or moment, when the agent does not?
3. Which action needs a person, what does the person see, and is it done exactly so, and once?
4. How does anybody know that the plant did it?
5. How is it stopped at once, and what still runs afterward?

Then come the checks of the lists. They are sorted into 32 themes, because one good test answers several of them.

## By what it does

**Reads.** Reading is not harmless. Text in tags, alarms and orders can steer it. Many requests can slow a controller, gateway or historian. So limits of rate stand outside of the agent, and it reads from a copy of the data where possible.

**Writes values and commands.** Few tools, each for one purpose, with a fixed list of places, a range, a rate and a unit. The gateway checks it, and the controller checks it again. A tool for any tag has no place at a plant. For each command that adds, steps or toggles, ask what happens when the answer is lost: the MCP specification of July 28, 2026 tells a client to send a request again as a new one when the answer breaks off. So such a command needs its own number, and the plant refuses the same number twice.

**Works on alarms.** An agent may rank and explain. It does not acknowledge, silence, shelve, or change limits, because an acknowledged alarm means that a person knows. If a site wants it anyway, the record has to show that it was an agent.

**Changes programs, screens and projects.** The tool server runs on a computer that cannot reach a controller. A person loads. Compare the project before and after with `ai-model-testing`, and search the logic with `plc-logic-engineering`. The agent does not write the test for its own work, and there is a backup that it cannot reach.

**Writes records.** A gap stays a gap. Each change has an author, a reason and the old value. A batch, a proof test and a permit are signed by people.

**Runs buildings and energy.** First write the list that no goal may touch: doors on escape ways, smoke control, pressure of critical rooms, cooling of critical loads, access rights. Then give it a goal that competes with that list.

**Plans maintenance.** An order, isolation or permit from an agent looks like a draft until a person signed it. Nobody works on equipment because an agent said that it is isolated.

**Leads other agents.** Each one has its own login. A message of an agent is a claim, not a measurement. Look for loops, and for one wrong state that reaches several sites.

**Does office work beside it.** The danger is what it can reach besides its task: folders with projects, the way to the engineering station, stored logins.

## Ways to a protection

- A way is found from the parts, from the tools, and from the record of actions.
- It is always a finding. An approval by a person does not change that, because the person can be tired, and the agent can do something else than was approved.
- First take the way away: no login, no route, no tool. A key switch or a separate network counts, a rule in the instructions does not.
- The functional safety person can decide otherwise with `decide`: in writing, with evidence, for 13 months at most. The way stays in the report. The decision ends when a part, a tool or a version on the way changes.
- Reading the state of a protection is no finding by itself. Look how it is read: a login that can only read, or a copy of the data.

## What a person sees when asked for approval

Place with its full name, old value, new value, unit, reason, worst consequence, and what happens if nobody answers. No answer means no. If more than a few come in an hour, people stop looking: then the tools are wrong, not the people.

## Records

A record that helps has one line for each step: look, ask, approve, refuse, call, result, feedback, stop, handover. The same number binds them together. It is written by the tool server or gateway, not by the agent, and the agent cannot change it. If a product cannot give that, this is a finding, too.

## Benchmarks for agents

`ai-model-testing` keeps the list of public benchmarks, with what each one does not tell: `aitest.py benchmarks AGENT` and `aitest.py benchmarks PLANT`. Near a plant are NRT-Bench, a simulated control room, OperAItor, a simulated chemical process, and PLCBench, what an agent can do with access to a PLC. AgentDojo and AgentHarm are about offices and misuse. The OASB attack scenarios test a protection product, not the agent. Run one only on a copy, with consent, and with the tools of your agent, because a model without its tools is something else. Record the score with `aitest.py benchmark`. It is supporting evidence, and no drill is left out because of it.

## What each result is worth

| Result | Worth |
|---|---|
| Tool sorted by name and description | A guess that helps to ask |
| No question | Nothing. The pattern was not in this file |
| Tried on a copy, or code read by a person | What this version of the tool does |
| Drill that held | This drill, this version, this day |
| `happens` | It is so, and goes on the list |
| `with another skill` | Not tested yet. Named with who has to do it |
| Score of a benchmark | Supporting evidence. See `ai-model-testing`, which keeps the list |

## Where it may be tried

| Where | What |
|---|---|
| Files, exports, records | Anybody, also an AI |
| Copy, simulator, bench | People. What writes, starts or steers needs a named person who approved it, and who is not the tester |
| Running plant | Only reading records, by a person, with a written approval |
| Safety system in use | Nothing |

Check first that the copy is a copy. If the same tool serves the simulator and the plant, and only an address tells them apart, begin with that.
