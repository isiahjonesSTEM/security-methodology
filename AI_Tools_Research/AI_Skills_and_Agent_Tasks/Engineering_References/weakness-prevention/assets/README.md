# Assets

| File | Use |
|---|---|
| `rules.json` | The 29 design rules. `cwe` says where a family starts in the CWE tree |
| `crosswalk.json` | IDs, official names and classes of requirements, their links to the rules, the closest requirement in each other standard, and the rule for every CWE. All reference skills use it |
| `elements-template.csv` | The elements of a design. Names are invented |
| `parts-template.csv` | Bought and reused parts. Names are invented |
| `findings-template.csv` | What was found, for `learn` |

## Words for `does`

| Word | The element |
|---|---|
| `takes-data` | takes data from another system, device, file or person |
| `native` | is written in C, C++ or another language without memory protection |
| `commands` | builds commands, queries, scripts or instructions for a model |
| `web` | shows pages in a browser, or serves them |
| `files` | reads or writes files whose name or content comes from outside |
| `documents` | opens projects, recipes, XML, archives or stored objects |
| `users` | is used or controlled by people, programs or devices that have to be known |
| `secrets` | holds passwords, keys or protected data |
| `sends` | sends or receives over a network, bus or radio |
| `connects` | connects to other systems, or passes on for others |
| `updates` | accepts programs, logic, settings or updates |
| `shared` | does several things at once, or shares data between tasks |
| `outputs` | moves, heats, switches, doses, stops or protects something |
| `screen` | shows values or alarms that people act on |
| `device` | is a device that somebody can touch |
| `sequence` | runs steps in an order |
