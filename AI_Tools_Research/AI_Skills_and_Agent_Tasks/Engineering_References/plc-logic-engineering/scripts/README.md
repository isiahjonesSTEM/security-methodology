# Scripts

| File | Use |
|---|---|
| `never_list.py` | Keeps the elements, the never list, searches, recordings and tests, and shares them with the other skills |
| `drawings.py` | Writes ladder, FBD, SFC and Instruction List as Structured Text, and marks what it does not know |
| `makers.py` | The same for the formats of TIA Portal, Rockwell, Arduino PLC IDE and AutomationDirect |
| `platforms.py` | Opens the exports, and says what to pull from each platform |
| `logic.py` | Reads Structured Text, and searches it for a way to a forbidden condition. Also reads conditions for recordings |

Python 3.9 or later, standard library only. It uses the other two reference skills for rules, crosswalk and record, and through them quality control, verification and the POA&M tracker. It never connects to a controller and never runs logic on one.
