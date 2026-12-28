# What can be read

The tool never connects to a controller. It reads exports that a person saved.

| System | What the tool reads | What a person brings |
|---|---|---|
| Rockwell GuardLogix and Compact GuardLogix | `.L5X`: ladder, function blocks and Structured Text of the safety program, safety signature, lock, protection of the signature in run mode, tag map, inhibited modules | Running signature, key position, forces, I/O configuration signatures |
| Systems that export PLCopen XML or Structured Text | The logic, as in the PLC skill | Signature, lock, key, forces, and which blocks are certified |
| Siemens with F-CPU | F-blocks that can be exported as text or XML are searched like others. Many F-blocks cannot be exported | Safety printout with the F-signatures, set values, state of the safety mode |
| Triconex, HIMA, Yokogawa ProSafe, Honeywell Safety Manager, ABB, Emerson DeltaV SIS and other process safety systems | Nothing of their own project format. Logic that was written as Structured Text from the print | Print or PDF of the logic, cause and effect chart, version report, list of forces and bypasses |
| TwinSAFE, Pilz, SICK, Banner, Omron, Keyence and other machine safety tools | Nothing of their own project format | Configuration report with its checksum, wiring drawing |
| Burner controls, protective relays, fire panels, elevator and crane controls, drives with safety functions | Settings as tables, if they were exported | Settings report with checksum, as found and as left records |
| Relays, solenoids, relief devices, mechanical interlocks | Nothing | Drawing, tag, setting, seal, test record, photo |

## If the logic cannot be read

1. Ask for the print or chart, with its revision and signature.
2. One person or AI writes it as Structured Text. Every network gets its number as a comment.
3. **Somebody else** compares both, line by line.
4. Search it, and say in each result that it was done this way.
5. Take more cases on the bench, because a mistake in copying looks like a mistake of the logic, or hides one.

## Certified blocks

A certified block is right inside. What goes wrong is around it: wrong wiring, wrong time, wrong mode, an input that nobody connected. Write down each block with its version, compare its settings with the manual of the maker, and test on the bench what the manual asks for.

## How far this was tried

- L5X: with invented files in the form that public examples show. No file of a real plant was used.
- PLCopen, SCL and Structured Text: as in the PLC skill.
- No safety controller, simulator or engineering tool of a maker was available. `GAPS.md` says how you can close that.

## Makers

`safety.py makers` lists makers of controllers, I/O and devices with the safety products that are known here. It helps to ask the right question. **A maker that is not there is unknown, not without safety products.** Many have a safety variant that looks like the standard one and differs by a letter in the order number.
