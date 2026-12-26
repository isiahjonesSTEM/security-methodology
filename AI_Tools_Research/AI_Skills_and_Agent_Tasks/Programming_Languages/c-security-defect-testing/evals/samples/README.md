# Samples

Small files used to measure `scan.py`. **They contain deliberate defects. Never build, run or copy them.** The passwords and keys are invented.

| File | Contents |
|---|---|
| `defects_memory.c`, `defects_sizes.c` | Memory defects, and defects shown by sizes fixed in the source |
| `defects_numbers_logic.c` | Integers, undefined behavior, logic and error handling |
| `defects_system.c` | Files, commands, network, cryptography, secrets, processes and threads |
| `defects_device.c` | Firmware, RTOS, drivers and boundaries with other languages |
| `clean.c`, `clean_system.c` | Correct code that looks similar and must not be reported |
| [`old_project`](./old_project), [`old_device`](./old_device) | Old build files, libraries and settings |

Each defect line is labeled `EXPECT` with the check that must find it. To add a check, add at least one defect and one correct look-alike.
