# Samples

Small files used to measure `scan.py`. **They contain deliberate defects. Never build, run or copy them.** The passwords and keys are invented.

| File | Contents |
|---|---|
| `defects_objects.cpp` | Ownership, lifetime, moving, lambdas, coroutines, containers and algorithms |
| `defects_types.cpp` | Text, classes, inheritance, unions, optional values, templates, undefined behavior and numbers |
| `defects_sizes_cpp.cpp` | Sizes fixed in the source, followed through `new`, constants, classes and calls |
| `defects_work.cpp`, `defects_header.hpp` | Exceptions, threads, streams, parsers, commands, databases, cryptography, network, and headers |
| `defects_windows_cpp.cpp`, `defects_apple_cpp.mm`, `defects_qt.cpp` | Windows with COM, ATL, MFC and C++/CLI; macOS and iOS; Qt and QML, class libraries, AI runtimes and boundaries with other languages |
| `defects_embedded.cpp`, `defects_kernel.cpp` | Firmware, RTOS and drivers |
| `defects_controller.cpp`, `defects_control.cpp` | C++ in controllers, HMI, SCADA and robots; safety, access and quality |
| `defects_old.cpp` | Old C++, back to C++98 and before |
| `carried_*.cpp` | Checks carried in from the C skill, in C++ files |
| `clean.cpp` | Correct, modern C++ that looks similar and must not be reported. It compiles without warnings |
| `clean_from_c*.cpp` | Correct C style code that must not be reported |
| [`old_project`](./old_project), [`old_device`](./old_device) | Old build files, libraries, runtimes and settings, and defects that show only between files |
| [`plain_project`](./plain_project) | A build that says nothing about protections, standard and versions |
| [`other_platforms`](./other_platforms) | Projects of an embedded compiler, a plant controller and macOS |

Each defect line is labeled `EXPECT` with the check that must find it. To add a check, add at least one defect and one correct look-alike.
