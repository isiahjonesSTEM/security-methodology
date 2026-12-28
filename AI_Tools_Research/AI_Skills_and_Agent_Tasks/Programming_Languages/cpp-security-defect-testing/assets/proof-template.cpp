// Copy this file, one per finding. Each function runs in its own process and an empty folder ($PROOF_WORK).
//
// normal_use   ordinary input still works            return 1 when it does
// control      harmless input that looks similar     return 0
// attack       the hostile input                     return 1 if you can see the effect, else 0
//
// Memory and undefined behavior defects need no check in attack(): the sanitizer reports them, and the report
// counts when it points into the flagged function. A failed check of the standard library, a pure virtual call,
// std::terminate and abort also count, when the flagged code ran. Catch an exception yourself when it is the correct answer.
// For other effects, look for something harmless, such as a marker file or a value.
//
// TARGET_FILE is the file with the finding. Including it reaches everything in it, private members too. To link the
// code instead, include only its header and list the .cpp files under "build": {"sources": [...]} in the record.
// Other settings in "build": "std" (c++20 when not given), "flags", "defines", "include", "libs", "stubs", "seconds",
// "checker" (address, thread, memory, none) and "library_checks" (assertions, debug, off).
#include <cstdint>
#include <string>
#include TARGET_FILE

int normal_use() { return 0; }
int control() { return 0; }
int attack() { return 0; }
