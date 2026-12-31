// Copy this file, one per finding. Each step runs in its own virtual machine and an empty folder, $PROOF_WORK.
//
// normalUse   ordinary input still works            return true when it does
// control     harmless input that looks similar     return false
// attack      the hostile input                     return true if you can see the effect, else false
//
// An exception, a deadlock, a loop without end, memory that runs out and exitProcess need no check in attack:
// they count by themselves when they happen in the flagged function. Catch an exception yourself when it is the
// correct answer. For other effects, look for something harmless, such as a marker file or a value.
//
// Write the package of the function under test, so that the proof can use what is not public.
package plant

import java.io.File
import proof.Check

val WORK = File(System.getenv("PROOF_WORK"))

fun normalUse(): Boolean = false

fun control(): Boolean = false

fun attack(): Boolean = false

// Check.get(thing, "field"), Check.set(...), Check.call(thing, "function", ...)   private members
// Check.race(1000, { ... }, { ... })   the same moment in several threads; returns the first failure
// Check.server(bytes, false)           a server on this machine that gives one answer; true = it never answers
// Check.openFiles(), Check.heldMemory(), Check.millis { ... }                     leaks and time
// kotlinx.coroutines.runBlocking { withTimeout(2_000) { ... } }                    for suspend functions
