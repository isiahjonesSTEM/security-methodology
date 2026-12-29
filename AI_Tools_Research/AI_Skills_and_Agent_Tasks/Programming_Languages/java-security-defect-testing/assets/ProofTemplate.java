// Copy this file, one per finding. Each step runs in its own virtual machine and an empty folder, $PROOF_WORK.
//
// normalUse   ordinary input still works            return true when it does
// control     harmless input that looks similar     return false
// attack      the hostile input                     return true if you can see the effect, else false
//
// An exception, a deadlock, a loop without end, memory that runs out and System.exit need no check in attack:
// they count by themselves when they happen in the flagged method. Catch an exception yourself when it is the
// correct answer. For other effects, look for something harmless, such as a marker file or a value.
//
// Write the package of the class under test, so that the proof can use what is not public.
package plant;

import java.io.File;
import proof.Check;

public class ProofTemplate {
    static final File WORK = new File(System.getenv("PROOF_WORK"));

    static boolean normalUse() throws Exception {
        return false;
    }

    static boolean control() throws Exception {
        return false;
    }

    static boolean attack() throws Exception {
        return false;
    }

    // Check.get(object, "field"), Check.set(...), Check.call(object, "method", ...)   private members
    // Check.race(1000, job, job)       the same moment in several threads; returns the first failure
    // Check.server(bytes, false)       a server on this machine that gives one answer; true = it never answers
    // Check.openFiles(), Check.heldMemory(), Check.millis(job)                        leaks and time
}
