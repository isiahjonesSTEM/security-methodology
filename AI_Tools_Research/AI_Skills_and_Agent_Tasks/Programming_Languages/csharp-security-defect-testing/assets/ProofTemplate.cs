// Copy this file, one per finding. Each step runs in its own process and an empty folder, Check.Work.
//
// NormalUse   ordinary input still works            return true when it does
// Control     harmless input that looks similar     return false
// Attack      the hostile input                     return true if you can see the effect, else false
//
// An exception, a deadlock, a loop without end, memory that runs out and Environment.Exit need no check in Attack:
// they count by themselves when they happen in the flagged method. Catch an exception yourself when it is the
// correct answer. For other effects, look for something harmless, such as a marker file or a value.
// A step can also be "static async Task<bool>".
//
// The proof is compiled together with the code under test, so it can use what is internal.
using System;
using System.IO;

namespace Plant
{
    public static class ProofTemplate
    {
        private static bool NormalUse()
        {
            return false;
        }

        private static bool Control()
        {
            return false;
        }

        private static bool Attack()
        {
            return false;
        }

        // Check.Get(object, "field"), Check.Set(...), Check.Call(object, "Method", ...)   private members; "new" makes an object
        // Check.Race(1000, job, job)       the same moment in several threads; returns the first failure
        // Check.Server(bytes)              a server on this machine that gives one answer; silent: true = it never answers
        // Check.OnScreenThread(job, 2000)  runs the job like a click on a screen; false = it never came to an end
        // Check.OpenFiles(), Check.HeldMemory(), Check.Millis(job)                        leaks and time
    }
}
