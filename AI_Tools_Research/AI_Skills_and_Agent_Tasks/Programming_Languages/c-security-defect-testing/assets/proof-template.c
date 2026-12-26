/* Copy this file, one per finding. Each function runs in its own process and an empty folder ($PROOF_WORK).
 *
 * normal_use   ordinary input still works            return 1 when it does
 * control      harmless input that looks similar     return 0
 * attack       the hostile input                     return 1 if you can see the effect, else 0
 *
 * Memory and undefined behavior defects need no check in attack(): the sanitizer reports them, and the report
 * counts when it points into the flagged function. For other effects, look for something harmless, such as a marker file.
 *
 * TARGET_FILE is the file with the finding. Including it reaches static functions too. To link the code instead,
 * include only its header and list the .c files under "build": {"sources": [...]} in the record.
 */
#include <stdint.h>
#include <string.h>
#include TARGET_FILE

int normal_use(void) { return 0; }
int control(void) { return 0; }
int attack(void) { return 0; }
