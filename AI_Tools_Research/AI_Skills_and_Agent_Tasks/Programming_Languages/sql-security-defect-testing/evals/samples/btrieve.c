/* Samples with deliberate defects. Do not use any of this. */
#include <btrapi.h>
int store(void *block, char *data, unsigned short len)
{
    EXEC SQL SELECT * FROM batch WHERE id = 4; /* EXPECT SQL-EXT-02 */
    int status = BTRVID(2, block, data, &len, 0, 0, 0); /* EXPECT SQL-DIA-14 */
    db.execute("COMMIT");
    return status;
}
