/* Each line marked EXPECT holds one planted defect. This code is wrong on purpose. Do not use it. */
#include "board.h"
int serve(int s) {
    uint8_t m[8];
    if (recv(s, m, sizeof m, MSG_DONTWAIT) != sizeof m)
        return -1;
    switch (m[0]) {
    case 1:
        erase_flash(); /* EXPECT CPP-ACC-01 */
        break;
    default:
        return -1;
    }
    return 0;
}
int check_user(int s, const char *stored_password) {
    char given[32];
    ssize_t n = recv(s, given, sizeof given - 1, MSG_DONTWAIT);
    if (n < 1)
        return -1;
    given[n] = 0;
    return CRYPTO_memcmp(given, stored_password, 8) == 0; /* EXPECT CPP-ACC-03 */
}
int many(int a, int b, int c) { /* EXPECT CPP-QLT-01 */
    if (a == 1) return 1; if (a == 2) return 2; if (a == 3) return 3; if (a == 4) return 4; if (a == 5) return 5;
    if (b == 1) return 1; if (b == 2) return 2; if (b == 3) return 3; if (b == 4) return 4; if (b == 5) return 5;
    if (c == 1) return 1; if (c == 2) return 2; if (c == 3) return 3; if (c == 4) return 4; if (c == 5) return 5;
    if (a == b) return 6; if (b == c) return 7; if (a == c) return 8; if (a > b) return 9; if (b > c) return 10;
    return 0;
}
int deep(int a) {
    if (a > 1) {
        if (a > 2) {
            if (a > 3) {
                if (a > 4) {
                    if (a > 5) {
                        if (a > 6) { /* EXPECT C-QLT-02 */
                            a = 0;
                        }
                    }
                }
            }
        }
    }
    return a;
}
static int forgotten(int a) { return a + 1; } /* EXPECT CPP-QLT-03 */
void send_all(int s) {
    int sent;
    sent = push(s); /* EXPECT C-QLT-04 */
}
/* TODO handle a full queue */ /* EXPECT CPP-QLT-05 */
