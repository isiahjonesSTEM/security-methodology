/* Each line marked EXPECT holds one planted defect. This code is wrong on purpose. Do not use it. */
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>
#include <sys/socket.h>
#define DOUBLE_IT(x) x * 2 /* EXPECT C-LOG-09 */
#define RESET(p) p = 0; count = 0 /* EXPECT C-LOG-12 */
#define FLAG 4
int count;
int i01(const char *s) { return atoi(s); } /* EXPECT C-INT-01 */
int i02(const char *src, int len) {
    char b[64];
    if (len > 64) /* EXPECT CPP-NUM-02 */
        return -1;
    memcpy(b, src, len);
    return b[0];
}
int i03(void) { return 1 << 31; } /* EXPECT CPP-NUM-04 */
unsigned i04(const char *s) { uint8_t n = strlen(s); return n; } /* EXPECT CPP-NUM-01 */
int i05(size_t used, size_t total) {
    size_t left = total - used;
    if (left < 0) return -1; /* EXPECT C-INT-05 */
    return (int)left;
}
void i06(const char *s, size_t n) {
    for (size_t i = n - 1; i >= 0; i--) putchar(s[i]); /* EXPECT C-INT-06 */
}
int i07(int fd) {
    int parts;
    if (read(fd, &parts, sizeof parts) != sizeof parts) return -1;
    return 100 / parts; /* EXPECT CPP-NUM-05 */
}
int i08(const char *s) { return isdigit(s[0]); } /* EXPECT C-INT-08 */
int i09(FILE *f) {
    char c;
    int n = 0;
    while ((c = fgetc(f)) != EOF) n++; /* EXPECT C-INT-09 */
    return n;
}
int i10(int fd) {
    uint8_t b[256];
    uint16_t len;
    if (read(fd, &len, 2) != 2) return -1;
    size_t body = len - 8; /* EXPECT CPP-NUM-02 */
    return read(fd, b, sizeof b) > 0 && body ? b[0] : 0;
}
uint32_t i11(const uint8_t *p) { return *(const uint32_t *)p; } /* EXPECT CPP-NUM-11 */
int i12(double level, double limit) { return level == limit; } /* EXPECT CPP-NUM-07 */
int i13(int fd) {
    uint32_t n;
    if (read(fd, &n, 4) != 4) return -1;
    if (n + 8 > 1024) return -1; /* EXPECT CPP-NUM-03 */
    return 0;
}
void f01(const char *s) { printf(s); } /* EXPECT C-FMT-01 */
void f02(const char *s) { syslog(LOG_INFO, s); } /* EXPECT C-FMT-02 */
void f03(int a) { printf("%d %d\n", a); } /* EXPECT C-FMT-03 */
void f04(int *n) { printf("abc%n\n", n); } /* EXPECT C-FMT-04 */
void e01(int fd) { write(fd, "x", 1); } /* EXPECT CPP-EXC-10 */
int e02(const char *path) {
    FILE *f = fopen(path, "r"); /* EXPECT C-ERR-02 */
    int c = fgetc(f);
    fclose(f);
    return c;
}
int e03(int fd) {
    int n;
    if (read(fd, &n, sizeof n) != sizeof n) return -1;
    assert(n < 100); /* EXPECT CPP-EXC-13 */
    return n;
}
void e04(void) { assert(count++ < 3); } /* EXPECT C-ERR-04 */
void e05(int rc) {
    if (rc < 0) { } /* EXPECT CPP-EXC-04 */
    count++;
}
long e06(const char *s) { return strtol(s, NULL, 10); } /* EXPECT C-ERR-06 */
int l01(int mode) {
    if (mode = 3) return 1; /* EXPECT CPP-QLT-09 */
    return 0;
}
void l02(int mode) {
    mode == 3; /* EXPECT CPP-QLT-09 */
    count = mode;
}
void l03(int ok) {
    if (!ok); /* EXPECT CPP-QLT-09 */
        abort(); /* EXPECT CPP-EXC-16 */
}
int l04(int bad) {
    if (bad)
        count = 0;
        return -1; /* EXPECT CPP-QLT-09 */
    return 0; /* EXPECT C-LOG-10 */
}
int l05(int k) {
    switch (k) {
    case 1:
        count = 1;
    case 2: /* EXPECT CPP-QLT-09 */
        count = 2;
        break;
    default:
        break;
    }
    return count;
}
int l06(int fd) {
    uint8_t m[2];
    if (recv(fd, m, 2, 0) != 2) return -1; /* EXPECT CPP-NET-04 */
    switch (m[0]) { /* EXPECT CPP-QLT-08 */
    case 3: return 1;
    case 6: return 2;
    }
    return 0;
}
int l07(int flags) {
    if (flags & FLAG == FLAG) return 1; /* EXPECT C-LOG-07 */
    return 0;
}
int l08(const char *s) { return s == "admin"; } /* EXPECT C-LOG-08 */
int l11(int a, int b) {
    if (!a == b) return 1; /* EXPECT C-LOG-11 */
    return 0;
}
int r01(const char *path) {
    FILE *f = fopen(path, "r"); /* EXPECT C-RES-01 */
    if (!f) return -1;
    return fgetc(f);
}
struct node { struct node *left, *right; };
int r02(struct node *n) { return n ? 1 + r02(n->left) + r02(n->right) : 0; } /* EXPECT C-RES-02 */
char *r03(int fd) {
    uint32_t n;
    if (read(fd, &n, 4) != 4) return NULL;
    return malloc(n); /* EXPECT CPP-SER-02 */
}
int r04(int fd) {
    uint32_t n, sum = 0;
    if (read(fd, &n, 4) != 4) return -1;
    for (uint32_t i = 0; i < n; i++) sum += i; /* EXPECT CPP-SER-02 */
    return (int)sum;
}
int u01(int i) { i = i++ + 1; return i; } /* EXPECT CPP-UND-04 */
void u02(void) { char *s = "abc"; s[0] = 'x'; puts(s); } /* EXPECT C-UND-02 */
int u03(int a, int b) { if (a + b < a) return -1; return a + b; } /* EXPECT C-UND-03 */
