/* Each line marked EXPECT holds one planted defect. This code is wrong on purpose. Do not use it. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/socket.h>
struct item { char name[16]; int count; struct item *next; };
static uint16_t registers[64];
void m01(void) { char b[8]; gets(b); puts(b); } /* EXPECT C-MEM-01 */
void m02(const char *s) { char b[8]; strcpy(b, s); puts(b); } /* EXPECT C-MEM-02 */
void m03(const char *s) { char b[16] = "id:"; strcat(b, s); puts(b); } /* EXPECT C-MEM-03 */
void m04(const char *s) { char b[16]; sprintf(b, "tag %s", s); puts(b); } /* EXPECT C-MEM-04 */
void m05(void) { char b[8]; if (scanf("%s", b) == 1) puts(b); } /* EXPECT C-MEM-05 */
void m06(const uint8_t *src, size_t n) { uint8_t b[32]; memcpy(b, src, n); write(1, b, 1) == 1 ? 0 : abort(); } /* EXPECT C-MEM-06 CPP-EXC-16 */
void m07(const char *s) { char b[16] = "x"; strncat(b, s, sizeof b); puts(b); } /* EXPECT C-MEM-07 */
void m08(const char *s) { char b[16]; strncpy(b, s, sizeof(b)); puts(b); } /* EXPECT C-MEM-08 */
void m09(struct item *p) { memset(p, 0, sizeof(p)); } /* EXPECT C-MEM-09 */
void m10(int n) { char b[n]; b[0] = 0; puts(b); } /* EXPECT C-MEM-10 */
void m10b(size_t n) { char *b = alloca(n); b[0] = 0; } /* EXPECT C-MEM-10 */
char *m11(void) { char b[8] = "x"; return b; } /* EXPECT CPP-LIF-01 */
int m12(struct item *p) {
    free(p);
    return p->count; /* EXPECT C-MEM-12 */
}
void m13(char *p, int bad) {
    if (bad) { free(p); }
    free(p); /* EXPECT C-MEM-13 */
}
void m14(void) { char b[8]; b[0] = 0; free(b); } /* EXPECT C-MEM-14 */
int m15(char **out, size_t n) {
    char *p = malloc(4);
    if (!p) return -1;
    p = realloc(p, n); /* EXPECT C-MEM-15 */
    if (!p) return -1;
    *out = p;
    return 0;
}
void m16(void) { struct item *p = malloc(sizeof *p); p->count = 1; free(p); } /* EXPECT C-MEM-16 */
char *m17(const char *s) {
    char *p = malloc(strlen(s)); /* EXPECT C-MEM-17 */
    if (p) strcpy(p, s);
    return p;
}
int *m18(size_t count) { return malloc(count * sizeof(int)); } /* EXPECT C-MEM-18 */
struct item *m19(void) {
    struct item *p = malloc(sizeof(p)); /* EXPECT C-MEM-19 */
    if (p) p->count = 0;
    return p;
}
int m20(int fd) {
    uint8_t m[4];
    if (recv(fd, m, sizeof m, 0) != 4) return -1; /* EXPECT CPP-NET-04 */
    return registers[m[1]]; /* EXPECT CPP-ITR-05 */
}
void m21(void) {
    int v[10];
    for (int i = 0; i <= 10; i++) v[i] = i; /* EXPECT C-MEM-21 */
    printf("%d\n", v[0]);
}
void m22(char *p, size_t n) { memset(p, n, 0); } /* EXPECT C-MEM-22 */
int m23(void) {
    struct item *p;
    p->count = 3; /* EXPECT CPP-UND-06 */
    return 0;
}
void m24(const char *s) {
    char b[16];
    int n = snprintf(b, sizeof b, "%s", s); /* EXPECT C-MEM-24 */
    b[n] = 0;
    puts(b);
}
void m25(int fd) {
    char b[64];
    ssize_t n = read(fd, b, sizeof(b));
    if (n < 0) return;
    b[n] = '\0'; /* EXPECT C-MEM-25 */
    puts(b);
}
void m26(int sock) {
    char b[64];
    if (recv(sock, b, sizeof b, 0) <= 0) return;
    if (strstr(b, "STOP")) puts("stop"); /* EXPECT C-MEM-26 */
}
int *m27(int *base) { return base + sizeof(int); } /* EXPECT C-MEM-27 */
void m28(void) {
    char big[64] = "x", small[16];
    memcpy(small, big, sizeof(big)); /* EXPECT C-MEM-28 */
    puts(small);
}
int m29(int fd) {
    char *p = malloc(64);
    if (!p) return -1;
    if (fd < 0)
        return -2; /* EXPECT C-MEM-29 */
    p[0] = 0;
    free(p);
    return 0;
}
int parse_frame(const uint8_t *frame, size_t len) {
    int unit = frame[0]; /* EXPECT C-MEM-30 */
    if (len < 4) return -1;
    return unit;
}
int handle_request(int fd) {
    uint8_t req[260], reply[64];
    ssize_t got = recv(fd, req, sizeof req, 0);
    if (got < 2) return -1;
    memcpy(reply, req + 2, req[1]); /* EXPECT CPP-NET-06 */
    return reply[0];
}
