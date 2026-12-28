/* Each line marked EXPECT holds one planted defect. This code is wrong on purpose. Do not use it. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#define TITLE "0123456789"
struct tag { char name[16]; int value; };
void a1(void) {
    char small[10], *p = small;
    strcpy(p, TITLE); /* EXPECT C-MEM-31 */
    puts(p);
}
void a2(void) {
    char *p = malloc(50 * sizeof(char));
    if (!p) return;
    memset(p, 'x', 80); /* EXPECT C-MEM-31 */
    free(p);
}
void a3(struct tag *t, const struct tag *from) { memcpy(t->name, from, sizeof(*t)); } /* EXPECT C-MEM-31 */
void a4(void) {
    int v[8] = {0};
    v[8] = 1; /* EXPECT C-MEM-31 */
    printf("%d\n", v[0]);
}
void a5(void) {
    char text_[40] = "x", *p = text_ - 4;
    memcpy(p, "ab", 2); /* EXPECT C-MEM-31 */
    puts(text_);
}
void a6(void) {
    char from[16] = "short", to[64];
    memcpy(to, from, 64); /* EXPECT C-MEM-35 */
    puts(to);
}
int a7(void) {
    int total;
    return total + 1; /* EXPECT CPP-UND-06 */
}
int a8(void) {
    int v[4];
    return v[2]; /* EXPECT CPP-UND-06 */
}
int a9(void) {
    struct tag *t = NULL;
    return t->value; /* EXPECT C-MEM-33 */
}
int a10(struct tag *t) {
    int v = t->value; /* EXPECT C-MEM-33 */
    if (t == NULL)
        return -1;
    return v;
}
int a11(size_t n) {
    char *p = malloc(n); /* EXPECT C-MEM-34 */
    if (!p) return -1;
    memset(p, 0, n);
    return p[0];
}
void a12(void) {
    char stack_[20] = "x", *p;
    p = stack_;
    puts(p);
    free(p); /* EXPECT C-MEM-14 */
}
int a13(int fd) {
    int n;
    if (read(fd, &n, sizeof n) != sizeof n) return -1;
    return n * 1000; /* EXPECT CPP-NUM-03 */
}
int a14(FILE *f, char *b) {
    if (fgets(b, 10, f) < 0) return -1; /* EXPECT C-ERR-07 */
    return 0;
}
void a15(void) {
    if (time(NULL) > 1798761600) abort(); /* EXPECT CPP-DIS-04 CPP-EXC-16 */
}
int a16(int fd) {
    char b[8];
    uint8_t n;
    if (read(fd, &n, 1) != 1) return -1;
    if (n < 2) return -1;
    memcpy(b, "12345678901234567890", n); /* EXPECT CPP-NET-06 */
    return b[0];
}
