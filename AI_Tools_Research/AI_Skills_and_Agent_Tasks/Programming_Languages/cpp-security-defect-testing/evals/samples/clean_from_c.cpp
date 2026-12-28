/* Correct code that looks like the defects. Nothing here may be reported. */
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <syslog.h>
#include <unistd.h>
#define SCALE(x) ((x) * 2)
#define LIMIT 64
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define SWAP(a, b) do { int t_ = (a); (a) = (b); (b) = t_; } while (0)
#define FLAG_READY 4u
struct item { char name[16]; int count; struct item *next; };
static uint16_t registers[64];
static volatile sig_atomic_t stop;
static atomic_int events;
int copy_name(struct item *p, const char *s) {
    size_t n = strlen(s);
    if (n >= sizeof p->name)
        return -1;
    memcpy(p->name, s, n + 1);
    return 0;
}
char *duplicate(const char *s) {
    size_t n = strlen(s) + 1;
    char *p = malloc(n);
    if (p == nullptr)
        return nullptr;
    memcpy(p, s, n);
    return p;
}
int print_name(const char *s) {
    char b[32];
    int n = snprintf(b, sizeof b, "tag %s", s);
    if (n < 0 || (size_t)n >= sizeof b)
        return -1;
    return puts(b);
}
void fixed_text(void) {
    char b[16];
    strcpy(b, "ready");
    strncpy(b, "ok", sizeof b);
    puts(b);
}
int read_line(FILE *f, char *out, size_t size) {
    int c;
    size_t n = 0;
    while ((c = fgetc(f)) != EOF && c != '\n') {
        if (n + 1 >= size)
            return -1;
        out[n++] = (char)c;
    }
    out[n] = '\0';
    return (int)n;
}
int grow(int **list, size_t count) {
    if (count > SIZE_MAX / sizeof(int))
        return -1;
    int *bigger = realloc(*list, count * sizeof(int));
    if (!bigger)
        return -1;
    *list = bigger;
    return 0;
}
struct item *make(void) {
    struct item *p = calloc(1, sizeof *p);
    if (!p)
        return nullptr;
    p->count = 1;
    return p;
}
void drop(struct item **p) {
    if (!p || !*p)
        return;
    free(*p);
    *p = nullptr;
}
void drop_all(struct item *p) {
    while (p) {
        struct item *next = p->next;
        free(p);
        p = next;
    }
}
int one_or_other(struct item *p, int keep) {
    if (keep) {
        p->count++;
        return 0;
    } else {
        free(p);
    }
    return 1;
}
int answer(int fd) {
    struct pollfd w = { .fd = fd, .events = POLLIN };
    uint8_t m[260], reply[64];
    if (poll(&w, 1, 1000) != 1)
        return -1;
    ssize_t got = recv(fd, m, sizeof m, 0);
    if (got < 4)
        return -1;
    size_t want = m[1];
    if (want > sizeof reply || want + 2 > (size_t)got)
        return -1;
    memcpy(reply, m + 2, want);
    if (m[2] >= ARRAY_SIZE(registers))
        return -1;
    switch (m[3]) {
    case 3:
        return registers[m[2]];
    case 6:
        registers[m[2]] = 0;
        /* fall through */
    case 7:
        return 0;
    default:
        return -1;
    }
}
int parse_frame(const uint8_t *frame, size_t len) {
    if (len < 4)
        return -1;
    uint32_t v;
    memcpy(&v, frame, sizeof v); v = ntohl(v);
    return frame[0] + (int)(v & 0xffu);
}
void count_down(const int *v, size_t n) {
    for (size_t i = n; i-- > 0;)
        printf("%d\n", v[i]);
    for (size_t i = 0; i < n; i++)
        printf("%d\n", v[i]);
}
int all_digits(const char *s) {
    for (; *s; s++)
        if (!isdigit((unsigned char)*s))
            return 0;
    return 1;
}
int number(const char *s, long *out) {
    char *end;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno || end == s || *end)
        return -1;
    *out = v;
    return 0;
}
void say(const char *s) { printf("%s\n", s); syslog(LOG_INFO, "%s", s); }
int ready(unsigned flags) { return (flags & FLAG_READY) == FLAG_READY && !(flags & 1u); }
int bit(unsigned n) { return n < 32 ? (int)((1u << n) & 1u) : 0; }
static void on_term(int s) { (void)s; stop = 1; }
int watch(void) {
    struct sigaction a = { .sa_handler = on_term };
    if (sigaction(SIGTERM, &a, nullptr) != 0)
        return -1;
    while (!stop)
        atomic_fetch_add(&events, 1);
    return 0;
}
int first_byte(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    int c = fgetc(f);
    if (fclose(f) != 0)
        return -1;
    return c;
}
FILE *open_log(const char *path) { FILE *f = fopen(path, "a"); return f; }
int depth(const struct item *p, int level) { return !p || level > 32 ? level : depth(p->next, level + 1); }
int near(double a, double b) { double d = a - b; return d < 1e-9 && d > -1e-9; }
struct pair { char name[8]; int value; };
void fits(struct pair *p) {
    char small[11], *q = small;
    strcpy(q, "0123456789");
    memcpy(p->name, q, sizeof p->name);
    char *m = malloc(sizeof(struct pair) * 4);
    if (!m)
        return;
    memset(m, 0, 4 * sizeof(struct pair));
    q = m + sizeof(struct pair);
    memcpy(q, p, sizeof *p);
    free(m);
}
int late_value(int k) {
    int v;
    if (k > 3)
        v = 1;
    else
        v = 2;
    return v;
}
int bounded_product(int fd) {
    int n;
    if (read(fd, &n, sizeof n) != sizeof n || n < 0 || n > 1000)
        return -1;
    return n * 1000;
}
int copies_with_limit(const uint8_t *frame, size_t len) {
    uint8_t reply[32];
    if (len < 34)
        return -1;
    size_t want = frame[1];
    if (want > sizeof reply)
        return -1;
    memcpy(reply, frame + 2, want);
    return reply[0];
}
