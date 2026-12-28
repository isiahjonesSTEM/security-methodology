/* Each line marked EXPECT holds one planted defect. This code is wrong on purpose. Do not use it. */
#include <arpa/inet.h>
#include <curl/curl.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <libxml/parser.h>
#include <mbedtls/ssl.h>
#include <netdb.h>
#include <openssl/ssl.h>
#include <openssl/rand.h>
#include <openssl/md5.h>
#include <pthread.h>
#include <signal.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#define DEVICE_PASSWORD "Pl4nt-r00t!" /* EXPECT CPP-SEC-01 */
static const unsigned char aes_key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c}; /* EXPECT CPP-CRY-04 */
int stop; /* EXPECT C-CON-02 */
volatile int hits;
pthread_mutex_t lock;
void c01(const char *host) { char b[80]; snprintf(b, sizeof b, "ping -c1 %s", host); if (system(b)) puts("no"); } /* EXPECT CPP-CMD-01 */
void c02(const char *host) { char b[80]; snprintf(b, sizeof b, "ping %s", host); execl("/bin/sh", "sh", "-c", b, (char *)0); } /* EXPECT CPP-CMD-01 */
void c03(void) { if (system("reboot")) puts("no"); } /* EXPECT CPP-CMD-02 */
int q01(sqlite3 *db, const char *tag) {
    char b[128];
    snprintf(b, sizeof b, "SELECT v FROM t WHERE n='%s'", tag);
    return sqlite3_exec(db, b, 0, 0, 0); /* EXPECT CPP-SQL-01 */
}
void q02(const char *p) { xmlReadFile(p, NULL, XML_PARSE_NOENT); } /* EXPECT CPP-SER-05 */
int p01(const char *path) {
    if (access(path, W_OK) != 0) return -1;
    return open(path, O_WRONLY); /* EXPECT CPP-IOS-03 */
}
void p02(void) { char n[] = "/tmp/aXXXXXX"; puts(mktemp(n)); } /* EXPECT CPP-IOS-07 */
int p03(void) { return open("/tmp/plant.log", O_WRONLY | O_CREAT, 0600); } /* EXPECT CPP-IOS-07 */
int p04(const char *p) { return chmod(p, 0777); } /* EXPECT CPP-IOS-05 */
int p05(int sock) {
    char name[64] = {0}, path[128];
    if (recv(sock, name, sizeof name - 1, 0) <= 0) return -1; /* EXPECT CPP-NET-04 */
    snprintf(path, sizeof path, "/var/recipes/%s", name);
    return open(path, O_RDONLY); /* EXPECT CPP-IOS-04 */
}
int p06(const char *p) { return open(p, O_CREAT | O_WRONLY); } /* EXPECT CPP-IOS-05 */
int p07(void) { return chroot("/srv/jail"); } /* EXPECT C-FIL-07 */
void v01(void) { setuid(1000); } /* EXPECT C-PRV-01 */
int v02(void) {
    if (setuid(1000)) return -1;
    if (setgid(1000)) return -1; /* EXPECT C-PRV-02 */
    return 0;
}
int v03(void) { const char *t = getenv("PLANT_TOOL"); return t ? execlp(t, t, (char *)0) : 0; } /* EXPECT C-PRV-03 */
void *v04(void) { return dlopen("libdriver.so", RTLD_NOW); } /* EXPECT CPP-CMD-02 */
int v05(void) { return strcmp(getlogin(), "operator"); } /* EXPECT C-PRV-05 */
void k01(char *token) { for (int i = 0; i < 16; i++) token[i] = 'a' + rand() % 26; } /* EXPECT CPP-CRY-01 C-CON-04 */
void k02(const unsigned char *d, size_t n, unsigned char *out) { MD5(d, n, out); } /* EXPECT CPP-CRY-03 */
int k03(const unsigned char *mac, const unsigned char *want) { return memcmp(mac, want, 16) == 0; } /* EXPECT CPP-CRY-05 */
int k04(int fd) {
    char password[32];
    if (read(fd, password, sizeof password) != 32) return -1;
    int ok = password[0] == 'x';
    memset(password, 0, sizeof password); /* EXPECT C-CRY-04 */
    return ok;
}
void k06(unsigned char *iv) { RAND_bytes(iv, 16); } /* EXPECT CPP-CRY-06 */
void k07(RSA *r, BIGNUM *e) { if (!RSA_generate_key_ex(r, 1024, e, NULL)) abort(); } /* EXPECT C-CRY-07 CPP-EXC-16 */
void t01(SSL_CTX *c) { SSL_CTX_set_verify(c, SSL_VERIFY_NONE, NULL); } /* EXPECT CPP-TLS-01 */
void t02(CURL *c) { curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 0L); } /* EXPECT CPP-TLS-01 */
void t03(CURL *c) { curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 1L); } /* EXPECT CPP-TLS-02 */
SSL_CTX *t04(void) { return SSL_CTX_new(TLSv1_client_method()); } /* EXPECT CPP-TLS-03 */
int t05(SSL *s) { return SSL_connect(s); } /* EXPECT CPP-TLS-02 */
void t06(mbedtls_ssl_config *c) { mbedtls_ssl_conf_authmode(c, MBEDTLS_SSL_VERIFY_NONE); } /* EXPECT CPP-TLS-01 */
static int accept_all(int ok, X509_STORE_CTX *x) { return 1; } /* EXPECT CPP-TLS-01 */
void t07(SSL_CTX *c) { SSL_CTX_set_verify(c, SSL_VERIFY_PEER, accept_all); }
int s02(const char *password) { return strcmp(password, "service1") == 0; } /* EXPECT CPP-SEC-02 */
const char *n01(void) { return "http://historian.plant.local/api"; } /* EXPECT CPP-NET-01 */
int n02(int s) {
    struct sockaddr_in a = {0};
    a.sin_addr.s_addr = htonl(INADDR_ANY); /* EXPECT CPP-NET-02 */
    return bind(s, (struct sockaddr *)&a, sizeof a);
}
int n03(int sock) {
    unsigned char m[8];
    recv(sock, m, sizeof m, 0); /* EXPECT CPP-NET-03 */
    return m[3];
}
struct hostent *n05(const char *h) { return gethostbyname(h); } /* EXPECT C-NET-05 C-CON-04 */
static void on_term(int s) {
    printf("stopping\n"); /* EXPECT CPP-CON-15 */
    stop = 1;
}
void w01(void) { signal(SIGTERM, on_term); }
int w03(int bad) {
    pthread_mutex_lock(&lock);
    if (bad)
        return -1; /* EXPECT C-CON-03 */
    pthread_mutex_unlock(&lock);
    return 0;
}
void *w04(void *arg) {
    time_t now = time(NULL);
    printf("%d\n", localtime(&now)->tm_hour); /* EXPECT C-CON-04 C-ERR-02 */
    hits++; /* EXPECT CPP-CON-10 */
    return arg;
}
void w09(pthread_t *t) { pthread_create(t, NULL, w04, NULL); } /* EXPECT C-CON-09 */
void d01(void *p) { printf("at %p\n", p); } /* EXPECT C-DIS-01 */
void d02(const char *user, const char *password) { printf("%s %s\n", user, password); } /* EXPECT CPP-DIS-02 */
int d03(int debug_login, int ok) {
    if (debug_login) return 1; /* EXPECT CPP-DIS-03 */
    return ok;
}
void o02(void *p) { bzero(p, 4); } /* EXPECT C-OLD-02 */
int o01(a, b) int a; char *b; { return b ? a : 0; } /*  */
int o03(); /*  */
unsigned o09(void) { unsigned int t = time(NULL); return t; } /* EXPECT CPP-OLD-10 */
