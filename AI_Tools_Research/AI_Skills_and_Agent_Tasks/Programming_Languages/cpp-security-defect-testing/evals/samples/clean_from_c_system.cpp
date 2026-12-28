/* Correct use of the system, cryptography, TLS, threads and hardware. Nothing here may be reported. */
#include <curl/curl.h>
#include <fcntl.h>
#include <mbedtls/ssl.h>
#include <netdb.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <pthread.h>
#include <spawn.h>
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "FreeRTOS.h"
#include "queue.h"
#define PASSWORD_MAX 64
#define PASSWORD_PROMPT "Password: "
#define SETTINGS_URL "https://historian.plant.local/api"
extern char **environ;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static volatile uint32_t pulses;
static QueueHandle_t events;
int ping(const char *host) {
    pid_t pid;
    char *const args[] = { "ping", "-c1", "--", (char *)host, nullptr };
    int status;
    if (posix_spawn(&pid, "/usr/bin/ping", nullptr, nullptr, args, environ) != 0)
        return -1;
    return waitpid(pid, &status, 0) == pid ? status : -1;
}
int find_tag(sqlite3 *db, const char *tag, sqlite3_stmt **out) {
    if (sqlite3_prepare_v2(db, "SELECT v FROM t WHERE n=?1", -1, out, nullptr) != SQLITE_OK)
        return -1;
    return sqlite3_bind_text(*out, 1, tag, -1, SQLITE_TRANSIENT);
}
int make_file(void) {
    char name[] = "/tmp/plant-XXXXXX";
    int fd = mkstemp(name);
    if (fd < 0)
        return -1;
    if (fchmod(fd, 0600) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}
int open_private(const char *path) {
    struct stat s;
    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (fd < 0)
        return -1;
    if (fstat(fd, &s) != 0 || !S_ISREG(s.st_mode)) {
        close(fd);
        return -1;
    }
    return fd;
}
int drop_rights(uid_t uid, gid_t gid) {
    if (setgroups(0, nullptr) != 0 || setgid(gid) != 0 || setuid(uid) != 0)
        return -1;
    return 0;
}
int new_token(unsigned char *token, size_t n) {
    return getrandom(token, n, 0) == (ssize_t)n ? 0 : -1;
}
int check_mac(const unsigned char *mac, const unsigned char *want) { return CRYPTO_memcmp(mac, want, 32) == 0; }
int login(int fd) {
    char password[PASSWORD_MAX];
    ssize_t n = read(fd, password, sizeof password - 1);
    if (n <= 0)
        return -1;
    password[n] = '\0';
    int ok = verify_password(password);
    OPENSSL_cleanse(password, sizeof password);
    return ok;
}
SSL *client(const char *host) {
    SSL_CTX *c = SSL_CTX_new(TLS_client_method());
    if (!c)
        return nullptr;
    SSL_CTX_set_verify(c, SSL_VERIFY_PEER, nullptr);
    if (SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION) != 1 || SSL_CTX_load_verify_locations(c, "/etc/plant/ca.pem", nullptr) != 1) {
        SSL_CTX_free(c);
        return nullptr;
    }
    SSL *s = SSL_new(c);
    if (s && SSL_set1_host(s, host) == 1 && SSL_connect(s) == 1)
        return s;
    SSL_free(s);
    return nullptr;
}
void fetch(CURL *c) {
    curl_easy_setopt(c, CURLOPT_URL, SETTINGS_URL);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(c, CURLOPT_SSL_VERIFYPEER, 1L);
}
void device_tls(mbedtls_ssl_config *c, mbedtls_x509_crt *ca) {
    mbedtls_ssl_conf_authmode(c, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(c, ca, nullptr);
}
int add(int *total, int n) {
    int rc = 0;
    if (pthread_mutex_lock(&lock) != 0)
        return -1;
    if (n < 0)
        rc = -1;
    else
        *total += n;
    pthread_mutex_unlock(&lock);
    return rc;
}
int hour(void) {
    time_t now = time(nullptr);
    struct tm t;
    return localtime_r(&now, &t) ? t.tm_hour : -1;
}
void EXTI0_IRQHandler(void) {
    BaseType_t woken = pdFALSE;
    int one = 1;
    pulses++;
    if (xQueueSendFromISR(events, &one, &woken) != pdTRUE)
        pulses--;
    portYIELD_FROM_ISR(woken);
}
uint32_t read_pulses(void) {
    taskENTER_CRITICAL();
    uint32_t n = pulses;
    taskEXIT_CRITICAL();
    return n;
}
int send_byte(uint8_t b) {
    uint32_t tries = 100000;
    while (!(USART1->SR & USART_SR_TXE))
        if (--tries == 0)
            return -1;
    USART1->DR = b;
    return 0;
}
void set_led(void) { *(volatile uint32_t *)0x40020014 = 1; }
long plant_ioctl(struct file *f, unsigned cmd, unsigned long arg) {
    struct reply out;
    if (!capable(CAP_SYS_ADMIN))
        return -EPERM;
    memset(&out, 0, sizeof out);
    switch (cmd) {
    case 1:
        return copy_to_user((void __user *)arg, &out, sizeof out) ? -EFAULT : 0;
    default:
        return -ENOTTY;
    }
}
