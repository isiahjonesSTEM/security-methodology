/* Correct code that looks like the defects in defects_safety.c, defects_access_quality.c, defects_windows.c and defects_apple.c. */
#include "board.h"
#include <windows.h>
#define IOCTL_READ CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_READ_DATA)
struct sample { float value; unsigned timestamp; };
static struct sample tank_sample;
void HardFault_Handler(void) {
    all_outputs_off();
    NVIC_SystemReset();
}
void regulate_checked(void) {
    int level = read_level_sensor(3);
    if (level < 0 || level > 100) {
        close_valve_safe();
        return;
    }
    set_valve(level * 2);
}
int hot_checked(const char *text_value) {
    char *end;
    double degrees = strtod(text_value, &end);
    if (end == text_value || !isfinite(degrees))
        return -1;
    return degrees > 80.0;
}
void handle_frame_checked(const uint8_t *frame, size_t len) {
    if (len < 6 || crc16(frame, len - 2) != get_be16(frame + len - 2))
        return;
    set_pump_speed(frame[2]);
}
void keep(float v, unsigned now) {
    tank_sample.value = v;
    tank_sample.timestamp = now;
}
int current_value(unsigned now, float *out) {
    if (now - tank_sample.timestamp > 500)
        return -1;
    *out = tank_sample.value;
    return 0;
}
void arm_converted(int timeout_s) {
    int timeout_ms = timeout_s * 1000;
    start_timer(timeout_ms);
}
void copy_one(void) {
    pthread_mutex_lock(&first_lock);
    pthread_mutex_lock(&second_lock);
    pthread_mutex_unlock(&second_lock);
    pthread_mutex_unlock(&first_lock);
}
void copy_two(void) {
    pthread_mutex_lock(&first_lock);
    pthread_mutex_lock(&second_lock);
    pthread_mutex_unlock(&second_lock);
    pthread_mutex_unlock(&first_lock);
}
void control_fixed(void *arg) {
    TickType_t next = xTaskGetTickCount();
    for (;;) {
        run_pid(read_flow_sensor());
        vTaskDelayUntil(&next, 10);
    }
}
void end_service(void) { interlock_bypass = 0; }
int serve_known(struct session *login, int s) {
    uint8_t m[8];
    if (recv(s, m, sizeof m, MSG_DONTWAIT) != sizeof m)
        return -1;
    if (!login->is_admin)
        return -1;
    if (m[0] == 1)
        erase_flash();
    return 0;
}
int user_limited(struct client *c, int s, const char *stored_password) {
    char given[32];
    ssize_t n = recv(s, given, sizeof given - 1, MSG_DONTWAIT);
    if (n < 1 || c->failures > 4)
        return -1;
    given[n] = 0;
    if (CRYPTO_memcmp(given, stored_password, 8) != 0) {
        c->failures++;
        return -1;
    }
    return 0;
}
int start_tool(STARTUPINFOA *si, PROCESS_INFORMATION *pi) {
    return CreateProcessA("C:\\Program Files\\Plant Tool\\tool.exe", nullptr, nullptr, nullptr, FALSE, 0, nullptr, nullptr, si, pi);
}
HANDLE pipe_checked(SECURITY_ATTRIBUTES *who) {
    return CreateNamedPipeA("\\\\.\\pipe\\plant", PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_TYPE_BYTE | PIPE_REJECT_REMOTE_CLIENTS, 1, 512, 512, 0, who);
}
int as_client(HANDLE pipe) {
    if (!ImpersonateNamedPipeClient(pipe))
        return -1;
    do_work();
    if (!RevertToSelf())
        stop_service();
    return 0;
}
int registry_path(HKEY key) {
    char path[260];
    DWORD size = sizeof path - 1;
    if (RegQueryValueExA(key, "Path", nullptr, nullptr, (LPBYTE)path, &size) != ERROR_SUCCESS)
        return -1;
    path[size] = 0;
    puts(path);
    return 0;
}
HANDLE open_log_file(void) {
    HANDLE h = CreateFileA("C:\\data\\log.txt", GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return nullptr;
    return h;
}
int to_wide(const char *in) {
    WCHAR wide[64];
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, in, -1, wide, sizeof(wide) / sizeof(wide[0])))
        return -1;
    return wide[0];
}
int trust_ok(SecTrustRef trust, CFErrorRef *error) {
    if (!SecTrustEvaluateWithError(trust, error))
        return -1;
    return 0;
}
int make_key(uint8_t *key) { return SecRandomCopyBytes(kSecRandomDefault, 32, key) == errSecSuccess ? 0 : -1; }
void show_name(CFStringRef name) {
    const char *s = CFStringGetCStringPtr(name, kCFStringEncodingUTF8);
    if (s)
        puts(s);
}
