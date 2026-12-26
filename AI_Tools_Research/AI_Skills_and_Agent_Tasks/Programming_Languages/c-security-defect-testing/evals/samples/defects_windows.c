/* Each line marked EXPECT holds one planted defect. This code is wrong on purpose. Do not use it. */
#include <windows.h>
#define IOCTL_PEEK CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_NEITHER, FILE_ANY_ACCESS) /* EXPECT C-WIN-11 */
void w1(STARTUPINFOA *si, PROCESS_INFORMATION *pi) {
    CreateProcessA(NULL, "C:\\Program Files\\Plant Tool\\tool.exe", NULL, NULL, TRUE, 0, NULL, NULL, si, pi); /* EXPECT C-WIN-01 C-WIN-13 */
}
void w2(const char *document) { ShellExecuteA(NULL, "open", document, NULL, NULL, SW_SHOW); } /* EXPECT C-WIN-02 */
void w3(SECURITY_DESCRIPTOR *sd) { if (!SetSecurityDescriptorDacl(sd, TRUE, NULL, FALSE)) fail(); } /* EXPECT C-WIN-03 */
HANDLE w4(void) { return CreateNamedPipeA("\\\\.\\pipe\\plant", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 512, 512, 0, NULL); } /* EXPECT C-WIN-04 */
void w5(HANDLE pipe) {
    ImpersonateNamedPipeClient(pipe); /* EXPECT C-WIN-05 */
    do_work();
}
void w6(HKEY key) {
    char path[260];
    DWORD size = sizeof path;
    if (RegQueryValueExA(key, "Path", NULL, NULL, (LPBYTE)path, &size) != ERROR_SUCCESS) /* EXPECT C-WIN-06 */
        return;
    puts(path);
}
HANDLE w7(void) {
    HANDLE h = CreateFileA("C:\\data\\log.txt", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); /* EXPECT C-WIN-07 */
    if (h == NULL)
        return NULL;
    return h;
}
void *w8(void) { return VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE); } /* EXPECT C-WIN-08 */
int w9(HCRYPTPROV p, BYTE *out) { return CryptGenRandom(p, 16, out); } /* EXPECT C-WIN-09 */
HANDLE w10(DWORD pid) { return OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid); } /* EXPECT C-WIN-10 */
int w12(const char *in) {
    WCHAR wide[64];
    if (!MultiByteToWideChar(CP_UTF8, 0, in, -1, wide, sizeof(wide))) /* EXPECT C-WIN-12 */
        return -1;
    return wide[0];
}
int w14(const void *p) { return IsBadReadPtr(p, 4); } /* EXPECT C-WIN-14 */
