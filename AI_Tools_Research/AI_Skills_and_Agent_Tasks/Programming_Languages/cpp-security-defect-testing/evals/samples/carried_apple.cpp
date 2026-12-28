/* Each line marked EXPECT holds one planted defect. This code is wrong on purpose. Do not use it. */
#include <Security/Security.h>
#include <xpc/xpc.h>
OSStatus m1(AuthorizationRef a, char *const *args) { return AuthorizationExecuteWithPrivileges(a, "/usr/local/bin/helper", 0, args, NULL); } /* EXPECT C-MAC-01 */
int m2(SecTrustRef trust, CFErrorRef *error) {
    SecTrustEvaluateWithError(trust, error); /* EXPECT C-MAC-02 */
    return 0;
}
void m3(void) { xpc_main(handle_client); } /* EXPECT CPP-MAC-01 */
void m4(uint8_t *key) { SecRandomCopyBytes(kSecRandomDefault, 32, key); } /* EXPECT C-MAC-04 */
void m5(CFStringRef name) { puts(CFStringGetCStringPtr(name, kCFStringEncodingUTF8)); } /* EXPECT C-MAC-05 */
void m6(void) { if (OSAtomicIncrement32(&count) > 4) stop(); } /* EXPECT C-MAC-06 */
void m8(CFMutableDictionaryRef q) { CFDictionaryAddValue(q, kSecAttrAccessible, kSecAttrAccessibleAlways); } /* EXPECT C-MAC-08 */
