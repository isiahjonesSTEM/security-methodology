"""Checks on what the code does to the system around it: programs, files, privileges, cryptography, TLS, network,
threads, interrupts, hardware, kernel and other languages."""
import re

from checks_code import body, literal, string_of
import cmodel
from cmodel import ids, text

SECRET = re.compile(r"(^|_)(password|passwd|pwd|passphrase|passcode|secret|token|api_?key|access_?key|private_?key|secret_?key|auth_?key|credential|pin_?code|psk|community)s?$", re.I)
RANDOM_NAME = re.compile(r"(password|secret|token|key|nonce|salt|otp|session|csrf|challenge|\biv\b|_iv|iv_|seed|cookie|pin)", re.I)
COMPARE_NAME = re.compile(r"(mac|hmac|digest|signature|password|passwd|secret|auth|pin)$", re.I)
COMPARE_MAYBE = re.compile(r"(token|hash|tag)$", re.I)
PLACEHOLDER = re.compile(r"^(|x+|\*+|\.+|none|null|todo|change[-_ ]?me|example|placeholder|your[-_ ].*|<.*>|\$\{?.*|%.*|test|dummy|redacted)$", re.I)
WEAK = {"MD2", "MD4", "MD5", "MD5_Init", "MD5_Update", "EVP_md5", "EVP_md4", "EVP_sha1", "SHA1", "SHA1_Init", "DES_ecb_encrypt", "DES_ncbc_encrypt", "DES_set_key", "DES_set_key_unchecked", "RC4", "RC4_set_key", "EVP_rc4", "EVP_des_cbc", "EVP_des_ecb", "EVP_des_ede3_cbc", "RC2_set_key",
        "EVP_aes_128_ecb", "EVP_aes_192_ecb", "EVP_aes_256_ecb", "AES_ecb_encrypt", "crypt", "mbedtls_md5", "mbedtls_md5_init", "mbedtls_sha1", "mbedtls_des_setkey_enc", "mbedtls_arc4_setup", "wc_InitMd5", "wc_Md5Hash", "wc_ShaHash", "wc_Des_SetKey", "gcry_md_hash_buffer", "CC_MD5", "CC_SHA1",
        "MD5Init", "SHA1Init", "SHA1_Update", "arc4_setup"}
CRYPTO_CHECKED = {"RAND_bytes", "RAND_priv_bytes", "getrandom", "getentropy", "EVP_EncryptInit_ex", "EVP_DecryptInit_ex", "EVP_DecryptFinal_ex", "EVP_VerifyFinal", "EVP_DigestVerifyFinal", "RSA_verify", "ECDSA_verify", "SSL_CTX_load_verify_locations", "SSL_CTX_use_certificate_file",
                  "SSL_CTX_use_PrivateKey_file", "SSL_CTX_set_cipher_list", "mbedtls_ctr_drbg_seed", "mbedtls_ctr_drbg_random", "mbedtls_x509_crt_parse_file", "mbedtls_ssl_setup", "wc_RNG_GenerateBlock", "wc_InitRng", "HAL_RNG_GenerateRandomNumber", "mbedtls_pk_verify", "SSL_set1_host"}
SIGNAL_SAFE = {"write", "_exit", "_Exit", "signal", "sigaction", "kill", "raise", "abort", "close", "read", "open", "waitpid", "wait", "fork", "alarm", "sem_post", "dup2", "execve", "getpid", "unlink", "time", "sigemptyset", "sigaddset", "sigprocmask", "strlen", "memcpy", "memset", "strcpy", "siglongjmp", "quick_exit", "atomic_store", "atomic_fetch_add", "atomic_load"}
BLOCKS = {"malloc", "free", "calloc", "printf", "fprintf", "sprintf", "snprintf", "puts", "pvPortMalloc", "vPortFree", "HAL_UART_Transmit", "HAL_UART_Receive", "HAL_SPI_Transmit", "HAL_I2C_Master_Transmit", "sleep", "msleep", "mutex_lock", "down", "kmalloc_wait", "wait_event", "copy_from_user", "copy_to_user", "vTaskDelay", "osDelay", "fopen", "pthread_mutex_lock"}
RTOS_TASK_ONLY = re.compile(r"^(xQueueSend|xQueueSendToBack|xQueueSendToFront|xQueueReceive|xSemaphoreGive|xSemaphoreTake|xTaskNotify|xTaskNotifyGive|xEventGroupSetBits|vTaskSuspend|vTaskResume|xTimerStart|xTimerStop|taskENTER_CRITICAL|portENTER_CRITICAL|xTaskGetTickCount)$")
DELAYS = {"HAL_Delay", "delay", "delay_ms", "_delay_ms", "_delay_us", "mdelay", "udelay", "osDelay", "vTaskDelay", "Delay", "Delay_ms", "delayMicroseconds", "sleep", "usleep"}
SHARED_STATE = {"strtok", "localtime", "gmtime", "ctime", "asctime", "gethostbyname", "gethostbyaddr", "getpwnam", "getpwuid", "getgrnam", "strerror", "inet_ntoa", "readdir", "setlocale", "rand", "getservbyname", "ttyname", "tmpnam", "crypt", "basename", "dirname"}
RECEIVE = {"recv", "recvfrom", "recvmsg", "SSL_read", "lwip_recv", "accept"}
WAITS = re.compile(r"SO_RCVTIMEO|\bselect\b|\bpoll\b|epoll|O_NONBLOCK|kevent|\balarm\b|MSG_DONTWAIT|FIONBIO|WSAPoll|io_uring|setitimer|[tT]ime_?[oO]ut|TIMEOUT")
SQL_CALLS = {"sqlite3_exec": 1, "sqlite3_prepare": 1, "sqlite3_prepare_v2": 1, "sqlite3_prepare_v3": 1, "sqlite3_get_table": 1, "mysql_query": 1, "mysql_real_query": 1, "PQexec": 1, "PQprepare": 2, "PQsendQuery": 1, "SQLExecDirect": 1, "SQLExecDirectA": 1, "SQLPrepare": 1, "OCIStmtPrepare": 2}
OPENS = {"open": 0, "fopen": 0, "creat": 0, "unlink": 0, "remove": 0, "rename": 0, "stat": 0, "opendir": 0, "mkdir": 0, "rmdir": 0, "chmod": 0, "chown": 0, "freopen": 0, "truncate": 0, "openat": 1, "symlink": 1, "lstat": 0, "f_open": 1, "SD_open": 0, "CreateFileA": 0, "f_unlink": 0, "_wfopen": 0, "_wopen": 0, "_open": 0, "_wcreat": 0, "fopen_s": 1, "_wfopen_s": 1, "_tfopen": 0, "CreateFile": 0, "CreateFileW": 0, "CreateFile2": 0, "DeleteFile": 0, "DeleteFileA": 0, "DeleteFileW": 0, "_wunlink": 0, "_wremove": 0}
OLD_TLS = {"SSLv2_method", "SSLv2_client_method", "SSLv3_method", "SSLv3_client_method", "SSLv3_server_method", "TLSv1_method", "TLSv1_client_method", "TLSv1_server_method", "TLSv1_1_method", "TLSv1_1_client_method", "TLSv1_1_server_method", "wolfSSLv3_client_method", "wolfTLSv1_client_method", "wolfTLSv1_1_client_method"}


def run(r, u, project):
    words = {x.text for x in u.tokens if x.kind == "id"}
    file_level(r, u, words)
    for f in u.functions:
        for part in (programs, files, privileges, cryptography, tls, secrets, network, threads, hardware, kernel, foreign, disclosure):
            part(r, u, f, project, words)


def built(f, project, tokens, pos):
    """Is this text put together from variables, here or a little earlier?"""
    if literal(tokens) or not tokens:
        return None
    if project.why(f, tokens):
        return f"outside data from {project.why(f, tokens)}"
    for name in ids(tokens)[:1]:
        for c in f.calls:
            if c.pos < pos and c.args and ids(c.args[0])[:1] == [name]:
                if c.name in ("sprintf", "snprintf", "vsnprintf", "vsprintf", "asprintf") and any(x.kind == "str" and re.search(r"%(?!%)[^%]*?s", x.text) for a in c.args for x in a):
                    return f"text built by {c.name} on line {c.line}"
                if c.name in ("strcat", "strncat", "strlcat") and len(c.args) > 1 and not literal(c.args[1]):
                    return f"text joined by {c.name} on line {c.line}"
        v = f.vars.get(name)
        if v and v.param and v.ptr:
            return f"parameter {name}"
        if v and all(literal(right) for _, at, right in f.assignments(name)) and list(f.assignments(name)):
            return None
        for g in f.calls:
            if f.assigned(g) == name and g.name in ("g_strdup_printf", "sqlite3_mprintf", "xasprintf"):
                return f"text built by {g.name}" if g.name != "sqlite3_mprintf" or not re.search(r"%[qQw]", string_of([x for a in g.args for x in a])) else None
    return None


def programs(r, u, f, project, words):
    for c in f.calls:
        a = [u.expand(x) for x in c.args]
        run = re.match(r"^_?w?(exec|spawn)([lv])(p?)e?$", c.name)
        if run and run[1] == "spawn":
            a = a[1:]
        if run and run[2] == "v" and len(a) > 1 and len(a[1]) == 1 and a[1][0].text in f.vars:
            v = f.vars[a[1][0].text]
            if v.array and v.init and v.init[0].text == "{":
                a = [a[0]] + [u.expand(x) for x in cmodel.split(v.init[1:-1])]
        if c.name in ("system", "popen", "_popen", "wsystem", "_wsystem", "_wpopen") and a:
            why = built(f, project, a[0], c.pos)
            if why:
                r.hit("C-CMD-01", c.line, f, why, ids(a[0]))
            elif literal(a[0]) and not string_of(a[0]).startswith("/"):
                r.hit("C-CMD-03", c.line, f, string_of(a[0])[:40])
        if run or c.name in ("posix_spawn", "posix_spawnp"):
            flat = [string_of(x) for x in a]
            if any(re.search(r"(^|[/\\])(sh|bash|ash|dash|cmd(\.exe)?|powershell(\.exe)?)$", s, re.I) for s in flat[:2]):
                k = next((i for i in range(1, len(a)) if not literal(a[i]) and ids(a[i]) and built(f, project, a[i], c.pos)), None)
                if k:
                    r.hit("C-CMD-02", c.line, f, built(f, project, a[k], c.pos), ids(a[k]))
            elif (c.name == "posix_spawnp" or run and run[3]) and a and literal(a[0]) and "/" not in string_of(a[0]):
                r.hit("C-CMD-03", c.line, f, string_of(a[0])[:40])
        if c.name in SQL_CALLS and len(a) > SQL_CALLS[c.name]:
            why = built(f, project, a[SQL_CALLS[c.name]], c.pos)
            if why and not why.startswith("parameter"):
                r.hit("C-SQL-01", c.line, f, why, ids(a[SQL_CALLS[c.name]]))
        if any(x.text in ("XML_PARSE_NOENT", "XML_PARSE_DTDLOAD", "XML_PARSE_XINCLUDE") for y in a for x in y) or c.name in ("xmlSubstituteEntitiesDefault", "xmlLoadExtDtdDefaultValue") and a and text(a[0]) == "1":
            r.hit("C-SQL-02", c.line, f)


def kept_inside(f, path, pos):
    """Is the path searched for .. or a separator before it is used?"""
    return any(re.search(r"(strstr|strchr|strrchr|strpbrk|wcsstr|wcschr|wcspbrk|strspn|strcspn|find\w*|contains)$", d.name) and d.pos < pos and (set(ids(path)) & set(ids(d.args[0])) or d.obj and set(ids(path)) & set(re.findall(r"\w+", d.obj))) and
               re.search(r"""["'][^"']*(\.|/|\\\\)""", " ".join(text(a) for a in d.args)) for d in f.calls if d.args)


def files(r, u, f, project, words):
    checks = [c for c in f.calls if c.name in ("access", "stat", "lstat", "faccessat", "_access") and c.args]
    for c in f.calls:
        a = c.args
        if c.name in OPENS and len(a) > OPENS[c.name]:
            path = a[OPENS[c.name]]
            if c.name not in ("stat", "lstat"):
                for k in checks:
                    if k.pos < c.pos and text(k.args[0]) == text(path) and not literal(path) or k.pos < c.pos and literal(path) and text(k.args[0]) == text(path):
                        r.hit("C-FIL-01", c.line, f, f"checked by {k.name} on line {k.line}", ids(path))
                        break
            why = project.why(f, path)
            if not why:
                b = built(f, project, path, c.pos)
                if b and b.startswith("text"):
                    src = [x for d in f.calls if d.pos < c.pos and d.args and ids(d.args[0])[:1] == ids(path)[:1] and d.name in ("sprintf", "snprintf", "strcat", "strncat") for y in d.args[1:] for x in y]
                    why = project.why(f, src)
            if why and "realpath" not in words and not why.startswith("command line") and not kept_inside(f, path, c.pos):
                r.hit("C-FIL-05", c.line, f, f"path from {why}", ids(path))
            if literal(path) and re.match(r"^/(tmp|var/tmp|dev/shm)/", string_of(path)) and c.name in ("open", "fopen", "creat") and "O_EXCL" not in text([x for y in a for x in y]) and not re.match(r'^"r', text(a[1]) if len(a) > 1 else ""):
                r.hit("C-FIL-03", c.line, f, string_of(path)[:60])
        if c.name in ("mktemp", "tmpnam", "tempnam", "tmpnam_r", "_mktemp"):
            r.hit("C-FIL-02", c.line, f, c.name)
        if c.name in ("chmod", "fchmod", "mkdir", "open", "creat", "mkfifo", "fchmodat", "umask", "shmget", "semget", "msgget", "mq_open") and a:
            mode = text(a[-1])
            m = re.search(r"\b0([0-7]{3,4})\b", mode)
            if c.name == "umask":
                if mode in ("0", "00", "000", "0000"):
                    r.hit("C-FIL-04", c.line, f, "umask(0)")
            elif m and c.name in ("open", "creat") and int(m[1], 8) == 0o666:
                pass            # the usual value for a new file; the process mask takes rights away
            elif m and int(m[1], 8) & 0o002 and not int(m[1], 8) & 0o1000 or "S_IWOTH" in mode or "S_IRWXO" in mode:
                r.hit("C-FIL-04", c.line, f, mode[:30])
        if c.name == "open" and len(a) == 2 and "O_CREAT" in text(a[1]):
            r.hit("C-FIL-06", c.line, f)
        if c.name == "chroot" and not any(d.name == "chdir" and d.pos > c.pos and d.args and string_of(d.args[0]) == "/" for d in f.calls):
            r.hit("C-FIL-07", c.line, f)


def privileges(r, u, f, project, words):
    first_user = next((c for c in f.calls if c.name in ("setuid", "seteuid", "setreuid", "setresuid")), None)
    for c in f.calls:
        if c.name in ("setuid", "setgid", "seteuid", "setegid", "setreuid", "setregid", "setresuid", "setresgid", "initgroups", "setgroups", "cap_set_proc") and c.alone:
            r.hit("C-PRV-01", c.line, f, c.name)
        if c.name in ("setgid", "setegid", "setregid", "setresgid", "setgroups", "initgroups") and first_user and c.pos > first_user.pos and text(first_user.args[0]) != "0":
            r.hit("C-PRV-02", c.line, f, f"user changed on line {first_user.line}")
        if c.name in ("getlogin", "cuserid", "getlogin_r"):
            r.hit("C-PRV-05", c.line, f)
        if c.name in ("dlopen", "LoadLibrary", "LoadLibraryA", "LoadLibraryW", "LoadLibraryEx") and c.args:
            s = string_of(c.args[0])
            if literal(c.args[0]) and not re.match(r"^(/|[A-Za-z]:\\\\)", s) or not literal(c.args[0]) and text(c.args[0]) not in ("NULL", "0"):
                r.hit("C-PRV-04", c.line, f, s[:50] or f"name in {text(c.args[0])[:40]}")
        for a in c.args:
            why = project.why(f, a)
            if why and why.startswith("getenv") and c.name in ("system", "popen", "dlopen", "execl", "execv", "execvp", "execlp", "fopen", "open", "strcpy", "strcat", "sprintf", "malloc", "alloca", "chdir", "putenv"):
                r.hit("C-PRV-03", c.line, f, f"{c.name} uses an environment variable", ids(a))
                break


def cryptography(r, u, f, project, words):
    t = f.t
    crypto_file = bool(re.search(r"(^|/)(md5|sha1|des|arc4|rc4|md4|md2)[\w.-]*$", u.path))
    for c in f.calls:
        a = c.args
        if c.name in ("rand", "random", "rand_r", "drand48", "lrand48", "mrand48", "erand48"):
            x, y = f.statement(c.pos)
            left = text(t[x:c.pos])
            near = " ".join(z.text for z in t[max(0, x - 40):y] if z.kind == "id" and z.text not in ("key_t",))
            if RANDOM_NAME.search(left) or RANDOM_NAME.search(f.name) or re.search(r"\b\w*(password|secret|token|nonce|salt|session_?id|challenge)\w*\b", near, re.I):
                r.hit("C-CRY-01", c.line, f, c.name)
        if c.name in WEAK and not crypto_file and f.name not in WEAK:
            r.hit("C-CRY-02", c.line, f, c.name)
        if c.name in ("CryptCreateHash", "CryptDeriveKey", "CryptGenKey", "BCryptOpenAlgorithmProvider"):
            old = [x.text for y in a for x in y if re.fullmatch(r"CALG_(MD2|MD4|MD5|SHA|SHA1|DES|3DES|3DES_112|RC2|RC4|RC5)|BCRYPT_(MD2|MD4|MD5|SHA1|DES|RC2|RC4)_ALGORITHM", x.text)]
            if old:
                r.hit("C-CRY-02", c.line, f, old[0])
        if c.name in ("memcmp", "strcmp", "strncmp", "bcmp") and len(a) > 1 and not (literal(a[0]) or literal(a[1])):
            names = [ids(x)[-1] if ids(x) else re.sub(r".*(?:->|\.)", "", text(x)) for x in a[:2]]
            full = [re.sub(r"[\[(].*", "", re.sub(r".*(?:->|\.)", "", text(x))) for x in a[:2]]
            crypto = u.has(r"hmac|sha256|sha1|md5|\baes|gcm|cipher", re.I) and c.name == "memcmp"
            hits = [n for n in names + full if (COMPARE_NAME.search(n or "") or crypto and COMPARE_MAYBE.search(n or "")) and not re.search(r"mac_?addr|hwaddr|ethaddr|eth_?mac", n, re.I)]
            if hits and not re.search(r"mac_?addr|ether|hwaddr", text([x for y in a for x in y]), re.I):
                r.hit("C-CRY-03", c.line, f, hits[0], hits[:1])
        if c.name in ("memset", "bzero") and a:
            name = ids(a[0])[:1]
            v = f.vars.get(name[0]) if name else None
            if v and (SECRET.search(v.name) or re.search(r"key|secret|pass|pin", v.name, re.I)) and not any(x.text == v.name for x in t[c.end:]) and (v.array or not v.param):
                r.hit("C-CRY-04", c.line, f, "", [v.name])
        if c.name in CRYPTO_CHECKED and c.alone and not c.void_cast:
            r.hit("C-CRY-06", c.line, f, c.name)
        if c.name in ("RSA_generate_key", "RSA_generate_key_ex", "EVP_PKEY_CTX_set_rsa_keygen_bits", "DSA_generate_parameters_ex", "DH_generate_parameters_ex", "mbedtls_rsa_gen_key"):
            sizes = [int(x.text) for y in a for x in y if x.kind == "num" and x.text.isdigit() and 256 <= int(x.text) <= 65536 and int(x.text) != 65537]
            if sizes and min(sizes) < 2048:
                r.hit("C-CRY-07", c.line, f, f"{min(sizes)} bits")


def key_material(r, v, func=None):
    if v.array and re.search(r"(^|_)(aes_?key|key|iv|nonce|secret|hmac_?key|psk|priv(ate)?_?key|master)(_|\d*$)", v.name, re.I) and re.search(r"char|uint8|u8|BYTE|byte", v.type) and v.init and not re.search(r"pub", v.name, re.I):
        values = [x.text for x in v.init if x.kind == "num"]
        if len(values) >= 8 and len(set(values)) > 2 or any(x.kind == "str" and len(x.text) > 12 for x in v.init) and not re.search(r"name|label|path|file", v.name, re.I):
            r.hit("C-CRY-05", v.line, func, v.name, [v.name])


def file_level(r, u, words):
    for v in u.globals.values():
        key_material(r, v)
        secret_value(r, v.name, v.init, v.line, None)
    for name, (line, args, value) in u.macros.items():
        m = re.fullmatch(r'\(?"([^"]*)"\)?', value)
        if args is None and m and SECRET.search(name) and len(m[1]) > 2 and not PLACEHOLDER.match(m[1]):
            r.hit("C-SEC-01", line, None, name, [name])
        config = re.search(r"(?i)config[^/]*$", u.path)
        if config and name in ("configCHECK_FOR_STACK_OVERFLOW", "CONFIG_FREERTOS_CHECK_STACKOVERFLOW") and value.strip("() ") == "0":
            r.hit("C-EMB-06", line, None, name)
        if config and name == "configASSERT" and not value:
            r.hit("C-EMB-06", line, None, "configASSERT does nothing")
        for scheme in re.findall(r'"(http|ftp|telnet|mqtt|ldap|tftp|coap)://(?!localhost|127\.|\[::1\]|www\.w3\.org|schemas\.|example|xml)[^"]*"', value):
            r.hit("C-NET-01", line, None, scheme)
    if words & {"SSL_CTX_new", "SSL_connect", "wolfSSL_connect"} and words & {"SSL_connect", "wolfSSL_connect", "BIO_do_connect"} and not words & {"SSL_set1_host", "X509_check_host", "X509_VERIFY_PARAM_set1_host", "wolfSSL_check_domain_name", "SSL_dane_enable", "X509_VERIFY_PARAM_set1_ip_asc"}:
        line = next(x.line for x in u.tokens if x.text in ("SSL_connect", "wolfSSL_connect", "BIO_do_connect"))
        r.hit("C-TLS-05", line, next((f for f in u.functions if f.line <= line <= f.end_line), None))
    line = next((c.line for f in u.functions for c in f.calls if c.name in RECEIVE), None)
    if line and not WAITS.search(u.source):
        r.hit("C-NET-04", line, next((f for f in u.functions if f.line <= line <= f.end_line), None))
    writes = [c for f in u.functions for c in f.calls if re.match(r"^(HAL_FLASH_Program|HAL_FLASHEx_Erase|FLASH_Program\w*|flash_write|flash_area_write|esp_ota_write|esp_partition_write|spi_flash_write|nvmc_write\w*|IAP_\w*write\w*|flash_program\w*)$", c.name, re.I)]
    if writes and u.has(r"firmware|\bota\b|bootload|update|upgrade|image", re.I) and not u.has(r"verify|signature|ed25519|ecdsa|rsa_|hmac|secure_boot|mbedtls_pk|sha256", re.I):
        c = writes[0]
        r.hit("C-EMB-05", c.line, next(f for f in u.functions if c in f.calls), c.name)


def tls(r, u, f, project, words):
    for c in f.calls:
        a = [text(x) for x in c.args]
        if c.name in ("SSL_CTX_set_verify", "SSL_set_verify", "wolfSSL_CTX_set_verify", "wolfSSL_set_verify", "CyaSSL_CTX_set_verify") and len(a) > 1 and a[1] in ("SSL_VERIFY_NONE", "0", "WOLFSSL_VERIFY_NONE"):
            server = bool(words & {"SSL_accept", "TLS_server_method", "wolfSSL_accept"}) and not words & {"SSL_connect", "wolfSSL_connect"}
            if not server:
                r.hit("C-TLS-01", c.line, f)
        if c.name in ("SSL_CTX_set_verify", "SSL_set_verify", "SSL_CTX_set_cert_verify_callback", "wolfSSL_CTX_set_verify", "mbedtls_ssl_conf_verify") and len(c.args) > 1:
            for name in ids(c.args[-1])[-1:] + ids(c.args[1])[-1:]:
                g = project.look(name, u)
                if g and text(g.t).replace(" ", "") in ("return1;", "returnSSL_TRUE;", "(void)ok;(void)ctx;return1;", "*flags=0;return0;", "return0;") and (c.name != "mbedtls_ssl_conf_verify" or "flags" in text(g.t)):
                    r.hit("C-TLS-07", g.line, g, f"set on line {c.line}", end_line=g.end_line)
        if c.name == "curl_easy_setopt" and len(a) > 2:
            v = a[2].rstrip("Ll")
            if a[1] in ("CURLOPT_SSL_VERIFYPEER", "CURLOPT_PROXY_SSL_VERIFYPEER") and v in ("0", "false", "FALSE"):
                r.hit("C-TLS-02", c.line, f)
            if a[1] in ("CURLOPT_SSL_VERIFYHOST", "CURLOPT_PROXY_SSL_VERIFYHOST") and v in ("0", "1", "false", "true"):
                r.hit("C-TLS-03", c.line, f, a[2])
            if a[1] == "CURLOPT_SSLVERSION" and re.search(r"SSLv[23]|TLSv1$|TLSv1_[01]$", a[2]):
                r.hit("C-TLS-04", c.line, f, a[2])
        if c.name in OLD_TLS:
            r.hit("C-TLS-04", c.line, f, c.name)
        if c.name in ("SSL_CTX_set_min_proto_version", "SSL_set_min_proto_version") and len(a) > 1 and a[1] in ("0", "SSL3_VERSION", "TLS1_VERSION", "TLS1_1_VERSION") or \
                c.name in ("mbedtls_ssl_conf_min_version", "mbedtls_ssl_conf_min_tls_version") and re.search(r"MINOR_VERSION_[012]\b", " ".join(a)):
            r.hit("C-TLS-04", c.line, f, a[1])
        if c.name == "mbedtls_ssl_conf_authmode" and len(a) > 1 and a[1] in ("MBEDTLS_SSL_VERIFY_NONE", "MBEDTLS_SSL_VERIFY_OPTIONAL") and "MBEDTLS_SSL_IS_SERVER" not in words:
            r.hit("C-TLS-06", c.line, f, a[1])


def secret_value(r, name, tokens, line, func):
    if tokens and literal(tokens) and SECRET.search(name):
        value = string_of(tokens)
        if len(value) > 2 and not PLACEHOLDER.match(value) and not re.search(r"\s\w+\s", value) and not re.search(r"prompt|label|field|name|file|path|hint|header|url", name, re.I) and "%" not in value:
            r.hit("C-SEC-01", line, func, name, [name])


def secrets(r, u, f, project, words):
    for v in f.vars.values():
        if not v.param:
            key_material(r, v, f)
            secret_value(r, v.name, v.init, v.line, f)
    for i, x in enumerate(f.t[:-1]):
        if x.text == "=" and x.kind == "op" and i and f.t[i - 1].kind == "id" and f.t[i + 1].kind == "str" and f.t[i - 1].text not in f.vars:
            secret_value(r, f.t[i - 1].text, [f.t[i + 1]], x.line, f)
    for c in f.calls:
        if c.name in ("strcmp", "strncmp", "strcasecmp", "memcmp") and len(c.args) > 1:
            for one, two in ((c.args[0], c.args[1]), (c.args[1], c.args[0])):
                name = re.sub(r".*(?:->|\.)", "", re.sub(r"\[.*", "", text(one)))
                if (literal(two) or len(two) == 1 and u.macros.get(two[0].text, (0, 0, ""))[2].startswith('"')) and re.search(r"pass(word|wd)?$|passwd|secret|token|\bpin\b|pin_?code|passcode|(^|_)pw$|auth_?key", name, re.I) and (len(string_of(two)) > 2 or not literal(two)):
                    r.hit("C-SEC-02", c.line, f, name, [name])


def network(r, u, f, project, words):
    t = f.t
    for x in t:
        if x.kind == "str":
            m = re.search(r'"(http|ftp|telnet|mqtt|ldap|tftp|coap)://(?!localhost|127\.|\[::1\]|www\.w3\.org|schemas\.|example|xml)', x.text)
            if m:
                r.hit("C-NET-01", x.line, f, m[1])
        if x.text == "INADDR_ANY" and "bind" in words and "IP_ADD_MEMBERSHIP" not in words:
            r.hit("C-NET-02", x.line, f)
    for c in f.calls:
        a = c.args
        if c.name in ("inet_addr", "inet_aton", "inet_pton") and any(string_of(x) == "0.0.0.0" for x in a) and "bind" in words:
            r.hit("C-NET-02", c.line, f)
        if c.name in ("gethostbyname", "gethostbyaddr", "inet_addr", "inet_ntoa", "gethostbyname2") and f.name != c.name:
            r.hit("C-NET-05", c.line, f, c.name)
        if c.name in ("recv", "read", "SSL_read", "recvfrom", "lwip_recv", "fread", "HAL_UART_Receive") and len(a) > 2:
            got = f.assigned(c)
            k = 1 if c.name != "fread" else 0
            buf = ids(a[k])[:1]
            if c.name in ("read", "fread") and not re.search(r"sock|fd|serial|uart|conn|port|dev|client|peer", text(a[0 if c.name == "read" else 3] if len(a) > 3 or c.name == "read" else []), re.I):
                continue
            used = next((j for j in range(c.end, len(t)) if buf and t[j].text == buf[0]), None)
            inside = any(x <= c.pos < y for _, x, y, _ in f.conds)
            if used is not None and (c.alone and not c.void_cast or got and not f.tested(got, c.end + 1, used) and not inside):
                r.hit("C-NET-03", c.line, f, f"{c.name} result is {'ignored' if c.alone else 'not looked at first'}; {buf[0]} is used on line {t[used].line}", buf)


def threads(r, u, f, project, words):
    t = f.t
    is_isr, is_signal = f.name in project.interrupts, f.name in project.signals
    if is_signal:
        for c in f.calls:
            if c.name not in SIGNAL_SAFE and not c.name.isupper() and not project.look(c.name, u) and c.name not in ("sizeof",):
                r.hit("C-CON-01", c.line, f, c.name)
    if is_signal or is_isr:
        for i, x in enumerate(t):
            if x.kind == "id" and x.text in u.globals and x.text not in f.vars and not (i and t[i - 1].text in (".", "->")):
                changed = i + 1 < len(t) and t[i + 1].text in ("=", "++", "--", "+=", "-=", "|=", "&=") or i and t[i - 1].text in ("++", "--") or i + 1 < len(t) and t[i + 1].text == "[" and i + 1 in f.match and t[min(f.match[i + 1] + 1, len(t) - 1)].text == "="
                v = u.globals[x.text]
                if not changed or "const" in v.type:
                    continue
                if is_signal and not ("sig_atomic_t" in v.type and "volatile" in v.type) and "atomic" not in v.type:
                    r.hit("C-CON-02", v.line, None, f"changed in {f.name}, line {x.line}", [v.name])
                if is_isr and "volatile" not in v.type and "atomic" not in v.type.lower() and any(x.text in {y.text for y in g.t} for g in u.functions if g is not f and g.name not in project.interrupts):
                    r.hit("C-CON-05", v.line, None, f"changed in {f.name}, line {x.line}", [v.name])
    if is_isr:
        for c in f.calls:
            if RTOS_TASK_ONLY.match(c.name):
                r.hit("C-CON-07", c.line, f, c.name)
            elif c.name in DELAYS:
                r.hit("C-EMB-07", c.line, f, c.name)
            elif c.name in BLOCKS:
                r.hit("C-CON-06", c.line, f, c.name)
    if "pthread_create" in words or project.threaded:
        for c in f.calls:
            if c.name in SHARED_STATE:
                r.hit("C-CON-04", c.line, f, c.name)
    if "pthread_create" in words:
        for i, x in enumerate(t):
            if x.kind == "id" and x.text in u.globals and x.text not in f.vars and re.search(r"\bvolatile\b", u.globals[x.text].type) and i + 1 < len(t) and (t[i + 1].text in ("++", "--", "+=", "-=") or i and t[i - 1].text in ("++", "--")):
                held = any(c.name in ("pthread_mutex_lock", "pthread_spin_lock", "mtx_lock") and c.pos < i for c in f.calls)
                if not held:
                    r.hit("C-CON-08", x.line, f, "", [x.text])
    for c in f.calls:
        if c.alone and not c.void_cast and c.name in ("pthread_create", "pthread_mutex_init", "thrd_create", "mtx_init", "pthread_mutex_trylock", "xTaskCreate", "sem_wait", "pthread_cond_timedwait"):
            r.hit("C-CON-09", c.line, f, c.name)
    locks = {"pthread_mutex_lock": "pthread_mutex_unlock", "mtx_lock": "mtx_unlock", "mutex_lock": "mutex_unlock", "spin_lock": "spin_unlock", "EnterCriticalSection": "LeaveCriticalSection", "taskENTER_CRITICAL": "taskEXIT_CRITICAL",
             "pthread_rwlock_wrlock": "pthread_rwlock_unlock", "pthread_rwlock_rdlock": "pthread_rwlock_unlock", "spin_lock_irqsave": "spin_unlock_irqrestore", "__disable_irq": "__enable_irq", "LOCK_TCPIP_CORE": "UNLOCK_TCPIP_CORE"}
    for c in f.calls:
        if c.name in locks:
            ends = [d for d in f.calls if d.name == locks[c.name] and d.pos > c.pos and (not c.args or not d.args or text(d.args[0]) == text(c.args[0]))]
            if not ends:
                continue
            for i in range(c.end, ends[-1].pos):
                if t[i].text == "return" and t[i].kind == "id":
                    released = any(d.pos < i and (d.pos > max([a for a, b in f.match.items() if t[a].text == "{" and a < i < b] or [0]) or top(f, d.pos)) for d in ends)
                    x = next(((a, b) for _, a, b, w in f.conds if a <= c.pos < b), None)
                    if x and body(f, x[1])[0] <= i <= body(f, x[1])[1]:
                        continue            # the lock itself failed
                    if not released:
                        r.hit("C-CON-03", t[i].line, f, f"{c.name} on line {c.line}")
                        break


def top(f, pos):
    """At the outer level of the function, so it always runs."""
    return not any(f.t[a].text == "{" and a < pos < b for a, b in f.match.items())


def hardware(r, u, f, project, words):
    t = f.t
    for i, x in enumerate(t):
        if x.text == "*" and i + 3 < len(t) and t[i + 1].text == "(" and i + 1 in f.match:
            k = f.match[i + 1]
            inner = text(t[i + 2:k])
            if inner.endswith("*") and "volatile" not in inner and k + 1 < len(t) and t[k + 1].kind == "num" and re.match(r"0[xX][0-9a-fA-F]{6,}", t[k + 1].text):
                r.hit("C-EMB-01", x.line, f, t[k + 1].text)
    for k, a, b, w in f.conds:
        if w == "while" and b + 1 < len(t):
            i, j = body(f, b)
            empty = t[b + 1].text == ";" or t[b + 1].text == "{" and all(x.text in ("__NOP", "nop", "asm", "__asm", "(", ")", ";", "volatile", "__asm__") or x.kind == "str" for x in t[i + 1:j])
            s = text(t[a:b])
            closes = next((x for x, y in f.match.items() if y == k - 1 and t[x].text == "{"), None) if k and t[k - 1].text == "}" else None
            if closes is not None and closes and t[closes - 1].text == "do":
                continue
            if empty and re.search(r"->|(?<!&)&(?!&)|READ_BIT|_FLAG|\bREG|SR\b|BUSY|READY", s) and not re.search(r"--|\+\+|timeout|tick|retry|count|<", s, re.I) and not re.search(r"\w+\(.*(recv|read|wait)", s) and s not in ("1", "true"):
                r.hit("C-EMB-02", t[k].line, f, s[:60])
    for c in f.calls:
        if re.match(r"^(wdt_disable|WDT_Disable|esp_task_wdt_delete|esp_task_wdt_deinit|rtc_wdt_disable|disableCore0WDT|disableLoopWDT|wdog_disable|WDOG_Disable|watchdog_disable|__HAL_FREEZE_WWDG_DBGMCU|SYSCTL_DisableWatchdog|WatchdogReset?Disable)$", c.name, re.I):
            r.hit("C-EMB-03", c.line, f, c.name)
        if c.name in ("HAL_FLASHEx_OBProgram", "FLASH_OB_RDPConfig", "FLASH_ReadOutProtection", "FLASH_OB_RDP_LevelConfig") and re.search(r"RDP_LEVEL_0|OB_RDP_Level_0|DISABLE", text([x for y in c.args for x in y])):
            r.hit("C-EMB-04", c.line, f, c.name)
    for i, x in enumerate(t[:-2]):
        if x.text in ("WDTCTL",) and "WDTHOLD" in [y.text for y in t[i:i + 8]]:
            r.hit("C-EMB-03", x.line, f, "WDTHOLD")
        if x.text in ("RDPLevel",) and t[i + 1].text == "=" and t[i + 2].text in ("OB_RDP_LEVEL_0", "OB_RDP_LEVEL0"):
            r.hit("C-EMB-04", x.line, f, t[i + 2].text)
        if x.text == "UICR" and "APPROTECT" in [y.text for y in t[i:i + 4]] and re.search(r"Disabled|0xFFFFFFFF", text(t[i:i + 14])):
            r.hit("C-EMB-04", x.line, f, "APPROTECT")


def kernel(r, u, f, project, words):
    copies = {}
    for c in f.calls:
        if c.name in ("copy_from_user", "copy_to_user", "__copy_from_user", "__copy_to_user", "get_user", "put_user") and c.alone and not c.void_cast:
            r.hit("C-KRN-01", c.line, f, c.name)
        if c.name in ("copy_from_user", "__copy_from_user", "get_user") and len(c.args) > 1:
            src = text(c.args[1])
            src = re.sub(r"^\([^)]*\)", "", src)
            if src in copies and copies[src] != c.line:
                r.hit("C-KRN-02", c.line, f, f"first read on line {copies[src]}", ids(c.args[1]))
            copies.setdefault(src, c.line)
        if c.name == "copy_to_user" and len(c.args) > 1:
            name = text(c.args[1]).lstrip("&")
            v = f.vars.get(name)
            if v and not v.ptr and not v.array and re.search(r"\b(struct|union)\b|_t$", v.type) and not v.init and not any(d.name in ("memset", "memzero_explicit") and d.pos < c.pos and name in ids(d.args[0]) for d in f.calls if d.args):
                r.hit("C-KRN-04", c.line, f, "", [name])
    if (re.search(r"ioctl", f.name) and any(p.type and "file" in p.type for p in f.params)) and not any(c.name in ("capable", "ns_capable", "security_file_ioctl", "file_ns_capable") for c in f.calls) and any(w == "switch" for *_, w in f.conds):
        r.hit("C-KRN-03", f.line, f)


def foreign(r, u, f, project, words):
    jni = f.name.startswith("Java_") or any(x.text == "JNIEXPORT" for x in f.head)
    python = any(re.search(r"\bPyObject\b", p.type) for p in f.params)
    exported = any(x.text in ("__declspec", "EMSCRIPTEN_KEEPALIVE", "DLL_EXPORT", "EXPORT", "API_EXPORT") for x in f.head)
    t = f.t
    for c in f.calls:
        if jni and c.name in ("GetStringUTFChars", "GetByteArrayElements", "GetIntArrayElements", "GetPrimitiveArrayCritical", "FindClass", "GetMethodID", "NewGlobalRef") or python and c.name in ("PyList_GetItem", "PyDict_GetItemString", "PyObject_CallObject", "PyObject_GetAttrString", "PyUnicode_AsUTF8", "PyBytes_AsString", "PyList_New", "Py_BuildValue", "PyObject_Call"):
            got = f.assigned(c)
            if got:
                use = next((j for j in range(c.end + 1, len(t)) if t[j].text == got), None)
                check = f.tested(got, c.end + 1)
                if use is not None and (check is None or check > use):
                    r.hit("C-FFI-02", c.line, f, c.name, [got])
    if jni:
        for get, rel in (("GetStringUTFChars", "ReleaseStringUTFChars"), ("GetByteArrayElements", "ReleaseByteArrayElements"), ("GetIntArrayElements", "ReleaseIntArrayElements"), ("GetPrimitiveArrayCritical", "ReleasePrimitiveArrayCritical")):
            for i, x in enumerate(t):
                if x.text == get and not any(y.text == rel for y in t):
                    r.hit("C-FFI-03", x.line, f, f"no {rel}")
    if python:
        for c in f.calls:
            if c.name.startswith("PyArg_Parse") and not u.has(r"PY_SSIZE_T_CLEAN") and any(x.kind == "str" and "#" in x.text for a in c.args for x in a):
                r.hit("C-FFI-01", c.line, f, "PY_SSIZE_T_CLEAN is not defined, so the length has the wrong size")
            if c.name.startswith("PyArg_Parse") and c.alone:
                r.hit("C-FFI-01", c.line, f, "the result of the argument check is ignored")
    if exported or jni:
        for p in f.params:
            if p.ptr and not re.search(r"JNIEnv|jobject|jclass", p.type):
                length = next((q for q in f.params if not q.ptr and re.search(r"len|size|count|^n$", q.name, re.I)), None)
                use = next((i for i, x in enumerate(t) if x.text == p.name), None)
                if use is not None and f.tested(p.name, 0) is None and (length is None or not f.limited(length.name, len(t), upper=False)):
                    r.hit("C-FFI-01", f.line, f, f"{p.name} is not checked", [p.name])
                    break


def disclosure(r, u, f, project, words):
    for c in f.calls:
        if c.name in ("printf", "fprintf", "syslog", "printk", "puts", "ESP_LOGI", "ESP_LOGD", "ESP_LOGE", "ESP_LOGW", "fputs", "perror", "warnx", "LOG", "log_info", "log_debug", "LWIP_DEBUGF", "pr_info", "pr_debug"):
            for a in c.args[0 if c.name in ("puts", "fputs") else 1:]:
                last = re.sub(r"\[.*", "", re.sub(r".*(?:->|\.)", "", text(a)))
                if a and not literal(a) and SECRET.search(last) and not re.search(r"len|size|count|strlen|sizeof", text(a), re.I) and "?" not in text(a):
                    r.hit("C-DIS-02", c.line, f, last, [last])
    for k, a, b, w in f.conds:
        part = f.t[a:b]
        clock = [c for c in f.calls if c.name in ("time", "rand", "GetLocalTime", "gettimeofday", "localtime")]
        if w == "if" and clock and re.search(r"(?:time|clock|now|rand\(\)|TIME)\w*(?:\(\w*\))?(==|>|>=)(\w*DATE\w*|\w*TIME_CHECK\w*|[1-9]\d{4,}\w*)|setDate", text(part), re.I):
            r.hit("C-DIS-04", f.t[k].line, f, text(part)[:60])
        if w == "if" and any(x.kind == "id" and re.fullmatch(r"(?i)(backdoor\w*|bypass_?(auth|login|check)\w*|skip_?(auth|login|verify|check)\w*|(debug|test|factory|maint\w*)_?(login|auth|unlock|user|access)\w*)", x.text) for x in part):
            r.hit("C-DIS-03", f.t[k].line, f, text(part)[:60])
