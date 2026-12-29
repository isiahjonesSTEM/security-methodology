"""Checks on security: cryptography, TLS, XML, secrets, web, logins and rights, frameworks, network, reflection, native code, stored objects and logging."""
import re

from japi import QUIET
from checks_flow import GUARDS
from checks_run import MAPPING, REQUEST, in_finally, named, supers
from jlook import annos, body_text, calls, class_text, const, inside, is_null, is_test, kind, link, news, nodes, short, taint, text_of, ups
from jmodel import dotted, show

SECRET = re.compile(r"(?i)(pass(word|wd|phrase|code)?|pwd|passwort|secret|api_?key|private_?key|access_?key|encryption_?key|credential|auth_?token|token|kennwort|contrase\w*|pin_?code|community)s?\b|_?(pass|pwd|secret|token)$|^(pin|psk)$")
NO_SECRET = re.compile(r"(?i)(field|label|text|prompt|title|msg|message|name|column|param|header|prop(erty)?|file|path|url|regex|pattern|policy|length|min|max|count|hash|encoder|type|id|hint|error|expired?|reset|changed?|visible|required|key_name|attr\w*|config|setting|panel|dialog|button|view|separator|delim\w*|kind)s?$|^(tokeniz|bypass|compass|passive|passed|passenger|passthr|token(Type|Count|Index|Id|List|s$))")
PLACEHOLDER = re.compile(r"(?i)^(|[#$%{<@:].*|\s+|\*+|x+|\.+|-+|\?|null|none|changeme|change_me|todo|example|your.*|<.*>|\$\{.*\}|#\{.*\}|%.*%|\{.*\}|password|passwd|pwd|secret|token|user|pass|pin|key|username|test|enter .*|invalid.*|wrong.*|missing.*|[\w.]*(password|secret|token)[\w.]*\s*[:=]?)$")
KEYLIKE = re.compile(r"AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----|gh[pousr]_[A-Za-z0-9]{36}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|sk_live_[0-9a-zA-Z]{24}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.")
LOG = re.compile(r"(?i)^(log|logger|_log|s?_?logger|LOG(GER)?|slf4jLogger)$|[lL]og(ger)?$")
LEVELS = {"debug", "info", "warn", "error", "trace", "fatal", "log", "fine", "finer", "finest", "config", "warning", "severe", "d", "i", "w", "e", "v", "wtf", "infof", "errorf", "debugf"}
WEAK_CIPHER = re.compile(r"(?i)^(DES(ede)?|3DES|TripleDES|RC2|RC4|ARCFOUR|Blowfish|IDEA|SEED|Skipjack|ARC4|PBEWithMD5\w*|PBEWithSHA1?And(DES\w*|RC[24]\w*|40\w*)|NullCipher)(/|$)")
WEAK_HASH = re.compile(r"(?i)^(MD2|MD4|MD5|SHA-?1|SHA|RIPEMD128|HmacMD5|MD5with\w+|MD2with\w+|SHA1with\w+|NONEwith\w+)$")
USE_SECRET = re.compile(r"(?i)token|passw|pwd|session|secret|nonce|salt|\biv\b|initvector|otp|\bpin\b|api_?key|csrf|captcha|remember|credential|cookie|encrypt|cipher|licen[cs]e|challenge|activation|voucher|reset|uuid|\bkey\b|login|auth")
GUARD_ANNO = {"PreAuthorize", "PostAuthorize", "Secured", "RolesAllowed", "DenyAll", "Authenticated", "RequiresPermissions", "RequiresRoles", "RequiresAuthentication", "RequiresUser", "ServletSecurity", "Authorized", "RequireRole"}
CHANGES = re.compile(r"(?i)^(delete|remove|update|save|insert|create|write|set|start|stop|open|close|reset|enable|disable|activate|shutdown|reboot|restart|drop|execute|send|publish|merge|persist|put|store|add|command|control|override|force|approve|transfer)")


def run(r, u, project):
    link(u)
    for c in u.all_types:
        klass(r, u, c, project)
        for m in c.methods:
            head(r, u, c, m, project)
            if m.body is not None:
                for part in (crypto, tls, xml, secrets, web, rights, network, low, stored, logs, files, data):
                    part(r, u, c, m, project)
    comments(r, u)


def hit(r, rule, node, m, note="", names=(), once=None):
    r.hit("JAVA-" + rule, node if isinstance(node, int) else getattr(node, "at", None) or node.line, m, note, names, once=once)


def words(e, m, c, project, depth=0):
    """The fixed texts an expression can stand for: a literal, a constant, a local set once, or a setting with its value in the project."""
    if e is None or depth > 4:
        return []
    v = const(e)
    if isinstance(v, str):
        return [v]
    if e.k == "Call" and e.name in ("getProperty", "getString", "getOrDefault") and e.args:
        k = const(e.args[0])
        got = project.props.get(k) if isinstance(k, str) else None
        return got or (words(e.args[1], m, c, project, depth + 1) if len(e.args) > 1 else [])
    if e.k == "Name" and m is not None and m.body is not None:
        out = [w for x in given(e, m) for w in words(x, m, c, project, depth + 1)]
        if not out:
            f = c.field(e.name)
            if f is not None and f.init is not None:
                out = words(f.init, None, c, project, depth + 1)
        return out
    if e.k == "Cond":
        return words(e.then, m, c, project, depth + 1) + words(e.other, m, c, project, depth + 1)
    if e.k == "Binary" and e.op == "+":
        a, b = words(e.left, m, c, project, depth + 1), words(e.right, m, c, project, depth + 1)
        return [a[0] + b[0]] if a and b else a
    return []


def given(e, m):
    """What a local variable is given in the code that can run: a list of expressions."""
    out = [x.init for l in nodes(m, "Local") for x in l.vars if x.name == e.name and x.init is not None] + [a.right for a in nodes(m, "Assign") if dotted(a.left) == e.name and a.op == "="]
    ran = [x for x in out if hasattr(x, "v")]
    return [x for x in (ran or out) if not is_null(x)]


def origin(e, m, c, depth=0):
    """The expression a variable was given, when there is only one."""
    if e is None or depth > 4:
        return e
    if e.k == "Cast":
        return origin(e.e, m, c, depth + 1)
    if e.k == "Name" and m is not None and m.body is not None:
        got = given(e, m)
        if len(got) > 1:
            near = [x for x in got if x.line <= e.line]
            got = near[-1:] if near and not (isinstance(near[-1].k, str) and near[-1].k == "Lit") else []
        if got:
            return origin(got[0], m, c, depth + 1)
        if any(x.name == e.name for l in nodes(m, "Local") for x in l.vars) or any(p.name == e.name for p in m.params):
            return e
    if e.k in ("Name", "Field") and (dotted(e) or "").count(".") < 2:
        f = c.field((dotted(e) or "").split(".")[-1])
        if f is not None and f.init is not None:
            return origin(f.init, None, c, depth + 1)
    return e


def fixed_bytes(e, m, c, src):
    """Why these bytes are always the same, or None."""
    name = dotted(e) if e.k in ("Name", "Field") else None
    if name and re.search(rf"next(Bytes|Int)?\s*\(\s*{re.escape(name)}\b|(engineNextBytes|fill\w*|random\w*|read\w*|arraycopy|get)\s*\([^;]*\b{re.escape(name)}\b", src):
        return None
    if isinstance(const(e), str):
        return "a text in the code"
    x = origin(e, m, c)
    if x is None:
        return None
    if x.k in ("NewArray", "ArrayInit"):
        items = getattr(x, "items", None) or getattr(getattr(x, "init", None), "items", None)
        if items:
            return "written in the code" if all(const(i) is not None or i.k in ("Cast", "Unary", "Lit") for i in items) else None
        if name and re.search(rf"\b{re.escape(name)}\s*\[[^\]]*\]\s*=", src):
            return None
        return "all zero"
    if x.k == "Call" and x.name in ("getBytes", "decode", "parseHexBinary", "decodeHex", "decodeBase64", "toCharArray", "copyOf"):
        t = x.target if x.name in ("getBytes", "toCharArray") else x.args[0] if x.args else None
        if t is not None and isinstance(const(t), str) and not hasattr(t, "v"):
            return "a text in the code"
        if t is not None and x.name in ("copyOf", "decode") and t.k in ("Name", "Field", "Call"):
            return fixed_bytes(t, m, c, src) if t.k != "Call" or t.name in ("getBytes",) else None
    if x.k == "Lit":
        return "a text in the code"
    return None


def crypto(r, u, c, m, project):
    src = body_text(m)
    for e in calls(m, "getInstance"):
        k = short(e) or show(e.target).split(".")[-1]
        if k not in ("Cipher", "KeyGenerator", "SecretKeyFactory", "KeyPairGenerator", "MessageDigest", "Mac", "Signature", "KeyFactory", "SecureRandom", "KeyAgreement"):
            continue
        for alg in words(e.args[0], m, c, project)[:3] if e.args else ():
            alg = alg.strip()
            if k in ("Cipher", "KeyGenerator", "SecretKeyFactory") and WEAK_CIPHER.match(alg):
                hit(r, "CRY-01", e, m, alg)
            elif k in ("MessageDigest", "Mac", "Signature") and WEAK_HASH.match(alg):
                hit(r, "CRY-02", e, m, alg)
            if k == "Cipher":
                parts = alg.upper().split("/")
                if parts[0] in ("AES", "ARIA", "CAMELLIA", "SM4", "TWOFISH", "SERPENT", "DES", "DESEDE", "BLOWFISH") and (len(parts) == 1 or parts[1] == "ECB"):
                    hit(r, "CRY-05", e, m, alg)
                elif len(parts) > 1 and re.match(r"CBC|CTR|CFB|OFB", parts[1]) and not re.search(r"\bMac\b|Hmac|HMAC|encryptThenMac", class_text(c)):
                    hit(r, "CRY-07", e, m, alg)
                if parts[0] == "RSA" and (len(parts) < 3 or "OAEP" not in parts[2]):
                    hit(r, "CRY-13", e, m, alg)
        if len(e.args) == 2 and isinstance(const(e.args[1]), str) and const(e.args[1]) not in ("AndroidKeyStore",):
            hit(r, "CRY-17", e, m, f"provider {const(e.args[1])}")
    for e in calls(m, "insertProviderAt"):
        hit(r, "CRY-17", e, m, show(e))
    for e in calls(m, "md5", "sha1", "md5Hex", "sha1Hex", "sha", "shaHex", "md5DigestAsHex", "getMd5Digest", "getSha1Digest", "md2Hex"):
        if short(e) in ("DigestUtils", "Hashing") or show(e.target) in ("DigestUtils", "Hashing"):
            hit(r, "CRY-02", e, m, e.name)
    for e in news(m, "NullCipher", "DESKeySpec", "DESedeKeySpec"):
        hit(r, "CRY-01", e, m, show(e))
    # predictable random
    for e in nodes(m, "New", "Call"):
        what = None
        if e.k == "New" and e.type.short == "Random" and e.up is not None and not (e.up.k == "Call" and e.up.target is e):
            name = named(e, m)
            what = "java.util.Random"
        elif e.k == "Call" and e.name == "random" and show(e.target) in ("Math", "java.lang.Math", "StrictMath"):
            what = "Math.random"
        elif e.k == "Call" and e.name.startswith(("next", "ints", "random", "current")) and short(e) in ("Random", "ThreadLocalRandom", "RandomUtils", "RandomStringUtils", "SplittableRandom"):
            what = "java.util.Random" if short(e) == "Random" else short(e)
        if what and e.k == "Call":
            around = re.sub(r"(?i)SecureRandom", "", src) + " " + c.name
            if USE_SECRET.search(re.sub(r"\"[^\"]{40,}\"", "", around)):
                hit(r, "CRY-03", e, m, what, once=(m.scope, what))
    for e in calls(m, "setSeed"):
        t = short(e)
        if t == "SecureRandom" and e.args:
            a = e.args[0]
            why = "a time" if re.search(r"currentTimeMillis|nanoTime|getTime|Date\(", show(origin(a, m, c), 200)) else "written in the code" if const(a) is not None or fixed_bytes(a, m, c, src) else None
            if why:
                hit(r, "CRY-11", e, m, f"seed is {why}", [dotted(a) or ""])
    for e in news(m, "SecureRandom"):
        if e.args and (fixed_bytes(e.args[0], m, c, src) or re.search(r"currentTimeMillis|nanoTime", show(origin(e.args[0], m, c), 200))):
            hit(r, "CRY-11", e, m, show(e))
    # keys, start values, salts
    for e in news(m, "SecretKeySpec", "IvParameterSpec", "GCMParameterSpec", "PBEKeySpec", "PBEParameterSpec", "KerberosKey", "DESKeySpec", "RSAKeyGenParameterSpec", "ECGenParameterSpec"):
        k, a = e.type.short, e.args
        if k in ("SecretKeySpec", "DESKeySpec") and a:
            why = fixed_bytes(a[0], m, c, src) or (isinstance(const(a[0]), str) and "a text in the code") or tied(a[0], m, c)
            if why:
                hit(r, "CRY-04", e, m, f"key is {why}", [dotted(a[0]) or ""])
            for alg in words(a[-1], m, c, project)[:1] if len(a) > 1 else ():
                if WEAK_CIPHER.match(alg):
                    hit(r, "CRY-01", e, m, alg)
        elif k == "IvParameterSpec" and a or k == "GCMParameterSpec" and len(a) > 1:
            why = fixed_bytes(a[0] if k[0] == "I" else a[1], m, c, src)
            x = origin(a[0] if k[0] == "I" else a[1], m, c)
            if why:
                hit(r, "CRY-06", e, m, f"it is {why}", [dotted(a[0]) or ""])
            elif x is not None and x.k == "Field" or x is not None and x.k == "Name" and c.field(x.name) is not None and "final" in c.field(x.name).mods and "static" in c.field(x.name).mods:
                hit(r, "CRY-06", e, m, f"{show(x)} is the same for each message", [dotted(x) or ""])
        elif k in ("PBEKeySpec", "PBEParameterSpec"):
            n = const(a[2]) if k == "PBEKeySpec" and len(a) > 2 else const(a[1]) if k != "PBEKeySpec" and len(a) > 1 else None
            if isinstance(n, int) and n < 100000:
                hit(r, "CRY-09", e, m, f"{n} rounds")
            elif k == "PBEKeySpec" and len(a) == 1:
                hit(r, "CRY-09", e, m, "no salt and no rounds")
            s = a[1] if k == "PBEKeySpec" and len(a) > 1 else a[0] if k != "PBEKeySpec" and a else None
            why = fixed_bytes(s, m, c, src) if s is not None else None
            if why:
                hit(r, "CRY-10", e, m, f"salt is {why}", [dotted(s) or ""])
            if k == "PBEKeySpec" and "clearPassword" not in src and re.search(r"get(Password)\(|char\s*\[\]\s*\w*(pass|pwd)", src):
                hit(r, "CRY-14", e, m, "clearPassword() is missing")
        elif k == "RSAKeyGenParameterSpec" and a and isinstance(const(a[0]), int) and const(a[0]) < 2048:
            hit(r, "CRY-08", e, m, f"RSA {const(a[0])}")
        elif k == "ECGenParameterSpec" and a and re.search(r"1(12|28|60|63|92)", str(const(a[0]) or "")):
            hit(r, "CRY-08", e, m, str(const(a[0])))
    for e in calls(m, "init", "initialize"):
        t, n = short(e), const(e.args[0]) if e.args else None
        x = origin(e.target, m, c) if e.target is not None else None
        alg = (words(x.args[0], m, c, project)[:1] or [""])[0].upper() if x is not None and x.k == "Call" and x.name == "getInstance" and x.args else ""
        if isinstance(n, int) and t in ("KeyPairGenerator", "KeyGenerator"):
            if t == "KeyPairGenerator" and (n < 2048 and not alg.startswith(("EC", "ED", "X")) or n < 224) or t == "KeyGenerator" and n < 112:
                hit(r, "CRY-08", e, m, f"{alg or 'key'} with {n} bits")
    for e in calls(m, "gensalt"):
        if e.args and isinstance(const(e.args[0]), int) and const(e.args[0]) < 10:
            hit(r, "CRY-09", e, m, f"2^{const(e.args[0])} rounds")
    for e in calls(m, "digest", "md5Hex", "sha1Hex", "sha256Hex", "sha512Hex", "sha256", "sha512", "hashString", "md5DigestAsHex", "update"):
        t = " ".join(show(a, 120) for a in e.args)
        k = short(e) or show(e.target)
        if e.args and k.split(".")[-1] in ("MessageDigest", "DigestUtils", "Hashing", "HashFunction") and re.search(r"(?i)pass(word|wd|phrase)?\b|pwd|passw|credential|\bpin\b", t):
            hit(r, "CRY-09", e, m, show(e), [dotted(e.args[0]) or ""])
        if e.name == "update" and k == "MessageDigest" and e.args:
            x = show(origin(e.args[0], m, c), 200) + t
            low = re.search(r"\b(\w+)\.next(Int|Long|Bytes|Double)", x)
            if low and any(v.name == low[1] and v.type.short == "Random" for l in nodes(m, "Local") for v in l.vars) or re.search(r"Math\.random|currentTimeMillis", x) or re.search(r"(?i)salt", t) and fixed_bytes(e.args[0], m, c, src):
                hit(r, "CRY-10", e, m, show(e), [dotted(e.args[0]) or ""])
        if e.name == "digest" and k == "MessageDigest" and not e.args and e.target is not None:
            name = dotted(e.target)
            if name and any(v.name == name for l in nodes(m, "Local") for v in l.vars) and not re.search(rf"\b{re.escape(name)}\s*\.\s*update\s*\(|[(,]\s*{re.escape(name)}\s*[,)]", src):
                hit(r, "CRY-15", e, m, "hash of nothing: update() is missing", [name])
    for e in calls(m, "generateKey", "doFinal", "sign", "verify", "generateKeyPair", "genKeyPair"):
        name = dotted(e.target) if e.target is not None else None
        k = short(e)
        if name and k in ("KeyGenerator", "KeyPairGenerator", "Mac", "Signature", "Cipher") and any(v.name == name and v.init is not None and v.init.k == "Call" and v.init.name == "getInstance" for l in nodes(m, "Local") for v in l.vars):
            if not re.search(rf"\b{re.escape(name)}\s*\.\s*(init\w*)\s*\(|[(,]\s*{re.escape(name)}\s*[,)]", src):
                hit(r, "CRY-15", e, m, f"{name}.init() is missing", [name])
            elif k == "Signature" and not re.search(rf"\b{re.escape(name)}\s*\.\s*update\s*\(", src):
                hit(r, "CRY-15", e, m, f"{name}.update() is missing", [name])
    for e in calls(m, "copyOf", "copyOfRange"):
        if e.args and re.search(r"(?i)password|passwd|pwd", show(e.args[0])) and re.search(r"SecretKeySpec|Cipher", src):
            hit(r, "CRY-09", e, m, "password used as key without a key function")
    # passwords as text
    for e in news(m, "String"):
        if e.args and not re.search(r"(?i)encrypted|hashed|encoded", show(e.args[0], 150)) and re.search(r"get(Password)\(|readPassword\(|(?i:password|passwd|pwd)", show(e.args[0], 150)) and kind(e.args[0]) == "char[]":
            hit(r, "CRY-14", e, m, show(e), [dotted(e.args[0]) or ""])
    for l in nodes(m, "Local"):
        for v in l.vars:
            if re.search(r"(?i)^(pass(word|wd|phrase)?|pwd)\w*$", v.name) and (v.type.short in ("StringBuffer", "StringBuilder") or v.type.name == "char" and v.type.dims or v.type.name == "byte" and v.type.dims) and not re.search(rf"fill\s*\(\s*{v.name}\b|\b{v.name}\s*\.\s*(delete|setLength|replace|clear)\s*\(|\b{v.name}\s*\[\s*\w+\s*\]\s*=|return\s+{v.name}\b", src):
                hit(r, "CRY-14", v.line, m, f"{v.name} is not cleared", [v.name])
    # own cipher
    if re.search(r"(?i)crypt|cipher|scrambl|obfusc|encode|decode|protect", m.name):
        for e in nodes(m, "Binary", "Assign"):
            if e.op in ("^", "^=") and inside(e, "For", "While", "ForEach", "Do") is not None and not re.search(r"(?i)crc|checksum|sbox|S_BOX|gf|mix", m.name + src):
                hit(r, "CRY-16", e, m, show(e) if e.k == "Binary" else "XOR", once=(m.scope, "xor"))
        if re.search(r"(?i)encrypt|protect", m.name) and not re.search(r"Cipher|Mac\b|Seal|KeyStore|encrypt\w*\s*\(", re.sub(rf"\b{m.name}\b", "", src)):
            for e in calls(m, "encodeToString", "encode", "encodeBase64String", "encodeBase64", "printBase64Binary", "reverse"):
                hit(r, "CRY-16", e, m, "encoding is not encryption")
                break


def tied(e, m, c):
    """Is this key made from a constant of this class or a value fixed on the way?"""
    x = origin(e, m, c)
    if x is not None and x.k == "Call" and x.name in ("getBytes", "digest", "copyOf") and (x.target is not None or x.args):
        t = x.target if x.name == "getBytes" else x.args[0] if x.args else None
        if t is not None and isinstance(const(t), str) and not taint(t):
            return "a text in the code"
    return None


def tls(r, u, c, m, project):
    for e in calls(m, "getInstance"):
        if short(e) in ("SSLContext",) and e.args:
            for p in words(e.args[0], m, c, project)[:2]:
                if p in ("SSL", "SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
                    hit(r, "TLS-03", e, m, p)
    for n in nodes(m, "Lit"):
        if n.type == "String" and re.fullmatch(r"SSLv2(Hello)?|SSLv3|TLSv1(\.1)?|(SSL|TLS)_\w*(_NULL_|_anon_|_RC4_|_DES_|_3DES_|EXPORT|_MD5)\w*", n.value) and not (inside(n, "Call") is not None and inside(n, "Call").name in ("getInstance", "equals", "contains", "startsWith", "remove")):
            hit(r, "TLS-03", n, m, n.value)
    for e in calls(m, "setRevocationEnabled"):
        if e.args and const(e.args[0]) is False:
            hit(r, "TLS-04", e, m, show(e))
    for n in nodes(m, "Name", "Field"):
        t = n.name
        if t in ("ALLOW_ALL_HOSTNAME_VERIFIER",) or n.k == "Name" and t in ("NoopHostnameVerifier", "AllowAllHostnameVerifier"):
            hit(r, "TLS-02", n, m, t)
        elif t in ("InsecureTrustManagerFactory", "TrustAllStrategy", "TrustSelfSignedStrategy", "AcceptAllTrustManager"):
            hit(r, "TLS-01", n, m, t)
    for e in news(m, "AllowAllHostnameVerifier", "TrustSelfSignedStrategy", "TrustAllStrategy", "NullHostNameVerifier"):
        hit(r, "TLS-02" if "ost" in e.type.short else "TLS-01", e, m, e.type.short)
    for e in calls(m, "setHostnameVerifier", "setDefaultHostnameVerifier", "hostnameVerifier", "setSSLHostnameVerifier", "loadTrustMaterial"):
        for a in e.args:
            if a.k == "Lambda" and (const(a.body) is True or a.body.k == "Block" and len(a.body.stmts) == 1 and a.body.stmts[0].k == "Return" and const(a.body.stmts[0].value) is True):
                hit(r, "TLS-01" if e.name == "loadTrustMaterial" else "TLS-02", a, m, "every answer is yes")
    for e in calls(m, "createSocket"):
        if short(e) == "SSLSocketFactory" and not re.search(r"setEndpointIdentificationAlgorithm|HostnameVerifier|getPeerPrincipal|getPeerCertificates|DefaultHostnameVerifier", u.source):
            hit(r, "TLS-02", e, m, "an SSLSocket does not check the name by itself")
    for t in nodes(m, "Try"):
        for k in t.catches:
            if {x.short for x in k.types} & {"SSLHandshakeException", "SSLPeerUnverifiedException", "SSLException", "CertificateException", "CertificateExpiredException", "CertPathValidatorException", "SSLProtocolException"} and not any(n.k in ("Throw", "Return") for n in k.body.walk()):
                if (m.name.startswith("check") and "TrustManager" in " ".join(supers(project, u, c))) or any(n.k == "Call" and re.search(r"(?i)connect|open|send|execute|socket|http|retry", n.name) for n in k.body.walk()):
                    hit(r, "TLS-06", k, m, "/".join(x.short for x in k.types), [k.name])
    if m.name == "onReceivedSslError" and any(e.name == "proceed" for e in calls(m)):
        hit(r, "TLS-06", next(e for e in calls(m, "proceed")), m, "handler.proceed()")
    # clear text addresses
    for n in nodes(m, "Lit"):
        clear_address(r, u, m, n)


NAMESPACE = re.compile(r"(?i)w3\.org|xml\.apache|apache\.org/(xml|xslt)|schemas?\.|java\.sun\.com|xmlns|purl\.|ns\.adobe|/ns/|/xsd|/dtd|/schema|namespace|javax?\.xml|jakarta\.ee|opcfoundation\.org/UA|\.xsd$|\.dtd$|hibernate\.org/dtd|springframework\.org/schema|tempuri|example\.(com|org)/(ns|schema)")
LOCAL = re.compile(r"(?i)^\w+://(localhost|127\.|\[?::1|0\.0\.0\.0|\$\{|\"|%s|$)")


def clear_address(r, u, m, n):
    if n.type != "String" or not re.match(r"(?i)(http|ftp|ldap|ws|smtp|telnet|jdbc:mysql|amqp|redis|imap|pop3|mms|stomp|jms)://[\w\[%$.]", n.value) or NAMESPACE.search(n.value) or LOCAL.match(n.value):
        return
    for up in ups(n):
        if up.k == "Binary":
            continue
        ok = up.k == "New" and re.search(r"^(URL|URI|Http\w+|Socket|InetSocketAddress|MqttClient|MqttAsyncClient|\w*Client|\w*Request|\w*Endpoint\w*)$", up.type.short) or up.k == "Call" and re.search(r"(?i)^(create|url|uri|connect\w*|get|post|put|delete|open\w*|lookup|set\w*(url|uri|address|endpoint|broker|server|host)\w*|put|of|target|load\w*|getForObject|exchange|baseUrl|fromUriString|newBuilder|println?|write|append|redirect)$", up.name) or up.k in ("Local", "Assign", "Return")
        if up.k == "Local":
            ok = any(re.search(r"(?i)url|uri|address|endpoint|server|host|broker|link|site|service|base", v.name) for v in up.vars)
        elif up.k == "Assign":
            ok = re.search(r"(?i)url|uri|address|endpoint|server|host|broker|link|site|service|base", dotted(up.left) or "")
        elif up.k == "Call" and up.name in ("println", "print", "write", "append"):
            ok = re.search(r"(?i)action\s*=|src\s*=", n.value)
        if ok:
            hit(r, "TLS-05", n, m, n.value.split("?")[0][:60])
        return


PARSERS = {"DocumentBuilderFactory": r"newDocumentBuilder", "SAXParserFactory": r"newSAXParser", "XMLInputFactory": r"createXML(Stream|Event)Reader|createFilteredReader", "TransformerFactory": r"newTransformer|newTemplates", "SchemaFactory": r"newSchema", "SAXTransformerFactory": r"newTransformer"}
SAFE_XML = re.compile(r"disallow-doctype-decl|external-general-entities|ACCESS_EXTERNAL_(DTD|SCHEMA|STYLESHEET)|SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES|supportDTD|isSupportingExternalEntities|setEntityResolver|setXMLResolver|load-external-dtd|XXE|createSecure|SecureXml|setExpandEntityReferences\(\s*false")


def xml(r, u, c, m, project):
    src = body_text(m)
    for e in calls(m, "newInstance", "newFactory", "newDefaultInstance", "createXMLReader", "getXMLReader"):
        k = short(e) or show(e.target).split(".")[-1]
        if k in PARSERS or k == "XMLReaderFactory":
            near = src if re.search(PARSERS.get(k, "parse"), src) else u.source
            if not SAFE_XML.search(near):
                only = re.search(r"FEATURE_SECURE_PROCESSING\s*,\s*true", near)
                if k == "TransformerFactory" and not re.search(r"StreamSource|SAXSource|InputStream|\.newTransformer\s*\(\s*\w", src):
                    continue                        # it only writes
                hit(r, "XML-01", e, m, k + (" with secure processing only; outside entities are still read" if only and k != "TransformerFactory" else ""), [named(e, m) or ""])
                if not only and k in ("DocumentBuilderFactory", "SAXParserFactory", "XMLInputFactory", "XMLReaderFactory") and re.search(r"entityExpansionLimit|FEATURE_SECURE_PROCESSING\s*,\s*false", src):
                    hit(r, "XML-02", e, m, "the limit is switched off")
    for e in news(m, "SAXBuilder", "SAXReader", "Digester", "XmlMapper", "XOMBuilder", "SAXSource"):
        if e.type.short in ("SAXBuilder", "SAXReader", "Digester") and not SAFE_XML.search(u.source):
            hit(r, "XML-01", e, m, e.type.short)
    for e in calls(m, "setFeature", "setProperty", "setAttribute"):
        t = " ".join(show(a, 100) for a in e.args)
        if re.search(r"FEATURE_SECURE_PROCESSING|jdk\.xml\.\w*[lL]imit|entityExpansionLimit", t) and re.search(r"false|\"0\"|, 0\b|\"-1\"", t) and "ACCESS" not in t:
            hit(r, "XML-02", e, m, show(e))
        if re.search(r"external-(general|parameter)-entities|SUPPORTING_EXTERNAL_ENTITIES|SUPPORT_DTD|supportDTD", t) and re.search(r"\btrue\b", t):
            hit(r, "XML-01", e, m, show(e))
        if "secureValidation" in t and "false" in t.lower():
            hit(r, "XML-06", e, m, show(e))
    if news(m, "DOMValidateContext") and "secureValidation" not in u.source:
        hit(r, "XML-06", news(m, "DOMValidateContext")[0], m, "secureValidation is not set; before Java 17 it is off")
    for e in calls(m, "validate"):
        if short(e) == "XMLSignature" and re.search(r"getElementsByTagName", src) and not re.search(r"getReferences|setIdAttribute|getSignedInfo", src):
            hit(r, "XML-06", e, m, "nobody checks which element the signature covers")
    for e in nodes(m, "Binary"):
        if e.op == "+" and not (e.up is not None and e.up.k == "Binary" and e.up.op == "+"):
            parts = [x for x in e.walk() if x.k == "Lit" and x.type == "String"]
            if any(re.search(r"<\??\w[\w:.-]*(\s[^<>]*)?/?>?|</\w", x.value) for x in parts) and not any(re.search(r"(?i)<(html|b|br|p|div|td|tr|table|li|form|input|h\d|span|a|img|body|script|pre|option|title)\b", x.value) for x in parts):
                v = getattr(e, "v", None)
                if v is not None and v.taint - QUIET and not v.clean & {"html", "xml", "num", "checked"}:
                    hit(r, "XML-04", e, m, show(e), [dotted(x) for x in e.walk() if x.k == "Name" and taint(x)][:2])


def secret_name(name):
    last = (name or "").split(".")[-1]
    flat = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", last)
    return bool(last) and bool(SECRET.search(flat) or SECRET.search(last)) and not NO_SECRET.search(last)


def real_secret(v):
    return isinstance(v, str) and len(v) >= 2 and not PLACEHOLDER.match(v.strip()) and not re.search(r"\s\w+\s", v) and not re.fullmatch(r"[a-z]+(\.[a-zA-Z]+){1,}", v)


def text_const(e):
    if e is None:
        return None
    v = const(e)
    if v is None and e.k == "Call" and e.name in ("toCharArray", "getBytes", "valueOf") and (e.target is not None or e.args):
        v = const(e.target if e.name != "valueOf" else e.args[0])
    return v


def secrets(r, u, c, m, project):
    src = body_text(m)
    for s in nodes(m, "Local", "Assign"):
        for name, x, line in [(v.name, v.init, v.line) for v in s.vars] if s.k == "Local" else [(dotted(s.left), s.right, s.line)]:
            v = text_const(x) if x is not None and (x.k == "Lit" or x.k == "Call") else None
            if secret_name(name) and real_secret(v) and not (x.k == "Lit" and s.k == "Assign" and s.op != "="):
                hit(r, "SEC-01", line, m, f"{name}", [name])
    for e in nodes(m, "Call", "New"):
        k = e.type.short if e.k == "New" else e.name
        a = e.args
        spot = None
        if e.k == "Call" and k == "getConnection" and short(e) in ("DriverManager", "DataSource") and len(a) >= 2:
            spot = a[-1]
        elif k in ("PasswordAuthentication", "UsernamePasswordCredentials", "UsernamePasswordAuthenticationToken", "UsernameToken", "UsernameProvider", "KerberosKey", "NTCredentials", "PasswordCredentials", "UserInfo") and len(a) >= 2:
            spot = a[1]
        elif e.k == "Call" and re.match(r"(?i)^set\w*(password|passwd|pwd|secret|passphrase|apikey|token|community)$|^(password|secretKey)$", k) and len(a) == 1:
            spot = a[0]
        elif e.k == "Call" and k in ("put", "setProperty", "addHeader", "header", "setHeader", "setRequestProperty", "setAttribute", "set") and len(a) == 2 and isinstance(const(a[0]), str) and (secret_name(const(a[0])) or const(a[0]).lower() in ("authorization", "java.naming.security.credentials")) or len(a) == 2 and e.k == "Call" and k == "put" and show(a[0]).endswith("SECURITY_CREDENTIALS"):
            spot = a[1]
        elif e.k == "Call" and k in ("login", "signin", "authenticate", "connect") and len(a) >= 2 and re.search(r"(?i)ftp|ssh|session|client|jmx|mqtt|station|gateway|subject", short(e) + show(e.target)):
            spot = a[1] if k != "connect" else a[-1]
        elif e.k == "Call" and k in ("load", "store", "getKey", "setKeyEntry") and short(e) == "KeyStore" and len(a) >= 2:
            spot = a[1] if k != "setKeyEntry" else a[2] if len(a) > 2 else None
        if spot is not None:
            v = text_const(spot)
            if isinstance(v, str) and len(v) >= 1 and not PLACEHOLDER.match(v) or isinstance(v, str) and v.lower() in ("password", "test", "changeme", "secret"):
                hit(r, "SEC-01", e, m, show(e.target if e.k == "Call" and e.target is not None else e).split("(")[0] + "." + k if e.k == "Call" else k, [dotted(spot) or ""])
    for n in nodes(m, "Lit"):
        if n.type == "String" and (KEYLIKE.search(n.value) or re.search(r"(?i)(password|pwd)=[^;&\s${}%<]{2,}|://[^/\s:@]+:[^/\s:@${}%]{2,}@", n.value) and not re.search(r"(?i)(password|pwd)=(\*+|\?|x+|null|%s|\"|'|\+)", n.value)) and n.up is not None:
            hit(r, "SEC-01", n, m, "in a text")
    # kept or sent without protection
    for e in calls(m, "getProperty", "getString"):
        name = const(e.args[0]) if e.args else None
        if isinstance(name, str) and SECRET.search(name.split(".")[-1]) and short(e) == "Properties":
            var = named(e, m)
            if var and not re.search(r"(?i)decrypt|decode|cipher|vault|unprotect|unseal", src) and re.search(rf"getConnection\s*\([^;]*\b{re.escape(var.split('.')[-1])}\b|[(,]\s*{re.escape(var.split('.')[-1])}\s*[,)]", src):
                hit(r, "SEC-02", e, m, f"{name} is kept in clear in a settings file", [var])
    for e in calls(m, "setProperty", "put", "write", "println", "print", "writeUTF", "append", "writeString"):
        k = short(e)
        last = e.args[-1] if e.args else None
        if last is None:
            continue
        nm = [dotted(n) or "" for n in last.walk() if n.k in ("Name", "Field")] + [n.name[3:] for n in last.walk() if n.k == "Call" and n.name.startswith("get")]
        pw = next((n for n in nm if secret_name(n)), None)
        if pw is None or re.search(r"(?i)encrypt|hash|digest|mask|crypt|cipher", show(last, 200)):
            continue
        if k in ("FileWriter", "FileOutputStream", "BufferedWriter", "PrintWriter", "RandomAccessFile", "DataOutputStream", "Files", "PrintStream", "Preferences") and re.search(r"File(Writer|OutputStream|s\.)|Path|Preferences", src) and not re.search(r"getWriter|Socket", src) and show(e.target) not in ("System.out", "System.err"):
            hit(r, "SEC-02", e, m, f"{pw} is written to a file", [pw])
        elif k == "Properties" and e.name == "setProperty" and re.search(r"\.store\w*\s*\(", src):
            hit(r, "SEC-02", e, m, f"{pw} is stored in a settings file", [pw])
        elif re.search(r"Socket|getOutputStream", src) and k in ("PrintWriter", "BufferedWriter", "DataOutputStream", "OutputStream", "PrintStream") and not re.search(r"SSL|TLS|https|Cipher|getWriter\(\)", src):
            hit(r, "NET-05", e, m, f"{pw} is sent in clear", [pw])
    for e in news(m, "Cookie") + calls(m, "from"):
        if e.k == "Call" and short(e) != "ResponseCookie":
            continue
        t = " ".join(show(a, 200) for a in e.args)
        val = origin(e.args[1], m, c) if len(e.args) > 1 else None
        t2 = t + " " + (show(val, 300) if val is not None else "")
        if re.search(r"(?i)getPassword|passw|secret|\bpwd|credential", t2) and not re.search(r"(?i)encrypt|hash|cipher", t2):
            hit(r, "SEC-03", e, m, "secret in a cookie", [dotted(e.args[1]) or "" if len(e.args) > 1 else ""])
    for e in calls(m, "setMaxAge"):
        n = const(e.args[0]) if e.args else None
        if isinstance(n, int) and n > 60 * 60 * 24 * 180 and short(e) in ("Cookie", ""):
            hit(r, "SEC-03", e, m, f"the cookie stays on the computer for {n // 86400} days", [dotted(e.target) or ""])
    # into the log
    for e in calls(m):
        if not (e.name in LEVELS and (LOG.search(show(e.target).split(".")[-1].split("(")[0]) or short(e) in ("Logger", "Log")) or e.name == "log" and e.target is None or e.name in ("println", "print", "printf") and show(e.target) in ("System.out", "System.err")
                or e.name in ("println", "print") and re.search(r"System\.err", show(origin(e.target, m, c), 200) + src if re.search(r"new OutputStreamWriter\(System\.err", src) and "getWriter" not in show(e.target) else show(origin(e.target, m, c), 200) if e.target is not None else "")):
            continue
        for a in e.args:
            for n in a.walk():
                nm = dotted(n) if n.k in ("Name", "Field") else n.name[3:] if n.k == "Call" and n.name.startswith("get") and not n.args else None
                if nm and (secret_name(nm) or n.k == "Call" and nm == "Id" and short(n) == "HttpSession") and not (n.up is not None and n.up.k == "Call" and n.up.target is n and n.up.name in ("length", "isEmpty", "equals", "size", "hashCode", "getClass", "name", "getKind")) and kind(n) not in ("int", "long", "boolean", "Class") and not re.search(r"(?i)mask|redact|hash|encrypt", show(a, 200)):
                    if n.k in ("Name", "Field") and re.fullmatch(r"[A-Z][A-Z0-9_]+", nm.split(".")[-1]):
                        continue
                    hit(r, "SEC-04", e, m, f"{'the session number' if nm == 'Id' else nm.split('.')[-1]}", [nm if nm != "Id" else ""])
                    break
    for e in calls(m, "setProperty"):
        if show(e.target) == "System" and e.args and isinstance(const(e.args[0]), str) and re.search(r"(?i)password|secret", const(e.args[0])):
            hit(r, "SEC-05", e, m, const(e.args[0]))
    for e in calls(m, "exec") + news(m, "ProcessBuilder"):
        t = " ".join(show(a, 300) for a in e.args)
        names = [dotted(n) for a in e.args for n in a.walk() if n.k in ("Name", "Field") and secret_name(dotted(n))]
        if names:
            hit(r, "SEC-05", e, m, names[0], names[:1])


def in_web(u, c, m, project):
    return bool(REQUEST.match(m.name) and m.params) or any(MAPPING.match(a) for a in annos(m)) or any(p.type.short in ("HttpServletRequest", "ServletRequest", "HttpServletResponse", "HttpExchange", "ServerWebExchange", "RoutingContext") for p in m.params)


WRITERS = {"PrintWriter", "ServletOutputStream", "JspWriter", "HttpServletResponse", "ServletResponse", "Writer", "OutputStream"}


def to_page(e, m, c, src):
    """Does this call write to the answer of a web request?"""
    if e.name not in ("println", "print", "write", "append", "printf", "sendError", "getWriter"):
        return False
    t = show(e.target, 200) if e.target is not None else ""
    if e.name == "sendError":
        return True
    if "getWriter()" in t or "getOutputStream()" in t or short(e) in ("ServletOutputStream", "JspWriter"):
        return True
    x = origin(e.target, m, c) if e.target is not None else None
    return x is not None and re.search(r"(?i)resp\w*\.get(Writer|OutputStream)\(\)|\bres\.get(Writer|OutputStream)", show(x, 200)) is not None


def web(r, u, c, m, project):
    src = body_text(m)
    request = in_web(u, c, m, project)
    for e in news(m, "Cookie"):
        name = named(e, m)
        if name is None and not (e.up is not None and e.up.k == "Call" and e.up.name == "addCookie"):
            continue
        ok = lambda f: name and re.search(rf"\b{re.escape(name)}\s*\.\s*{f}\s*\(\s*(true|Boolean\.TRUE|\w*[sS]ecure\w*)\b", src)
        miss = [w for w, f in (("Secure", "setSecure"), ("HttpOnly", "setHttpOnly")) if not ok(f)]
        if name and re.search(rf"\b{re.escape(name)}\s*\.\s*setMaxAge\s*\(\s*0\s*\)", src):
            continue
        if "Secure" in miss or miss and re.search(r"(?i)sess|token|auth|login|jwt|sid", show(e, 200)):
            hit(r, "WEB-06", e, m, "without " + " and ".join(miss), [name or ""])
    for e in calls(m, "setSecure", "setHttpOnly", "secure", "httpOnly", "withHttpOnlyFalse"):
        if e.name == "withHttpOnlyFalse" or e.args and const(e.args[0]) is False and (short(e) in ("Cookie", "SessionCookieConfig", "ResponseCookieBuilder", "NewCookie") or "ookie" in show(e.target)):
            hit(r, "WEB-06", e, m, show(e))
    # Spring Security and headers
    for e in calls(m, "disable"):
        t = show(e.target, 200) if e.target is not None else ""
        if re.search(r"csrf\(\)$", t):
            hit(r, "WEB-05", e, m, "csrf().disable()")
        elif re.search(r"(headers|frameOptions|xssProtection|contentTypeOptions|httpStrictTransportSecurity|hsts)\(\)$", t):
            hit(r, "WEB-08", e, m, t.split(".")[-1] + ".disable()")
    for e in calls(m, "csrf", "headers", "frameOptions", "sessionFixation"):
        t = show(e, 200) + " ".join(show(a.body if a.k == "Lambda" and a.body.k != "Block" else a, 200) + (a.name if a.k == "Ref" else "") for a in e.args)
        if re.search(r"disable", t) or any(a.k == "Ref" and a.name == "disable" for a in e.args) or any(n.k == "Call" and n.name == "disable" for a in e.args for n in a.walk()):
            hit(r, "WEB-05" if e.name == "csrf" else "WEB-08", e, m, f"{e.name} is disabled")
    for e in calls(m, "none", "migrateSession"):
        if e.name == "none" and "sessionFixation" in show(e.target, 200):
            hit(r, "ACC-03", e, m, "sessionFixation().none()")
    for e in calls(m, "allowedOrigins", "addAllowedOrigin", "setAllowedOrigins", "allowedOriginPatterns", "addAllowedOriginPattern", "setAllowedOriginPatterns"):
        if any(n.k == "Lit" and n.value == "*" for a in e.args for n in a.walk()):
            sock = "WebSocket" in u.source or "Stomp" in u.source
            hit(r, "WEB-17" if sock else "WEB-07", e, m, show(e) + ("; with login data" if re.search(r"allowCredentials\(\s*true|setAllowCredentials\(\s*true", u.source) else ""))
    for e in calls(m, "setHeader", "addHeader", "header"):
        k, v = const(e.args[0]) if e.args else None, e.args[1] if len(e.args) > 1 else None
        if isinstance(k, str) and v is not None:
            if k.lower() == "access-control-allow-origin" and (const(v) == "*" or re.search(r'getHeader\(\s*"?Origin', show(origin(v, m, c), 200), re.I) or taint(v)):
                hit(r, "WEB-07", e, m, "every origin" if const(v) == "*" else "the origin that was sent is allowed")
            elif k.lower() == "x-xss-protection" and const(v) == "0" and False:
                hit(r, "WEB-08", e, m, show(e))
            elif k.lower() == "x-frame-options" and str(const(v)).upper().startswith("ALLOW"):
                hit(r, "WEB-08", e, m, show(e))
            elif k.lower() == "content-security-policy" and re.search(r"unsafe-(inline|eval)|default-src\s+\*", str(const(v))):
                hit(r, "WEB-08", e, m, str(const(v))[:80])
            elif k.lower() == "set-cookie" and not re.search(r"(?i)secure", show(v, 400)):
                hit(r, "WEB-06", e, m, "Set-Cookie without Secure")
    get = m.name == "doGet" or annos(m).keys() & {"GetMapping", "GET"} or "RequestMapping" in annos(m) and "method" not in text_of(u, annos(m)["RequestMapping"].line, annos(m)["RequestMapping"].line + 1)
    if get:
        for e in calls(m, "executeUpdate", "delete", "deleteById", "save", "persist", "merge", "remove", "write", "writeValue", "setValue", "deleteAll", "saveAndFlush", "writeRegister", "writeCoil"):
            k = short(e)
            if e.name == "executeUpdate" or re.search(r"(?i)repo|dao|service|entityManager|em\b|tag|point|client|master", show(e.target)) and k not in ("PrintWriter", "OutputStream", "ServletOutputStream", "Writer"):
                hit(r, "WEB-05", e, m, f"a GET changes something: {show(e)}")
                break
    # work after the answer
    for e in calls(m, "sendRedirect", "sendError"):
        s = e.up
        if s is None or s.k != "Expr":
            continue
        after(r, m, e, s)
    # pages
    for e in calls(m, "println", "print", "write", "append"):
        if not (to_page(e, m, c, src) or request):
            continue
        for n in (x for a in e.args for x in a.walk() if x.k == "Lit" and x.type == "String"):
            t = n.value
            for t1 in re.findall(r"<!--(.*?)(?:-->|$)", t, re.S):
                if re.search(r"(?i)passw|user\s*name|\bdb\b|todo|fixme|internal|debug|server|\d+\.\d+\.\d+\.\d+|secret", t1):
                    hit(r, "LOG-05", n, m, "comment on the page")
            if re.search(r"(?i)<input[^>]*name\s*=\s*.?[\w.]*(passw|pwd|pin\b)[^>]*>?", t):
                if re.search(r"(?i)type\s*=\s*.?text", t):
                    hit(r, "GUI-03", n, m, "password field of type text")
            if re.search(r"(?i)<form[^>]*method\s*=\s*.?get", t) and re.search(r"(?i)type\s*=\s*\\?.?password", src):
                hit(r, "WEB-14", n, m, "form with a password sent by GET")
            if re.search(r"(?i)<form[^>]*action\s*=\s*.?http://", t) and not re.search(r"(?i)http://(localhost|127\.)", t):
                hit(r, "NET-05" if re.search(r"(?i)type\s*=\s*.?password", src) else "TLS-05", n, m, "form sent without encryption")
    for n in nodes(m, "Lit"):
        if n.type == "String" and re.search(r"[?&](?i:password|passwd|pwd|token|secret|api_?key|access_token)=($|[^\"]*$)", n.value) and n.up is not None and n.up.k == "Binary" and not re.search(r"(?i)jdbc:", n.value):
            hit(r, "WEB-14", n, m, "in the address")
    if get and any(re.search(r"(?i)^(password|passwd|pwd|pin)$", str(const(e.args[0]) or "")) for e in calls(m, "getParameter") if e.args) and m.name == "doGet":
        hit(r, "WEB-14", m.line, m, "password taken from a GET")
    # exceptions that leave a request method
    if request and m.params and supers(project, u, c) & {"HttpServlet", "GenericServlet", "AbstractTestCaseServlet"} | {a for a in annos(c) if a == "WebServlet"}:
        for e in calls(m, "getByName", "parseInt", "parseLong", "executeQuery", "executeUpdate", "getConnection", "forName", "parse", "getAllByName"):
            if inside(e, "Try") is None and any(taint(a) for a in e.args) and not re.match(r"Throwable$", " ".join(t.short for t in m.throws)):
                hit(r, "WEB-13", e, m, f"{show(e)} can throw")
                break
    # upload
    for e in calls(m, "getOriginalFilename", "getSubmittedFileName", "getName"):
        k = short(e)
        if (e.name != "getName" or k in ("FileItem",)) and re.search(r"transferTo|new File\(|Files\.(copy|write)|FileOutputStream|\.write\(|resolve\(|Paths?\.(get|of)", src):
            if not re.search(r"(?i)uuid|allowed|whitelist|endsWith\(|contentType|extension|probeContentType", src):
                hit(r, "FIL-04", e, m, show(e), [named(e, m) or ""])


def after(r, m, e, s):
    """Report the first thing that still happens after a redirect or an error answer."""
    x = s
    while x is not None:
        up = x.up
        if up is None:
            return
        if up.k == "Block":
            i = next((i for i, y in enumerate(up.stmts) if y is x), None)
            rest = up.stmts[i + 1:] if i is not None else []
            if rest:
                n = rest[0]
                if n.k in ("Return", "Throw", "Break", "Continue"):
                    return
                work = next((z for y in rest for z in y.walk(into_classes=False) if z.k == "Call" and z.name not in ("close", "flush", "debug", "info", "warn", "error", "log", "trace", "removeAttribute", "invalidate")), None)
                if work is not None:
                    hit(r, "WEB-12", e, m, f"line {work.line} still runs after it")
                return
        elif up.k == "If":
            pass
        elif up.k in ("Try", "Catch", "Case", "Sync"):
            if up.k == "Case" or up.k == "Try" and up.fin is x:
                return
        elif up.k in ("For", "While", "Do", "ForEach", "Lambda"):
            return
        x = up


def rights(r, u, c, m, project):
    src = body_text(m)
    request = in_web(u, c, m, project)
    if request and not is_test(u.path):
        an = annos(m).keys() | annos(c).keys()
        changing = annos(m).keys() & {"PostMapping", "PutMapping", "DeleteMapping", "PatchMapping", "POST", "PUT", "DELETE", "PATCH"} or m.name in ("doPost", "doPut", "doDelete")
        if changing and not an & GUARD_ANNO and not GUARDS.search(src) and not project.guarded and not re.search(r"(?i)login|logout|signin|signup|register|health|public|error|token", m.name + c.name):
            hit(r, "ACC-01", m.line, m, f"{', '.join(sorted(changing)) if not isinstance(changing, bool) else m.name}")
    if any("Remote" == s.short for s in c.supers()) or "WebMethod" in annos(m):
        if CHANGES.match(m.name) and not GUARDS.search(src) and not annos(m).keys() & GUARD_ANNO:
            hit(r, "ACC-01", m.line, m, "remote call")
    # rows by number
    for e in calls(m, "setInt", "setString", "setLong", "setObject", "setParameter"):
        if len(e.args) == 2 and short(e) in ("PreparedStatement", "CallableStatement", "Query", "TypedQuery") and any("web" in t for t in taint(e.args[1])):
            sql = " ".join(n.value for n in nodes(m, "Lit") if n.type == "String" and re.search(r"(?i)\bwhere\b", n.value))
            if re.search(r"(?i)\b(select|update|delete)\b.*\bwhere\s+\w*(id|no|number|nr|key)\s*=\s*[?:]", sql) and not GUARDS.search(src) and not re.search(r"(?i)passw", sql):
                hit(r, "SQL-05", e, m, show(e), [dotted(e.args[1]) or ""])
    for e in nodes(m, "Call"):
        if e.name in ("equals", "equalsIgnoreCase", "contentEquals", "matches", "compareTo") and len(e.args) == 1 and e.target is not None:
            for a, b in ((e.target, e.args[0]), (e.args[0], e.target)):
                v = text_const(a) if a.k in ("Lit", "Name", "Field") else None
                nm = dotted(b) or (b.name[3:] if b.k == "Call" and b.name.startswith("get") and not b.args else str(const(b.args[0])) if b.k == "Call" and b.args and b.name in ("getParameter", "getHeader", "getProperty") else "")
                if isinstance(v, str) and len(v) > 1 and secret_name(nm) and not (b.k in ("Name", "Field") and text_const(b) is not None) and not re.fullmatch(r"(?i)null|none|true|false|yes|no|[a-z]*token", v):
                    hit(r, "ACC-02", e, m, f"{nm.split('.')[-1]} is compared with a text in the code", [nm])
                    break
            else:
                a, b = e.target, e.args[0]
                if e.name in ("equals", "equalsIgnoreCase") and const(a) is None and const(b) is None and re.search(r"(?i)(token|hmac|signature|digest|\bmac\b|otp|passw(or)?d|passwd|hash|checksum|apikey|secret|csrf)\w*(\(\))?$", (dotted(a) or show(a))) and re.search(r"(?i)(token|hmac|signature|digest|mac|otp|passw|hash|apikey|secret|csrf|expected|stored|computed|calculated)", (dotted(b) or show(b))) and kind(a) in ("String", "") and m.name != "equals" and not re.search(r"(?i)md5|sha1|file|confirm|repeat|retype|second|type|kind|\bnew", show(e)):
                    hit(r, "ACC-05", e, m, show(e), [dotted(a) or "", dotted(b) or ""])
        elif e.name == "equals" and m.name != "equals" and len(e.args) == 2 and show(e.target).endswith("Arrays") and re.search(r"(?i)hmac|mac|signature|digest|hash|token|passw|tag\b", show(e.args[0]) + show(e.args[1])):
            hit(r, "ACC-05", e, m, show(e), [dotted(a) or "" for a in e.args])
    # who asks
    for s in nodes(m, "If", "Cond", "Return"):
        x = s.cond if s.k != "Return" else s.value
        if x is None:
            continue
        for n in x.walk():
            if n.k == "Call" and n.name in ("equals", "equalsIgnoreCase", "startsWith", "contains", "endsWith", "matches") and n.args:
                t = " ".join(show(origin(y, m, c), 200) for y in ([n.target] if n.target is not None else []) + list(n.args))
                fixed = any(isinstance(const(y), str) for y in ([n.target] if n.target is not None else []) + list(n.args)) or n.name == "contains"
                if re.search(r"getHostName\(|getCanonicalHostName\(|getRemoteHost\(|getHostString\(", t) and fixed:
                    hit(r, "NET-06", n, m, show(n))
                elif re.search(r"getHostAddress\(|getRemoteAddr\(|getRemoteSocketAddress\(|getRemoteAddress\(", t) and fixed and not re.search(r"127\.0\.0\.1|localhost", t):
                    hit(r, "ACC-06", n, m, show(n))
                elif re.search(r"(?i)getHeader\(\s*\"?(X-Forwarded-For|X-Real-IP|Referer|Host|X-User|X-Role|X-Admin|Origin|User-Agent)", t):
                    hit(r, "ACC-06", n, m, show(n))
    if re.search(r"(?i)^(login|authenticate|signIn|doLogin|checkLogin|logon)", m.name) or m.name == "doPost" and re.search(r"(?i)login", c.name):
        sets = [e for e in calls(m, "setAttribute") if short(e) in ("HttpSession", "") or "ession" in show(e.target)]
        if sets and not re.search(r"changeSessionId|invalidate\s*\(|newSession|SessionAuthenticationStrategy", src) and re.search(r"(?i)passw|credential", src):
            hit(r, "ACC-03", sets[0], m, "no changeSessionId() at login")
        if re.search(r"(?i)passw|\bpin\b|credential", src) and (request or "AuthenticationProvider" in " ".join(supers(project, u, c))) and not re.search(r"(?i)jwt|token|cert", c.name) and not re.search(r"(?i)attempt|lock|throttl|ratelimit|failed(count|login)|tries|backoff|bucket|AuthenticationManager", class_text(c)):
            hit(r, "ACC-08", m.line, m, "nothing counts the tries")
    for e in calls(m, "setMaxInactiveInterval"):
        n = const(e.args[0]) if e.args else None
        if isinstance(n, int) and (n <= 0 or n > 86400):
            hit(r, "ACC-04", e, m, "never" if n <= 0 else f"after {n // 3600} hours")
    # tokens
    for e in calls(m, "parse", "decode", "parseClaimsJwt", "parsePlaintextJwt", "setSkipSignatureVerification", "setSkipAllValidators", "setDisableRequireSignature", "setSkipDefaultAudienceValidation", "none", "parseUnsecuredClaims", "unsecured", "build"):
        t = show(e, 300)
        if e.name.startswith(("setSkip", "setDisable")) or e.name in ("parseClaimsJwt", "parsePlaintextJwt", "parseUnsecuredClaims", "unsecured") or e.name == "decode" and show(e.target) == "JWT" and not re.search(r"\.verify\s*\(|require\s*\(", src) or e.name == "none" and show(e.target) == "Algorithm":
            hit(r, "ACC-07", e, m, t[:80])
        elif e.name == "build" and "JWT.require" in t and not re.search(r"withAudience|withIssuer", t):
            hit(r, "ACC-07", e, m, "issuer and audience are not asked for")
        elif e.name == "parse" and "Jwts.parser" in t:
            hit(r, "ACC-07", e, m, "parse() also takes a token without signature")
    # rules of Spring Security
    rules = [(e, [n.value for a in e.args for n in a.walk() if n.k == "Lit" and n.type == "String"]) for e in calls(m, "antMatchers", "mvcMatchers", "requestMatchers", "regexMatchers", "securityMatcher", "ignoring") ]
    for e, pats in rules:
        up = e.up if e.up is not None and e.up.k == "Call" and e.up.target is e else None
        what = up.name if up is not None else ""
        t = show(e.target, 300) if e.target is not None else ""
        if "ignoring" in t and any(p in ("/**", "/*") or re.search(r"(?i)api|admin", p) for p in pats):
            hit(r, "ACC-09", e, m, f"{', '.join(pats)[:60]} is left out of every check")
        if what in ("permitAll", "anonymous") and any(p in ("/**", "/*", "**") or re.search(r"(?i)admin|/api/\*\*|actuator|manage|h2-console|config|control|command", p) for p in pats):
            hit(r, "FRM-04", up, m, ", ".join(pats)[:80])
        if what and what not in ("permitAll", "anonymous") and e.name in ("antMatchers",) and any(re.search(r"^/[\w/-]*\w$", p) for p in pats):
            bare = next(p for p in pats if re.search(r"^/[\w/-]*\w$", p))
            hit(r, "ACC-09", e, m, f"{bare} does not cover the same path with / at the end or more behind it")
    for e in calls(m, "permitAll", "anonymous"):
        if e.target is not None and e.target.k == "Call" and e.target.name == "anyRequest":
            hit(r, "FRM-04", e, m, "anyRequest()")
    for a in list(rules):
        order_ = [x for x in rules if x[0].name != "ignoring" and "ignoring" not in show(x[0].target, 300)]
        order_.sort(key=lambda x: len(show(x[0], 4000)))
        for i, (e, pats) in enumerate(order_):
            if any(p == "/**" for p in pats) and i < len(order_) - 1 and e.name != "securityMatcher":
                hit(r, "ACC-09", e, m, "/** comes first, so the rules after it never count")
        break
    for e in calls(m, "doPrivileged"):
        hit(r, "ACC-11", e, m, show(e))
    for e in news(m, "AllPermission"):
        hit(r, "ACC-11", e, m, "new AllPermission()")
    if supers(project, u, c) & {"JFrame", "JPanel", "JDialog", "Activity", "AppCompatActivity", "Fragment", "Application", "BorderPane"} or re.search(r"javax\.swing|javafx|android\.widget", u.source):
        for e in calls(m, "setVisible", "setEnabled", "setVisibility", "setDisable"):
            t = show(e.args[0], 200) if e.args else ""
            cond = inside(e, "If")
            t2 = t + (show(cond.cond, 200) if cond is not None else "")
            if re.search(r"(?i)isAdmin|hasRole|role\b|isUserInRole|permission|isOperator|isSupervisor|userLevel|accessLevel", t2):
                hit(r, "ACC-10", e, m, show(e), [dotted(e.target) or ""])


def head(r, u, c, m, project):
    """What the annotations and parameters of a method say."""
    a, ca = annos(m), annos(c)
    an = set(a)
    controller = {"Controller", "RestController"} & set(ca)
    mapped = any(MAPPING.match(x) for x in an) and an - {"Scheduled", "Async", "EventListener"}
    if "private" in m.mods and an & {"Transactional", "PreAuthorize", "Secured", "Async", "Cacheable", "PostAuthorize"}:
        hit(r, "FRM-05", m.line, m, f"@{sorted(an & {'Transactional', 'PreAuthorize', 'Secured', 'Async', 'Cacheable', 'PostAuthorize'})[0]} on a private method")
    elif an & {"Transactional", "PreAuthorize", "Secured", "Async", "Cacheable", "PostAuthorize", "RolesAllowed"} and "Aspect" not in ca:
        for x in c.methods:
            if x is not m and x.body is not None and not annos(x).keys() & an:
                e = next((e for e in calls(x, m.name) if (e.target is None or e.target.k == "This") and len(e.args) == len(m.params)), None)
                if e is not None:
                    hit(r, "FRM-05", e, x, f"@{sorted(an & {'Transactional', 'PreAuthorize', 'Secured', 'Async', 'Cacheable', 'PostAuthorize', 'RolesAllowed'})[0]} of {m.name}() does nothing for a call inside the class")
    t = a.get("Transactional")
    if t is not None and m.throws and "rollbackFor" not in text_of(u, t.line, t.line + 2):
        checked = [x.short for x in m.throws if not x.short.endswith(("RuntimeException", "Error"))]
        if checked and "springframework" in u.source:
            hit(r, "FRM-09", m.line, m, f"{checked[0]} does not undo it")
    if controller or "Path" in ca or mapped:
        for p in m.params:
            pa = annos(p)
            k = project.look(p.type.name, u)
            if k is None:
                continue
            entity = "Entity" in annos(k) or "Document" in annos(k)
            if entity and ("RequestBody" in pa or mapped and annos(m).keys() & {"POST", "PUT", "PATCH"}):
                hit(r, "PAR-03", p.line if hasattr(p, "line") else m.line, m, f"{k.name} is a stored class", [p.name])
            elif entity and ("ModelAttribute" in pa or not pa) and mapped and "InitBinder" not in u.source and not annos(m).keys() & {"GET", "GetMapping"}:
                hit(r, "FRM-02", m.line, m, f"{k.name} is a stored class", [p.name])
            if ("RequestBody" in pa or "ModelAttribute" in pa) and not {"Valid", "Validated"} & set(pa):
                rules = [f.name for f in k.fields if annos(f).keys() & {"NotNull", "Min", "Max", "Size", "Pattern", "Positive", "Range", "NotBlank", "DecimalMin", "DecimalMax", "NotEmpty", "Email"}]
                if rules:
                    hit(r, "FRM-06", m.line, m, f"the rules for {k.name}.{rules[0]} are never checked", [p.name])
        if mapped and m.ret is not None and (controller == {"RestController"} or "ResponseBody" in an or "Path" in ca):
            t = m.ret.args[-1] if m.ret.args else m.ret
            k = project.look(t.name, u)
            if k is not None and "Entity" in annos(k):
                bad = next((f.name for f in k.fields if secret_name(f.name) or re.search(r"(?i)passw|salt|hash|ssn|token", f.name) and "JsonIgnore" not in annos(f)), None)
                hidden = any("JsonIgnore" in annos(f) and f.name == bad for f in k.fields)
                if bad and not hidden:
                    hit(r, "FRM-07", m.line, m, f"{k.name}.{bad} goes out too")
    if "CrossOrigin" in a:
        x = text_of(u, a["CrossOrigin"].line, a["CrossOrigin"].line)
        if not re.search(r"\(", x.split("@CrossOrigin", 1)[-1][:2]) or '"*"' in x:
            hit(r, "WEB-07", a["CrossOrigin"].line, m, "@CrossOrigin for everybody")
    for x in ("Select", "Update", "Insert", "Delete", "Query"):
        t = a.get(x)
        if t is not None:
            text = text_of(u, t.line, max(t.line, m.line - 1))
            v = re.search(r"\$\{(\w+)", text) or x == "Query" and re.search(r"[:?]?#\{\s*#(\w+)\s*\}\s*\"?\s*\+", text)
            if v and x != "Query":
                hit(r, "SQL-03", t.line, m, f"${{{v[1]}}} in @{x}", [v[1]])


def network(r, u, c, m, project):
    src = body_text(m)
    for e in news(m, "ServerSocket", "InetSocketAddress"):
        k = e.type.short
        if k == "ServerSocket" and e.args and len(e.args) < 3:
            hit(r, "NET-01", e, m, show(e), [named(e, m) or ""])
        elif k == "InetSocketAddress" and (len(e.args) == 1 and re.search(r"\.bind\s*\(|HttpServer\.create|HttpsServer\.create", src) or e.args and const(e.args[0]) in ("0.0.0.0", "::")) and not re.search(r"\(\s*0\s*\)$", show(e)):
            hit(r, "NET-01", e, m, show(e))
    for e in calls(m, "createServerSocket"):
        if len(e.args) == 1:
            hit(r, "NET-01", e, m, show(e))
    for e in news(m, "Socket", "DatagramSocket") + calls(m, "openConnection", "accept", "createSocket"):
        k = e.type.short if e.k == "New" else short(e)
        if e.k == "Call" and k not in ("URL", "ServerSocket", "SSLSocketFactory", "SocketFactory", "SSLServerSocket"):
            continue
        near = src + ("" if not (named(e, m) or "").split(".")[-1] or c.field((named(e, m) or "").split(".")[-1]) is None else u.source)
        if e.k == "New" and k == "Socket" and not e.args:
            if not re.search(r"\.connect\s*\([^;]*,\s*[\w.]+\s*\)", near):
                hit(r, "NET-02", e, m, "connect() without a time limit")
            continue
        if not re.search(r"setSoTimeout|setReadTimeout|setConnectTimeout|\.configureBlocking\(\s*false", near) and (k != "DatagramSocket" or ".receive" in near):
            hit(r, "NET-02", e, m, show(e), [named(e, m) or ""])
    for e in calls(m, "readLine"):
        if short(e) in ("BufferedReader", "DataInputStream") and any("network" in t or "web" in t for t in taint(e)):
            hit(r, "NET-03", e, m, show(e), [dotted(e.target) or ""])
    for e in nodes(m, "NewArray"):
        for s in e.sizes:
            if any(n.k == "Call" and n.name in ("readInt", "readUnsignedShort", "readShort", "getInt", "getShort", "readUnsignedByte", "readUnsignedInt", "readIntLE") for n in origin(s, m, c).walk()) and not (getattr(s, "v", None) is not None and s.v.hi and s.v.lo):
                hit(r, "NET-04", e, m, show(e), [dotted(s) or ""])
    for e in calls(m, "readFully", "arraycopy", "copyOfRange", "get", "limit", "position", "readBytes", "readSlice", "skipBytes"):
        k = short(e)
        i = {"readFully": 2, "arraycopy": 4, "copyOfRange": 2, "get": 2, "limit": 0, "position": 0, "readBytes": 0, "readSlice": 0, "skipBytes": 0}[e.name]
        if len(e.args) > i and k in ("DataInputStream", "System", "Arrays", "ByteBuffer", "ByteBuf", "DataInput"):
            s = e.args[i]
            v = getattr(s, "v", None)
            if v is not None and (any("network" in t or "message" in t for t in v.taint) and not v.hi and kind(s) in ("int", "short", "byte") or s.k in ("Index", "Binary") and re.search(r"\[\w+\]", show(s)) and any("network" in t for n in s.walk() for t in taint(n))):
                hit(r, "NET-04", e, m, show(e), [dotted(s) or ""])
    for e in calls(m, "login"):
        if short(e) == "FTPClient" or re.search(r"(?i)ftp(client)?$", show(e.target)) and "FTPS" not in u.source and "SFTP" not in u.source.upper().replace("FTPSCLIENT", ""):
            hit(r, "NET-05", e, m, "FTP login goes out in clear")
    if news(m, "TelnetClient"):
        hit(r, "NET-05", news(m, "TelnetClient")[0], m, "Telnet")
    for e in calls(m, "put", "setProperty"):
        if len(e.args) == 2 and const(e.args[0]) == "mail.smtp.auth" and str(const(e.args[1])).lower() == "true" and not re.search(r"starttls|smtps|ssl\.enable|socketFactory", u.source):
            hit(r, "NET-05", e, m, "mail login without starttls")
    for e in calls(m, "setRequestProperty", "header", "setHeader"):
        if e.args and str(const(e.args[0])).lower() == "authorization" and re.search(r"\"http://(?!localhost|127)", src):
            hit(r, "NET-05", e, m, "login over http")
    # secrets that came in over an open line
    for e in calls(m, "getConnection") + news(m, "KerberosKey", "PasswordAuthentication", "KerberosTicket"):
        for a in e.args[1:]:
            if any("network" in t or "address" in t or "web answer" in t for t in taint(a)) and secret_name(dotted(a) or "") and not re.search(r"Cipher|decrypt|SSL|https:", src):
                hit(r, "NET-05", e, m, f"{dotted(a)} came in without encryption", [dotted(a)])
    # one port twice
    ports = {}
    for e in news(m, "ServerSocket", "InetSocketAddress", "DatagramSocket"):
        p = next((const(a) for a in e.args if isinstance(const(a), int) and const(a) > 0), None)
        if p and not (e.type.short == "InetSocketAddress" and not re.search(r"\.bind\s*\(", src)):
            old = ports.setdefault(p, e)
            between = [x for x in calls(m, "close") if old.line < x.line < e.line and inside(x, "Try") is None or old.line < x.line < e.line and not in_finally(x)]
            if old is not e and not between and (inside(old, "Case", "Catch") is None or inside(old, "Catch") is inside(e, "Catch")):
                hit(r, "NET-07", e, m, f"port {p}, opened at line {old.line} already")
    for e in calls(m, "receive"):
        if short(e) == "DatagramSocket" and e.args and not re.search(r"\.connect\s*\(|getAddress\s*\(|getSocketAddress\s*\(|getHostAddress", src):
            hit(r, "NET-08", e, m, "nobody looks at who sent it", [dotted(e.args[0]) or ""])
    if re.search(r"SerialPort|gnu\.io|jssc|jSerialComm|RXTX|CanSocket", u.source) and not re.search(r"(?i)crc|checksum|lrc|bcc\b|parity\w*check|fcs", u.source):
        for e in calls(m, "readBytes", "read", "getReceivedData", "readString"):
            if "erial" in short(e) + show(e.target) or short(e) == "InputStream":
                hit(r, "NET-09", e, m, show(e), once=(u.path, "serial"))
                break


def low(r, u, c, m, project):
    """Reflection, agents and native code."""
    for e in calls(m, "setAccessible", "trySetAccessible"):
        if not e.args or const(e.args[-1]) is not False:
            hit(r, "RFL-04", e, m, show(e), [dotted(e.target) or ""])
    for e in news(m, "URLClassLoader"):
        texts = [n.value for a in e.args for x in [a, origin(a, m, c)] if x is not None for n in x.walk() if n.k == "Lit" and n.type == "String"]
        if any(re.match(r"(?i)https?:|ftp:|file:/+tmp/|/tmp/", t) for t in texts):
            hit(r, "RFL-03", e, m, next(t for t in texts if re.match(r"(?i)https?:|ftp:|file:/+tmp/|/tmp/", t))[:80])
    if m.name in ("premain", "agentmain") and any(p.type.short == "Instrumentation" for p in m.params):
        hit(r, "RFL-06", m.line, m, m.name)
    for e in calls(m, "attach", "loadAgent", "redefineClasses", "retransformClasses", "addTransformer"):
        if short(e) in ("VirtualMachine", "Instrumentation") or show(e.target) == "VirtualMachine":
            hit(r, "RFL-06", e, m, show(e))
    for e in calls(m):
        g = getattr(e, "goes", None)
        if g is not None and "native" in g.mods:
            bad = [a for a in e.args if taint(a) and not (getattr(a, "v", None) is not None and (a.v.hi and a.v.lo or "checked" in a.v.clean))]
            if bad:
                hit(r, "NAT-01", e, m, show(e), [dotted(bad[0]) or ""])
        k = short(e)
        if e.name == "loadLibrary" and k in ("System", "Runtime") and isinstance(const(e.args[0]) if e.args else None, str):
            hit(r, "NAT-02", e, m, f"{const(e.args[0])} is taken from the first folder of java.library.path that has it")
        if k == "Unsafe" and re.match(r"(get|put|allocate|free|copy|set|compareAndSwap|reallocate|defineClass|park)", e.name):
            hit(r, "NAT-03", e, m, show(e), once=(c.full, "unsafe"))
        elif k == "MemorySegment" and e.name in ("reinterpret", "ofAddress") or k in ("Pointer",) and e.name in ("getByteArray", "write", "setMemory", "createConstant") and "sun.jna" in u.source or k == "Arena" and e.name == "global" or e.name in ("load", "loadLibrary") and k in ("Native",):
            hit(r, "NAT-04", e, m, show(e))


def fields_not_kept(k, project, u):
    """Why objects of this project class cannot be stored, or None."""
    s = supers(project, k.unit, k)
    return None if s & {"Serializable", "Externalizable", "Exception", "Throwable", "RuntimeException", "Enum", "JFrame", "JPanel", "HttpServlet"} or k.kind in ("enum",) else f"{k.name} is not Serializable"


def stored(r, u, c, m, project):
    src = body_text(m)
    for e in calls(m, "enableDefaultTyping", "activateDefaultTyping", "enableDefaultTypingAsProperty", "setAutoTypeSupport", "activateDefaultTypingAsProperty", "enableComplexMapKeySerialization", "configure"):
        t = show(e, 200)
        if e.name.startswith("enableDefault") or e.name.startswith("activate") and re.search(r"LaissezFaire|allowIfBaseType\(\s*Object", src) or e.name == "setAutoTypeSupport" and e.args and const(e.args[0]) is True:
            hit(r, "SER-03", e, m, t[:80])
    for n in nodes(m, "Name", "Field"):
        if n.name == "SupportAutoType":
            hit(r, "SER-03", n, m, "SupportAutoType")
    if m.name == "readObject" and len(m.params) == 1 and m.params[0].type.short == "ObjectInputStream":
        inner = [f for f in c.fields if not f.mods & {"static", "transient"} and (f.type.dims or f.type.short in ("Date", "List", "Map", "Set", "Calendar"))]
        if not any(n.k in ("If", "Throw") for n in m.body.walk()) and not re.search(r"registerValidation|clone\(|new Date|copyOf|requireNonNull|check|valid", src) and inner:
            hit(r, "SER-05", m.line, m, ", ".join(f.name for f in inner[:3]) + " taken over as they come", [f.name for f in inner[:3]])
        elif any(n.k == "Call" and n.name in ("exec", "invoke", "eval", "lookup", "delete", "connect", "openConnection") for n in m.body.walk()):
            hit(r, "SER-05", m.line, m, "it does more than fill the fields")
    for e in calls(m, "setAttribute", "putValue"):
        if len(e.args) == 2 and (short(e) == "HttpSession" or "ession" in show(e.target)):
            v = getattr(e.args[1], "v", None)
            k = project.look(v.t.name, u) if v is not None and v.t is not None and not v.t.dims else None
            why = fields_not_kept(k, project, u) if k is not None and k.kind in ("class", "record") else f"{v.t.short} cannot be stored" if v is not None and v.t is not None and v.t.short in ("Connection", "Socket", "Thread", "InputStream", "OutputStream", "Optional", "ResultSet", "Statement") else None
            if why:
                hit(r, "SER-07", e, m, why, [dotted(e.args[1]) or ""])
    for e in calls(m, "createFilter", "setObjectInputFilter", "setSerialFilter"):
        if e.name == "createFilter" and "ObjectInputFilter" in show(e.target, 100):
            t = " ".join(words(e.args[0], m, c, project)) if e.args else ""
            if t and "!*" not in t:
                hit(r, "SER-08", e, m, t[:80])
    for e in news(m, "ObjectInputStream"):
        t = show(origin(e.args[0], m, c), 300) if e.args else ""
        if re.search(r"File(InputStream)?\(|Files\.newInputStream|openFileInput", t + " ".join(show(origin(a, m, c), 200) for a in e.args)) and not re.search(r"Signature|\bMac\b|SignedObject|SealedObject|Hmac|verify", u.source):
            hit(r, "SER-09", e, m, show(e), [dotted(e.args[0]) or ""])
    # RMI, JMX, JNDI
    for e in calls(m, "createRegistry", "exportObject"):
        if e.name == "createRegistry" and len(e.args) == 1 or e.name == "exportObject" and len(e.args) == 2 and short(e) == "UnicastRemoteObject":
            hit(r, "RMI-01", e, m, show(e))
    for e in calls(m, "newJMXConnectorServer"):
        env = show(e.args[1], 100) if len(e.args) > 1 else ""
        if env == "null" or not re.search(r"JMXAuthenticator|AUTHENTICATOR|jmx\.remote\.(authenticator|x\.password)|SslRMI", u.source):
            hit(r, "RMI-02", e, m, "no authenticator" if env != "null" else "env is null")
    for e in calls(m, "setProperty", "put"):
        k, v = (const(e.args[0]), str(const(e.args[1])).lower()) if len(e.args) == 2 else (None, "")
        if not isinstance(k, str):
            continue
        if k.endswith("useCodebaseOnly") and v == "false" or k.endswith("trustURLCodebase") and v == "true" or k == "java.rmi.server.codebase":
            hit(r, "RMI-04", e, m, k)
        elif re.match(r"com\.sun\.management\.jmxremote\.(authenticate|ssl)$", k) and v == "false":
            hit(r, "RMI-02", e, m, k)
        elif k in ("jdk.tls.client.protocols", "https.protocols") and re.search(r"sslv3|tlsv1(\.1)?(,|$)", v):
            hit(r, "TLS-03", e, m, v)
        elif k in ("com.sun.net.ssl.checkRevocation",) and v == "false":
            hit(r, "TLS-04", e, m, k)
        elif k == "jdk.xml.entityExpansionLimit" and v in ("0", "-1"):
            hit(r, "XML-02", e, m, k)
    for e in calls(m, "loadClass"):
        if short(e) == "RMIClassLoader":
            hit(r, "RMI-04", e, m, show(e))
    for e in calls(m, "setNativeAccess", "allowHostAccess", "allowAllAccess", "setSharedVariable", "setNewBuiltinClassResolver", "setClassResolver"):
        t = show(e, 200)
        if e.name == "allowAllAccess" and e.args and const(e.args[0]) is True or "HostAccess.ALL" in t or e.name == "setNewBuiltinClassResolver" and "UNRESTRICTED" in t:
            hit(r, "EXP-04", e, m, t[:80])


def logs(r, u, c, m, project):
    src = body_text(m)
    web_ = in_web(u, c, m, project)
    for e in calls(m, "printStackTrace"):
        if not e.args:
            hit(r, "LOG-03", e, m, "printStackTrace()", once=(u.path, "printStackTrace"))
        elif re.search(r"getWriter|getOutputStream", show(e.args[0], 100) + show(origin(e.args[0], m, c), 200)):
            hit(r, "LOG-01", e, m, show(e))
    errs = {k.name for t in nodes(m, "Try") for k in t.catches}
    for e in calls(m, "println", "print", "write", "append", "printf", "sendError", "entity", "body", "setMessage", "setText", "addAttribute"):
        if not e.args:
            continue
        page = to_page(e, m, c, src) or e.name in ("entity", "body") and web_ or e.name == "addAttribute" and web_ and "handleException" not in m.name
        if not page:
            continue
        for n in (x for a in e.args for x in a.walk()):
            if n.k == "Name" and n.name in errs and not (n.up is not None and n.up.k == "Call" and n.up.target is n and n.up.name not in ("getMessage", "toString", "getLocalizedMessage", "getStackTrace", "getCause")) or n.k == "Call" and n.name in ("getStackTraceAsString", "getStackTrace"):
                hit(r, "LOG-01", e, m, show(n if n.up.k != "Call" else n.up), [n.name] if n.k == "Name" else [])
                break
            if n.k == "Call" and n.name in ("getenv", "getProperties", "getServerInfo") or n.k == "Call" and n.name == "getProperty" and show(n.target) == "System" and n.args and re.match(r"(java|os|user)\.", str(const(n.args[0]))):
                hit(r, "LOG-02", e, m, show(n))
                break
    if "ExceptionHandler" in annos(m):
        for s in nodes(m, "Return"):
            if s.value is not None and re.search(r"getMessage\(\)|getStackTrace|toString\(\)", show(s.value, 300)):
                hit(r, "LOG-01", s, m, "the text of the exception goes to the caller")
    if m.name == "main" and "static" in m.mods and (supers(project, u, c) & {"HttpServlet", "Filter", "BComponent", "AbstractGatewayModuleHook"} or re.search(r"(?i)^\s*//.*\b(test|debug)", src, re.M)) and not is_test(u.path):
        hit(r, "LOG-03", m.line, m, "main() for tests")
    for s in nodes(m, "Local", "Assign"):
        for name, x, line in [(v.name, v.init, v.line) for v in s.vars] if s.k == "Local" else [(dotted(s.left), s.right, s.line)]:
            if name and re.search(r"(?i)^(this\.)?(debug|DEBUG|devMode|testMode|isDebug)$", name) and x is not None and const(x) is True:
                hit(r, "LOG-03", line, m, f"{name} = true", [name])
    # nobody writes it down
    if re.search(r"(?i)^(login|authenticate|logon|checkPassword$|verifyPassword$|signIn)", m.name) and not re.search(r"(?i)\blog\w*\s*\.|logger|audit|record\w*\(|publishEvent|System\.Logger", src) and any(n.k in ("Return", "Throw") for n in m.body.walk()) and re.search(r"(?i)passw|\bpin\b|credential", src):
        hit(r, "LOG-06", m.line, m, "a failed login leaves no record")
    hidden(r, u, c, m, project, src)


def hidden(r, u, c, m, project, src):
    strong = [e for e in calls(m) if e.name in ("exec", "halt", "exit", "delete", "deleteRecursively", "format", "shutdown", "setWritable", "executeUpdate", "start") and not (e.name in ("format", "delete") and short(e) in ("String", "StringBuilder", "SimpleDateFormat", "DateFormat")) and (e.name != "start" or short(e) == "ProcessBuilder")]
    for s in nodes(m, "If"):
        inner = [e for e in strong if any(x is e for x in s.then.walk())]
        if not inner:
            continue
        t = show(s.cond, 300)
        names = [n.name for n in s.cond.walk() if n.k == "Name"]
        o = " ".join(show(origin(n, m, c), 200) for n in s.cond.walk() if n.k == "Name")
        date = re.search(r"\.(after|before|isAfter|isBefore|compareTo)\(|currentTimeMillis|LocalDate|getTime|Calendar", t + o) and (re.search(r"\.set\s*\(\s*(19|20)\d\d\b|LocalDate\w*\.(of|parse)\(\s*\"?(19|20)\d\d|new (Date|GregorianCalendar)\(\s*\d+|parse\(\s*\"\d", src) or re.search(r"\b1[4-9]\d{11}\b|20\d\d", t))
        rand = re.search(r"next(Int|Long|Double)\(|Math\.random", t + o) and s.cond.k == "Binary" and s.cond.op in ("==", "<", ">")
        count = s.cond.k == "Binary" and s.cond.op == "==" and isinstance(const(s.cond.right), int) and const(s.cond.right) > 1000 and any(n.k == "Unary" and n.op == "++" and dotted(n.e) in names for n in m.body.walk())
        if date or rand or count:
            hit(r, "LOG-08", s, m, f"{show(inner[0])} depends on " + ("a date" if date else "chance" if rand else "a count"), names[:1])
    for e in calls(m, "exec", "eval", "defineClass", "command"):
        for a in e.args:
            t = show(a, 400) + " " + show(origin(a, m, c), 400)
            if re.search(r"decodeBase64|getDecoder|parseBase64Binary|doFinal|fromHex|decodeHex", t + (src if re.search(r"Cipher\.DECRYPT_MODE", src) and e.name in ("exec", "defineClass") else "")):
                hit(r, "LOG-08", e, m, "text in the code is decoded and run")
                break
    for e in calls(m, "createScreenCapture"):
        hit(r, "LOG-08", e, m, "picture of the screen")
    for e in calls(m, "setLastModified"):
        if re.search(r"\.lastModified\s*\(\)", src) and re.search(r"FileOutputStream|FileWriter|Files\.write", src):
            hit(r, "LOG-08", e, m, "a change of the file is hidden by setting the old date")
    for e in calls(m, "set"):
        if short(e) == "Field" and re.search(r"String\.class\.getDeclared|\"value\"|\"modifiers\"", src):
            hit(r, "LOG-08", e, m, "a constant is changed by reflection")


def files(r, u, c, m, project):
    src = body_text(m)
    for e in calls(m, "getNextEntry", "getInputStream", "getNextJarEntry", "extractAll", "entries"):
        k = short(e)
        if (k in ("ZipInputStream", "ZipFile", "JarFile", "JarInputStream", "TarArchiveInputStream", "ArchiveInputStream")) and inside(e, "While", "For", "ForEach", "Do") is not None and re.search(r"write\s*\(|transferTo|Files\.copy|IOUtils\.copy", src) and not re.search(r"(?i)max|limit|too_?(big|large|many)|total\w*\s*(>|\+=)|count\s*>|size\s*>|threshold", src):
            hit(r, "FIL-03", e, m, show(e), once=(m.scope, "unzip"))
    for e in calls(m, "startsWith", "contains", "indexOf"):
        t = show(e.target, 200) if e.target is not None else ""
        o = t + " " + (show(origin(e.target, m, c), 200) if e.target is not None else "")
        if e.name == "startsWith" and re.search(r"getCanonicalPath\(\)|getAbsolutePath\(\)|getPath\(\)|toString\(\)", o) and re.search(r"(?i)path|canonical|file|dir", o) and kind(e.args[0]) in ("String", "") and not re.search(r"separator|\"[/\\]|/\"", show(e.args[0], 200) + show(origin(e.args[0], m, c), 200)):
            hit(r, "FIL-05", e, m, show(e), [dotted(e.target) or ""])
        elif e.name in ("contains", "indexOf") and e.args and const(e.args[0]) in ("..", "../", "..\\") and not re.search(r"getCanonical|toRealPath|normalize\(\)", src):
            hit(r, "FIL-05", e, m, show(e), [dotted(e.target) or ""])
    for n in nodes(m, "Name", "Field"):
        if n.name == "FOLLOW_LINKS":
            hit(r, "FIL-06", n, m, "FOLLOW_LINKS")
    for e in calls(m, "deleteDirectory", "walkFileTree", "listFiles"):
        if e.name == "listFiles" and re.search(r"\.delete\s*\(", src) and any(x.name == m.name for x in calls(m)) and not re.search(r"isSymbolicLink|NOFOLLOW", src):
            hit(r, "FIL-06", e, m, "deletes through links")
    # programs
    for e in calls(m, "exec") + news(m, "ProcessBuilder"):
        if e.k == "Call" and short(e) != "Runtime" or not e.args:
            continue
        a = e.args[0]
        if a.k in ("NewArray", "ArrayInit"):
            items = getattr(a, "items", None) or getattr(getattr(a, "init", None), "items", None) or []
            a = items[0] if items else a
        elif a.k == "Call" and a.name in ("asList", "of") and a.args:
            a = a.args[0]
        v = words(a, m, c, project)[:1]
        first = v[0].split()[0].strip('"') if v and v[0].split() else ""
        if first and "/" not in first and "\\" not in first and not first.startswith("$"):
            hit(r, "CMD-03", e, m, first)
        elif not first and a.k == "Binary":
            pass
    for e in calls(m, "exec", "start"):
        if short(e) in ("Runtime", "ProcessBuilder") and not re.search(r"getInputStream|getErrorStream|inheritIO|redirect(Output|Error|ErrorStream)|inputReader|DISCARD", src) and re.search(r"waitFor", src):
            hit(r, "CMD-04", e, m, show(e))
    # messages and prompts
    for e in calls(m, "send", "publish", "convertAndSend", "basicPublish", "createCompletion", "generate", "chat", "call", "prompt", "user", "eval", "invokeModel", "sendText"):
        k = short(e) + " " + show(e.target)
        if re.search(r"(?i)llm|openai|chat|gpt|prompt|bedrock|ollama|assistant|anthropic", k) and any(any("web" in t or "message" in t or "network" in t for t in taint(a)) for a in e.args):
            hit(r, "INJ-05", e, m, "outside text goes into a prompt", [dotted(a) or "" for a in e.args if taint(a)][:1])
        elif re.search(r"(?i)mqtt|kafka|jms|rabbit|amqp|redis|topic|producer", k) and e.args and taint(e.args[0]) and e.name in ("publish", "send", "convertAndSend", "basicPublish") and any("web" in t for t in taint(e.args[0])):
            hit(r, "INJ-05", e, m, "the topic comes from outside", [dotted(e.args[0]) or ""])


def data(r, u, c, m, project):
    """Messages, databases and tables."""
    src = body_text(m)
    outside = lambda e: any(any(w in t for w in ("web", "message", "network", "intent")) for t in taint(e))
    for e in calls(m, "readTree", "readValue", "fromJson", "parse", "parseString", "load", "parseObject", "decode") + news(m, "JSONObject", "JSONArray", "JSONTokener"):
        k = e.type.short if e.k == "New" else short(e) + show(e.target, 40)
        if re.search(r"(?i)json|mapper|gson|yaml|cbor|msgpack", k) and e.args and outside(e.args[0]) and not re.search(r"(?i)StreamReadConstraints|maxNesting|setMaxAliases|LoaderOptions|setCodePointLimit|max_?(len|size|depth|body)|length\s*\(\)\s*[<>]|getContentLength|\blimit\w*\(|too_?(large|big|long)", u.source):
            hit(r, "PAR-01", e, m, show(e), [dotted(e.args[0]) or ""], once=(m.scope, "parse"))
    if in_web(u, c, m, project) or re.match(r"(messageArrived|onMessage|handleMessage|messageReceived|channelRead0?|handleDelivery|onReceive)$", m.name):
        for l in nodes(m, "Local", "Assign"):
            for name, x, line in [(v.name, v.init, v.line) for v in l.vars] if l.k == "Local" else [(dotted(l.left), l.right, l.line)]:
                if name and x is not None and x.k == "Call" and re.match(r"^(get|opt)?(As)?(Int|Double|Long|Float)(Value)?$|^as(Int|Double|Long)$|^(int|double|long|float)Value$", x.name) and re.search(r"(?i)json|node|payload|map|body|root|msg|message|data|get\(|path\(", show(x.target, 80)) and short(x) not in ("ResultSet", "Cursor"):
                    w = re.escape(name.split(".")[-1])
                    if not re.search(rf"\b{w}\s*(<|>|<=|>=)\s*[\w.(-]|[\w.)]\s*(<|>|<=|>=)\s*{w}\b|(check|valid|clamp|min|max|inRange|require)\w*\s*\([^;]*\b{w}\b", src, re.I) and len(re.findall(rf"\b{w}\b", src)) > 1:
                        hit(r, "PAR-02", line, m, f"{name} is taken from {show(x)} and used as it came", [name])
    for e in calls(m, "write", "append", "print", "println", "writeNext", "printRecord", "writeRow", "setCellFormula", "setCellValue", "writeAll"):
        if not e.args:
            continue
        table = e.name in ("writeNext", "printRecord", "writeRow", "setCellFormula", "setCellValue", "writeAll") or re.search(r"(?i)\.csv\b|text/csv|csv", src)
        if table and any(taint(n) - {"property"} for a in e.args for n in a.walk() if n.k in ("Name", "Call")) and not re.search(r"(?i)escapeCsv|sanitiz|startsWith\(\s*\"?[=+@-]|QuoteMode\.ALL|formula", src.replace("setCellFormula", "")):
            hit(r, "PAR-04", e, m, show(e), [], once=(m.scope, "table"))
    # databases
    ups_ = [e for e in calls(m, "executeUpdate", "execute", "update", "persist", "save") if short(e) in ("PreparedStatement", "Statement", "JdbcTemplate", "EntityManager", "CallableStatement") and not (e.name == "execute" and e.args and re.search(r"(?i)^\W*(create|drop|alter|set|pragma)", str(const(e.args[0]) or "")))]
    if len(ups_) > 1 and "Transactional" not in annos(m) and "Transactional" not in annos(c) and not re.search(r"setAutoCommit\s*\(\s*false|beginTransaction|TransactionTemplate|\.begin\s*\(|doInTransaction|executeBatch", src) and not (inside(ups_[0], "If", "Case") is not None and inside(ups_[1], "If", "Case") is not None and inside(ups_[0], "If", "Case") is not inside(ups_[1], "If", "Case")) and not in_finally(ups_[1]):
        hit(r, "SQL-07", ups_[1], m, f"{len(ups_)} changes, the first at line {ups_[0].line}")
    for e in calls(m, "executeQuery", "createQuery", "createNativeQuery", "queryForList", "query", "prepareStatement"):
        k = short(e)
        if k in ("Statement", "Connection", "EntityManager", "Session", "JdbcTemplate") and e.args:
            for sql in words(e.args[0], m, c, project)[:1]:
                if re.search(r"(?i)^\s*select\b", sql) and re.search(r"(?i)\bfrom\s+\w", sql) and not re.search(r"(?i)\b(where|limit|fetch\s+first|top\s+\d|rownum|count\s*\(|max\s*\(|min\s*\(|sum\s*\(|avg\s*\()", sql) and not re.search(r"setMaxRows|setMaxResults|setFetchSize|setQueryTimeout", src):
                    hit(r, "SQL-09", e, m, sql[:80])


def klass(r, u, c, project):
    s, a = supers(project, u, c), annos(c)
    methods = {m.name: m for m in c.methods}
    if s & {"X509TrustManager", "X509ExtendedTrustManager", "TrustManager"}:
        m = next((x for x in c.methods if x.name == "checkServerTrusted"), None)
        if m is not None and m.body is not None and not any(n.k == "Throw" or n.k == "Call" and re.search(r"(?i)check|verify|valid|trusted", n.name) for n in m.body.walk()):
            hit(r, "TLS-01", m.line, m, "checkServerTrusted() accepts everything")
    if s & {"HostnameVerifier"}:
        m = methods.get("verify")
        if m is not None and m.body is not None:
            rets = [n for n in m.body.walk() if n.k == "Return"]
            if rets and all(const(n.value) is True for n in rets):
                hit(r, "TLS-02", rets[0], m, "verify() says yes to every name")
    if s & {"TrustStrategy"} and "isTrusted" in methods and methods["isTrusted"].body is not None and any(n.k == "Return" and const(n.value) is True for n in methods["isTrusted"].body.walk()):
        hit(r, "TLS-01", methods["isTrusted"].line, methods["isTrusted"], "isTrusted() is always true")
    for f in c.fields:
        v = text_const(f.init) if f.init is not None else None
        an = annos(f)
        if secret_name(f.name) and real_secret(v) and "enum" not in f.mods and not re.search(r"(?i)^(param|key|attr|prop|header|field)", f.name):
            r.hit("JAVA-SEC-01", f.line, None, f.name, [f.name])
        elif isinstance(v, str) and KEYLIKE.search(v):
            r.hit("JAVA-SEC-01", f.line, None, f.name, [f.name])
        if isinstance(v, str) and re.match(r"(?i)(http|ftp|ldap|ws)://\w", v) and not NAMESPACE.search(v) and not LOCAL.match(v) and re.search(r"(?i)url|uri|address|endpoint|server|host|broker|service|base", f.name):
            r.hit("JAVA-TLS-05", f.line, None, v.split("?")[0][:60], [f.name])
        if re.search(r"(?i)^(DEBUG|debug|DEV_MODE|TEST_MODE|testMode|devMode)$", f.name) and f.init is not None and const(f.init) is True:
            r.hit("JAVA-LOG-03", f.line, None, f"{f.name} = true", [f.name])
        if "Value" in an and re.search(r"\$\{[^}]*(password|secret|token)[^}:]*:[^}]+\}", text_of(u, an["Value"].line, an["Value"].line + 1), re.I):
            r.hit("JAVA-SEC-01", f.line, None, "default value of a secret", [f.name])
        if f.type.short == "Random" and re.search(r"(?i)token|session|passw|secret|nonce|otp|key", c.name + " " + " ".join(m.name for m in c.methods)):
            r.hit("JAVA-CRY-03", f.line, None, f"java.util.Random in {c.name}", [f.name])
    serial = "Serializable" in {x.short for x in c.implements} or s & {"Serializable"}
    if serial and c.kind == "class" and not c.local:
        blocked = methods.get("writeObject") is not None and methods["writeObject"].body is not None and any(n.k == "Throw" for n in methods["writeObject"].body.walk())
        for f in c.fields:
            if f.mods & {"static", "transient"}:
                continue
            if (secret_name(f.name) or re.search(r"(?i)^(ssn|cvv|pin|private_?key)$", f.name)) and f.type.short in ("String", "char", "byte", "SecretKey", "PrivateKey", "Key", "StringBuilder", "StringBuffer") and not blocked:
                r.hit("JAVA-SER-04", f.line, None, f"{c.name}.{f.name}", [f.name])
            if f.type.short in ("Thread", "Socket", "ServerSocket", "Connection", "InputStream", "OutputStream", "Logger", "Statement", "ResultSet", "ExecutorService", "FileInputStream", "FileOutputStream", "Lock", "Optional", "BufferedReader", "PrintWriter", "Object") and f.type.short not in ("Object", "Logger", "Lock"):
                r.hit("JAVA-SER-07", f.line, None, f"{f.type.short} {f.name} cannot be stored", [f.name])
            else:
                k = project.look(f.type.name, u)
                if k is not None and k.kind == "class" and not f.type.dims and fields_not_kept(k, project, u) and "abstract" not in k.mods and not s & {"HttpServlet", "JFrame", "JPanel", "JComponent", "Throwable", "Exception"}:
                    r.hit("JAVA-SER-07", f.line, None, f"{f.name}: {fields_not_kept(k, project, u)}", [f.name])
        if "Serializable" in {x.short for x in c.implements} and c.field("serialVersionUID") is None and "abstract" not in c.mods and c.name:
            r.hit("JAVA-SER-06", c.line, None, c.name, [c.name])
    if c.kind == "interface" and "Remote" in {x.short for x in c.extends + c.implements}:
        for m in c.methods:
            p = next((p for p in m.params if p.type.short in ("Object", "Serializable", "Map", "HashMap", "List", "ArrayList", "Collection") and (not p.type.args or p.type.args[-1].short == "Object")), None)
            if p is not None:
                hit(r, "RMI-05", m.line, m, f"{p.type} {p.name}", [p.name])
    if "ServerEndpoint" in a:
        t = text_of(u, a["ServerEndpoint"].line, a["ServerEndpoint"].line + 3)
        if "configurator" not in t and not GUARDS.search(class_text(c)):
            r.hit("JAVA-WEB-17", a["ServerEndpoint"].line, None, "@ServerEndpoint without a configurator and without a login check")
    if "CrossOrigin" in a:
        t = text_of(u, a["CrossOrigin"].line, a["CrossOrigin"].line)
        if "(" not in t.split("@CrossOrigin", 1)[-1][:2] or '"*"' in t:
            r.hit("JAVA-WEB-07", a["CrossOrigin"].line, None, "@CrossOrigin for everybody")
    if "RunAs" in a:
        r.hit("JAVA-ACC-11", a["RunAs"].line, None, "@RunAs")
    for x in [c] + c.fields + c.methods:
        t = annos(x).get("JsonTypeInfo")
        if t is not None and re.search(r"Id\.(CLASS|MINIMAL_CLASS)", text_of(u, t.line, t.line + 2)):
            r.hit("JAVA-SER-03", t.line, None, "class name in the data")
    if s & {"NoOpPasswordEncoder"} or re.search(r"NoOpPasswordEncoder\.getInstance|withDefaultPasswordEncoder|\{noop\}|new (Md5|Md4|Sha|Standard|MessageDigest|LdapSha)PasswordEncoder", u.source) and c is u.all_types[0]:
        for i, line in enumerate(u.lines, 1):
            k = re.search(r"NoOpPasswordEncoder\.getInstance|withDefaultPasswordEncoder|\{noop\}|new (Md5|Md4|Sha|Standard|MessageDigest|LdapSha)PasswordEncoder", line)
            if k and not line.strip().startswith(("//", "*", "import")):
                r.hit("JAVA-FRM-10", i, None, k[0])


def comments(r, u):
    for line, text in u.comments:
        for i, t in enumerate(text.split("\n")):
            if re.search(r"\b(TODO|FIXME|HACK|XXX|BUG|KLUDGE|LATER|WORKAROUND)\b", t) and re.search(r"(?i)secur|safe|auth|passw|encrypt|valid|check|permission|limit|interlock|alarm|trip|bypass|unsafe|sanitiz|escape|certificate|verify|watchdog|fail", t):
                r.hit("JAVA-LOG-07", line + i, None, re.sub(r"\s+", " ", t).strip(" */")[:120])
