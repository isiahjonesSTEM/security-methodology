#!/usr/bin/env python3
"""Security checks that read one place or one file: logins, sessions, TLS, cryptography, secrets, logs, files, servers and pages."""
import math
import re

import jsmodel
from checks_run import ftext, handler, ident, role_of
from jslook import begins, callback, dotted, fixed, inside, own, prop, strip, text, value, walk

SECRETNAME = re.compile(r"(pass(word|wd|phrase)?|pwd|secret|api_?key|access_?key|private_?key|auth_?token|access_?token|refresh_?token|token|credential|client_?secret|encryption_?key|signing_?key|jwt_?key|conn(ection)?_?str(ing)?|sas|bearer)s?$", re.I)
NOTSECRET = re.compile(r"^(|x+|\*+|\.+|-+|test|example|changeme|password|secret|token|none|null|undefined|your[-_ ].*|<.*>|\$\{.*\}|%.*%|\{\{.*\}\}|[A-Z_]+|[a-z]+([-_. ][a-z]+)+|/.*|https?://.*|#.*|application/.*|bearer|basic|[a-z]+[A-Z][a-zA-Z]+|[a-z]{1,14})$")
KEYLIKE = re.compile(r"AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{60,}|xox[abprs]-[\w-]{10,}|sk_live_[0-9a-zA-Z]{20,}|sk-(ant-|proj-)?[\w-]{32,}|AIza[0-9A-Za-z_-]{35}|-----BEGIN (RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----|npm_[A-Za-z0-9]{36}|glpat-[\w-]{20}|SG\.[\w-]{22}\.[\w-]{43}|eyJhbGciOi[\w-]+\.[\w-]+\.[\w-]{20,}|AccountKey=[A-Za-z0-9+/=]{40,}|hooks\.slack\.com/services/T\w+/B\w+/\w+")
WEAKHASH = re.compile(r"^(md2|md4|md5|sha1|sha-1|sha|rmd160|ripemd160|rsa-md5|rsa-sha1|sha1withrsa(encryption)?)$", re.I)
WEAKCIPHER = re.compile(r"(^|-)(des|des3|des-ede|rc4|rc2|bf|blowfish|idea|seed|cast5?)(-|$)|-ecb$|^aes-?\d+-?ecb", re.I)
WRITES = {"post", "put", "patch", "delete", "del", "all"}
GUARDS = re.compile(r"auth|jwt|passport|session|login|permission|role|guard|protect|require(User|Login|Admin|Role)|isAdmin|verify|token|acl|can\(|allow|csrf|secure|signature|webhook|apiKey", re.I)
OPENPATH = re.compile(r"login|log-?in|signin|sign-?up|register|forgot|reset|health|ready|live|metrics|status|webhook|callback|oauth|public|logout|contact|ping|csp|verify|otp|2fa", re.I)


def run(r, u, project):
    look = u.look

    def hit(rule, n, note="", names=(), once=None):
        r.hit(rule, getattr(n, "at", None) or n.line, n.fn, note, names, n.end_line if n.end_line - n.line < 12 else None, once=once)
    for n in walk(u.tree):
        f = VISIT.get(n.k)
        if f is not None:
            f(n, hit, u, look, project)
    if u.first == 1:
        routes(hit, u, look, project)
        whole(hit, u, look, project)


def entropy(s):
    return -sum(p * math.log2(p) for p in (s.count(c) / len(s) for c in set(s))) if s else 0


def secret_value(s):
    return len(s) >= 6 and s.isascii() and not NOTSECRET.match(s) and not re.search(r"\s", s) and (entropy(s) > 2.6 or KEYLIKE.search(s) is not None) and not re.search(r"(password|token|secret|key)(\W|$)", s, re.I) and not re.fullmatch(r"[\w.-]+\.(js|ts|json|pem|key|crt|html|css)", s)


# ---------------------------------------------------------------- values with a name
def named(name, v, n, hit, u, look):
    """name: value  or  name = value"""
    v = strip(v)
    if v is None:
        return
    if v.k == "Call" and v.args and re.search(r"(^|\.)(Buffer\.from|enc\.\w+\.parse|TextEncoder\(\)\.encode)$", look.cname(v.f)) and strip(v.args[0]).k == "Str":
        v = strip(v.args[0])
        if re.search(r"(^|_)key$|Key$|KEY$", name) and len(text(v) or "") >= 16:
            hit("JS-CRY-04", n, names=[name])
            return
    s = text(v)
    if s is not None and v.k in ("Str", "Tpl"):
        if SECRETNAME.search(name) and secret_value(s) and not re.search(r"(label|placeholder|name|title|message|text|header|field|param|regex|pattern|url|path|type|error|key(s)?name|prefix|selector|class)$", name, re.I):
            hit("JS-CRY-04" if re.search(r"encryption_?key|signing_?key|aes|iv$", name, re.I) else "JS-SEC-01", n, names=[name])
        elif re.search(r"^(iv|salt|nonce|key)$", name, re.I) and len(s) in (16, 24, 32, 64) and entropy(s) > 2.5 and re.search(r"crypto|cipher", u.text, re.I):
            hit("JS-CRY-04", n, names=[name])
    if v.k == "Log" and v.op in ("||", "??"):
        a, b = look.cname(v.a), text(v.b)
        if re.search(r"process\.env\.|Deno\.env|import\.meta\.env", u.text_of(v.a)) and b and (SECRETNAME.search(name) or SECRETNAME.search(re.sub(r"[^\w]", "", a.rsplit(".", 1)[-1]))) and not re.match(r"^$", b) and not re.search(r"^(https?|/)", b):
            hit("JS-SEC-02", n, names=[name])


def v_Dtor(n, hit, u, look, project):
    if n.id.k == "Id" and n.init is not None:
        named(n.id.name, n.init, n, hit, u, look)
        randoms(n.id.name, n.init, n, hit, u, look)


def v_Ret(n, hit, u, look, project):
    if n.e is not None and n.fn is not None and (n.fn.name or n.fn.label):
        randoms(n.fn.name or n.fn.label, n.e, n, hit, u, look)


def v_Prop(n, hit, u, look, project):
    if isinstance(n.key, str) and n.value is not None and n.kind == "value":
        named(n.key, n.value, n, hit, u, look)
        randoms(n.key, n.value, n, hit, u, look)
        option(n.key, n.value, n, hit, u, look)


def v_Member(n, hit, u, look, project):
    if isinstance(n.key, str) and n.value is not None and n.kind == "field":
        named(n.key, n.value, n, hit, u, look)


def v_Asg(n, hit, u, look, project):
    nm = ident(n.left)
    if nm:
        named(nm, n.right, n, hit, u, look)
        randoms(nm, n.right, n, hit, u, look)
        if n.left.k == "Mem":
            option(nm, n.right, n, hit, u, look)
    d = dotted(n.left) or ""
    if d == "process.env.NODE_TLS_REJECT_UNAUTHORIZED" and str(fixed(n.right)) in ("0", "False"):
        hit("JS-TLS-01", n, "for every connection of the program")
    if d.endswith("document.cookie") and SECRETNAME.search(u.text_of(n.right).split("=")[0].strip("`'\" ")) or d == "document.cookie" and re.search(r"(session|token|auth|sid)\w*=", u.text_of(n.right), re.I):
        hit("JS-ACC-06", n, "a cookie set by script can be read by every script")
    if re.search(r"(^|\.)(localStorage|sessionStorage)\.\w+$", d) and SECRETNAME.search(nm):
        hit("JS-BRW-03", n, names=[nm])


def option(key, v, n, hit, u, look):
    """Settings that are dangerous wherever they stand."""
    c = fixed(v)
    k = key
    if k in ("rejectUnauthorized", "strictSSL", "checkServerIdentity", "rejectUnauthorised", "verifySsl", "sslValidate", "tlsAllowInvalidCertificates", "tlsAllowInvalidHostnames", "tlsInsecure", "insecureSkipVerify", "ignoreHTTPSErrors", "acceptInsecureCerts", "trustServerCertificate", "NODE_TLS_REJECT_UNAUTHORIZED"):
        server = False
        up = n.up
        while up is not None and up.k != "Call":
            up = up.up
        if up is not None and re.search(r"createServer|createSecureServer", look.cname(up.f)):
            server = True
        if k == "checkServerIdentity":
            f = strip(v)
            if f.k == "Fn" and (f.body.k != "Block" and strip(f.body).k in ("Id", "Null", "Bool") or f.body.k == "Block" and not any(strip(x.e).k not in ("Id", "Null", "Bool") for x in own(f, "Ret") if x.e is not None) and not any(True for _ in own(f, "Throw", "Call"))):
                hit("JS-TLS-02", n)
        elif k == "tlsAllowInvalidHostnames" and c is True:
            hit("JS-TLS-02", n)
        elif (c is False or str(c) == "0") and k in ("rejectUnauthorized", "rejectUnauthorised", "strictSSL", "verifySsl", "sslValidate", "NODE_TLS_REJECT_UNAUTHORIZED") or c is True and k in ("tlsAllowInvalidCertificates", "tlsInsecure", "insecureSkipVerify", "ignoreHTTPSErrors", "acceptInsecureCerts", "trustServerCertificate"):
            hit("JS-TLS-04" if server else "JS-TLS-01", n, "the client certificate is asked for and not refused" if server else "")
    elif k in ("secureProtocol",) and type(c) is str and re.search(r"SSLv|TLSv1(_1)?_|TLSv1(_1)?$", c) or k in ("minVersion", "maxVersion", "minTlsVersion") and type(c) is str and re.search(r"^(SSLv|TLSv?1(\.0|\.1)?$|1\.[01]$|TLS1_[01]$)", c):
        hit("JS-TLS-03", n, str(c))
    elif k == "ciphers" and type(c) is str and re.search(r"(^|:)[^!:]*(RC4|DES|MD5|NULL|EXPORT|aNULL|LOW|3DES|SECLEVEL=0)", c):
        hit("JS-TLS-03", n)
    elif k == "secureOptions" and "SSL_OP_LEGACY" in u.text_of(v):
        hit("JS-TLS-03", n)
    elif k in ("ignoreTLS", "requireTLS") and (k == "ignoreTLS" and c is True or k == "requireTLS" and c is False) or k == "sslmode" and c in ("prefer", "allow", "disable", "require") or k == "ssl" and c in ("prefer", "allow", "require") and re.search(r"postgres|pg|knex|sequelize", u.text):
        hit("JS-TLS-05", n, f"{k}: {c}")
    elif k == "insecureHTTPParser" and c is True:
        hit("JS-NET-08", n)
    elif k == "httpOnly" and c is False or k == "secure" and c is False and re.search(r"cookie|session", u.text_of(n.up) if n.up is not None else "", re.I) and near(n, r"cookie|session|Cookie"):
        hit("JS-ACC-06", n, f"{k}: false")
    elif k == "sameSite" and str(c).lower() == "none":
        hit("JS-ACC-06", n, "sameSite: none")
    elif k == "ignoreExpiration" and c is True:
        hit("JS-ACC-05", n)
    elif k == "origin" and near(n, r"cors|Cors"):
        cred = prop(n.up, "credentials") if n.up is not None and n.up.k == "Obj" else None
        if (c is True or c == "*" or strip(v).k == "Fn" and re.search(r"\(\s*null\s*,\s*true\s*\)", u.text_of(v)) and not re.search(r"\bif\b|\?|includes|indexOf|has\(|test\(", u.text_of(v))) and (cred is None and c == "*" and False or cred is not None and fixed(cred) is not False or c is True and cred is not None):
            hit("JS-ACC-09", n)
    elif k == "algorithms" and strip(v).k == "Arr" and any(x is not None and str(text(x)).lower() == "none" for x in strip(v).items):
        hit("JS-ACC-03", n, "algorithm none")
    elif k == "algorithm" and str(c).lower() == "none" and near(n, r"sign|jwt"):
        hit("JS-ACC-03", n, "algorithm none")
    elif k in ("requestTimeout", "headersTimeout", "keepAliveTimeout") and c == 0 and k != "keepAliveTimeout":
        hit("JS-NET-06", n, f"{k}: 0")
    elif k == "mode" and False:
        pass
    elif k in ("additionalProperties",) and c is True and re.search(r"ajv|fastify|schema", u.text, re.I) or k == "allErrors" and c is True and re.search(r"ajv", u.text, re.I) or k in ("allowUnknown",) and c is True:
        hit("JS-PAR-06", n, f"{k}: true")
    elif k in ("noent",) and c is True or k in ("processEntities", "resolveEntities", "replaceEntities") and c is True:
        hit("JS-PAR-04", n, f"{k}: true")
    elif k == "escapeMarkup" and strip(v).k == "Fn" or k == "noEscape" and c is True or k == "autoescape" and c is False:
        hit("JS-DOM-05", n, f"{k}")
    elif k == "sandbox" and type(c) is str and "allow-scripts" in c and "allow-same-origin" in c:
        hit("JS-BRW-10", n)
    elif k == "contentSecurityPolicy" and c is False:
        hit("JS-BRW-06", n, "switched off")
    elif k in ("password", "pass", "pwd") and False:
        pass


def near(n, rx):
    """The setting stands inside a call with such a name."""
    p, deep = n.up, 0
    while p is not None and deep < 8:
        if p.k in ("Call", "New"):
            t = dotted(p.f) or ident(p.f)
            if re.search(rx, t or ""):
                return True
        if p.k == "Dtor" and p.id.k == "Id" and re.search(rx, p.id.name) or p.k == "Prop" and isinstance(p.key, str) and re.search(rx, p.key):
            return True
        p, deep = p.up, deep + 1
    return False


def randoms(name, v, n, hit, u, look):
    t = u.text_of(v)
    if "Math.random()" in t and strip(v).k != "Fn" and any(look.cname(c.f) == "Math.random" for c in walk(v, "Call")) and re.search(r"(token|secret|password|pass|session|sid|nonce|salt|otp|pin|csrf|apikey|api_key|resetcode|verification|captcha|key|uuid|guid|auth|code)$|^iv$", name, re.I) and strip(v).k != "Fn":
        hit("JS-CRY-01", n, names=[name])
    elif re.search(r"(token|secret|session_?id|reset|csrf|nonce|apikey)", name, re.I) and re.fullmatch(r"(String\()?\s*Date\.now\(\)(\.toString\([^)]*\)|\))?|`\$\{Date\.now\(\)\}`", t.strip()):
        hit("JS-CRY-01", n, "the time can be guessed", [name])


# ---------------------------------------------------------------- calls
def v_Call(n, hit, u, look, project):
    cn = look.cname(n.f)
    f = n.f
    name = f.prop if f.k == "Mem" and not f.computed else f.name if f.k == "Id" else ""
    a = strip(n.args[0]) if n.args else None
    crypto(n, cn, name, a, hit, u, look)
    sessions(n, cn, name, a, hit, u, look, project)
    servers(n, cn, name, a, hit, u, look, project)
    storage(n, cn, name, a, hit, u, look, project)
    pages(n, cn, name, a, hit, u, look, project)
    logs(n, cn, name, a, hit, u, look)
    programs(n, cn, name, a, hit, u, look)


def crypto(n, cn, name, a, hit, u, look):
    t0 = text(a) if a is not None else None
    if re.search(r"(^|\.)createHash$", cn) and t0 and WEAKHASH.match(t0) or re.search(r"(^|\.)createHmac$", cn) and t0 and re.match(r"md5|sha1$", t0, re.I):
        around = ftext(n, u)
        if re.search(r"etag|cache|checksum|fingerprint|dedup|filename|gravatar|websocket|258EAFA5", around, re.I) and not re.search(r"password|passwd|secret|token|sign", around, re.I):
            return
        if re.search(r"passw(or)?d|passwd", around, re.I) and "createHmac" not in cn:
            hit("JS-ACC-11", n, t0)
        else:
            hit("JS-CRY-02", n, t0)
    elif re.search(r"(^|\.)createHash$", cn) and t0 and re.match(r"sha-?(224|256|384|512)", t0, re.I) and re.search(r"\.update\(\s*[^)]*passw(or)?d", u.text[n.end:n.end + 120], re.I):
        hit("JS-ACC-11", n, f"{t0} is made to be fast")
    elif re.search(r"(^|\.)create(Cipher|Decipher)$", cn):
        hit("JS-CRY-05", n)
    elif re.search(r"(^|\.)create(Cipher|Decipher)iv$", cn):
        if t0 and WEAKCIPHER.search(t0):
            hit("JS-CRY-02", n, t0)
        if len(n.args) > 1 and constant(n.args[1], look):
            hit("JS-CRY-04", n, "the key is in the source")
        if len(n.args) > 2 and strip(n.args[2]).k != "Null":
            if constant(n.args[2], look) or re.search(r"Buffer\.alloc\(\s*\d+\s*\)", u.text_of(value(n.args[2]) or n.args[2])):
                hit("JS-CRY-03", n, "the IV is always the same")
        if t0 and "createCipheriv" in cn and re.search(r"-(cbc|ctr|cfb|ofb)", t0, re.I) and not re.search(r"createHmac|createSign|hmac", u.text, re.I):
            hit("JS-CRY-06", n, f"{t0} does not notice a change")
        if t0 and "createDecipheriv" in cn and re.search(r"gcm|ccm|poly1305|ocb", t0, re.I) and "setAuthTag" not in u.text:
            hit("JS-CRY-06", n, "setAuthTag is missing")
    elif re.match(r"(crypto-js|CryptoJS)(\.\w+)*\.(encrypt|decrypt)$", cn):
        if re.search(r"\.(DES|TripleDES|RC4|RC4Drop|Rabbit)\.", cn) or re.search(r"mode\s*:\s*\w+\.mode\.ECB", u.text_of(n)):
            hit("JS-CRY-02", n)
        elif len(n.args) > 1 and (text(n.args[1]) is not None or strip(n.args[1]).k == "Id" and re.search(r"pass|secret|key", ident(n.args[1]), re.I)) and "enc." not in u.text_of(n.args[1]) and "parse(" not in u.text_of(value(n.args[1]) or n.args[1]):
            hit("JS-CRY-05", n, "a text as key is stretched with one round of MD5")
    elif re.match(r"(crypto-js|CryptoJS)\.(MD5|SHA1|HmacMD5|HmacSHA1|RIPEMD160)$", cn) or re.match(r"(md5|blueimp-md5|js-md5|sha1|js-sha1)$", cn):
        hit("JS-ACC-11" if re.search(r"passw(or)?d|passwd", u.text_of(n), re.I) else "JS-CRY-02", n)
    elif re.search(r"(^|\.)generateKeyPair(Sync)?$", cn):
        o = value(n.args[1]) if len(n.args) > 1 else None
        m = fixed(prop(o, "modulusLength")) if o is not None and prop(o, "modulusLength") is not None else None
        c = fixed(prop(o, "namedCurve")) if o is not None and prop(o, "namedCurve") is not None else None
        if type(m) is int and m < 2048 or type(c) is str and re.search(r"(secp|prime|sect)(1[0-9]{2}|2[0-1]\d)", c) and "256" not in c:
            hit("JS-CRY-07", n, str(m or c))
    elif re.search(r"(^|\.)(publicEncrypt|privateDecrypt)$", cn) and "RSA_PKCS1_PADDING" in u.text_of(n):
        hit("JS-CRY-07", n, "old padding")
    elif re.search(r"(^|\.)createDiffieHellman$", cn) and type(fixed(a)) is int and fixed(a) < 2048:
        hit("JS-CRY-07", n, str(fixed(a)))
    elif re.search(r"(^|\.)(pbkdf2|pbkdf2Sync)$", cn) and len(n.args) > 2:
        c = fixed(n.args[2])
        if type(c) is int and c < 200000:
            hit("JS-ACC-11", n, f"{c} rounds")
        if constant(n.args[1], look):
            hit("JS-CRY-03", n, "the salt is always the same")
    elif re.search(r"(^|\.)scrypt(Sync)?$", cn) and len(n.args) > 1 and constant(n.args[1], look):
        hit("JS-CRY-03", n, "the salt is always the same")
    elif re.match(r"bcrypt(js)?\.(hash|hashSync|genSalt|genSaltSync)$", cn):
        c = fixed(n.args[1] if "hash" in cn and len(n.args) > 1 else a) if n.args else None
        if type(c) is int and c < 10:
            hit("JS-ACC-11", n, f"{c} rounds")
    elif re.search(r"(^|\.)randomBytes$", cn) and type(fixed(a)) is int and fixed(a) < 16 and re.search(r"token|secret|session|key|reset|password", stmt(n, u), re.I) and not re.search(r"\biv\b|nonce", stmt(n, u), re.I):
        hit("JS-CRY-09", n, f"{fixed(a)} bytes")
    if name == "timingSafeEqual":
        pass


def stmt(n, u):
    p = n
    while p.up is not None and p.up.k not in ("Block", "Program", "Class", "Case"):
        p = p.up
    return u.text_of(p, 400)


def constant(e, look):
    """Key or IV that is written in the source."""
    v = value(e)
    if v is None:
        return False
    if v.k in ("Str",) or v.k == "Tpl" and text(v) is not None:
        return len(text(v)) > 0
    if v.k == "Call" and look.cname(v.f) in ("Buffer.from", "Uint8Array.from") and v.args:
        w = value(v.args[0])
        return w is not None and (w.k == "Str" or w.k == "Arr" and all(x is not None and x.k == "Num" for x in w.items))
    return False


def v_Bin(n, hit, u, look, project):
    if n.op == "%":
        t = u.text_of(n.a)
        if re.search(r"randomBytes\(|getRandomValues|bytes\[|random\[|rnd\[", t) and type(fixed(n.b)) is int and 256 % fixed(n.b) != 0 if fixed(n.b) not in (None, 0) and type(fixed(n.b)) is int else re.search(r"randomBytes\(|\bbytes\[", t) and re.search(r"\.length$", u.text_of(n.b)) is not None:
            hit("JS-CRY-09", n, "some values come more often")
    if n.op in ("===", "==", "!==", "!="):
        a, b = strip(n.a), strip(n.b)
        ta, tb = u.text_of(a), u.text_of(b)
        for x, y, tx, ty in ((a, b, ta, tb), (b, a, tb, ta)):
            if re.search(r"digest\(|createHmac\(", tx) and not re.search(r"\.length$", ty) or re.search(r"(signature|hmac|digest|mac)$", ident(x), re.I) and re.search(r"(signature|hmac|digest|mac|expected|computed|hash)$", ident(y), re.I) and y.k != "Str":
                hit("JS-ACC-12", n)
                return
            if re.search(r"(api_?key|token|secret)$", ident(x), re.I) and (re.match(r"process\.env\.", look.cname(y)) or re.search(r"(api_?key|token|secret)$", ident(y), re.I) and re.match(r"^(config|settings|expected|valid|API|SECRET|TOKEN)", ty)) and not re.search(r"csrf|type|name", tx + ty, re.I):
                hit("JS-ACC-12", n)
                return
            if re.search(r"^(password|passwd|pwd|pass|token|api_?key)$", ident(x), re.I) and y.k == "Str" and len(y.v) > 3 and not re.match(r"^(string|text|password|bearer|undefined|null|number|object|submit)$", y.v, re.I) and handlerish(n, u):
                hit("JS-ACC-02", n, names=[ident(x)])
                return


def handlerish(n, u):
    return handler(n) or n.fn is not None and re.search(r"login|auth|verify|check|valid", n.fn.label, re.I) is not None


def sessions(n, cn, name, a, hit, u, look, project):
    if re.match(r"(jsonwebtoken|jwt)\.verify$|^jwt-simple\.decode$", cn):
        o = value(n.args[2]) if len(n.args) > 2 else None
        if cn == "jwt-simple.decode":
            if len(n.args) < 4:
                hit("JS-ACC-04", n, "the algorithm is not fixed")
        elif len(n.args) > 1 and strip(n.args[1]).k in ("Str",) and text(n.args[1]) == "" or len(n.args) > 1 and strip(n.args[1]).k == "Null":
            hit("JS-ACC-03", n, "without a key nothing is checked")
        elif o is None or o.k == "Fn" or o.k == "Obj" and prop(o, "algorithms") is None and not any(p.k == "Spread" for p in o.props):
            hit("JS-ACC-04", n, "algorithms is missing")
    elif re.match(r"(jsonwebtoken|jwt)\.sign$", cn):
        o = value(n.args[2]) if len(n.args) > 2 else None
        body = value(a) if a is not None else None
        if (o is None or o.k == "Fn" or o.k == "Obj" and prop(o, "expiresIn") is None and not any(p.k == "Spread" for p in o.props)) and not (body is not None and body.k == "Obj" and prop(body, "exp") is not None):
            hit("JS-ACC-05", n, "expiresIn is missing")
        if len(n.args) > 1 and strip(n.args[1]).k == "Str" and strip(n.args[1]).v:
            hit("JS-SEC-01", n, "the key that signs tokens")
    elif re.match(r"http\.res(\.\w+\(\))*\.cookie$|koa\.ctx\.cookies\.set$", cn) and n.args:
        nm = text(a) or ""
        o = value(n.args[2]) if len(n.args) > 2 else None
        if re.search(r"sess|sid|token|auth|jwt|remember|login", nm or u.text_of(a), re.I) and (o is None or o.k == "Obj" and not any(p.k == "Spread" for p in o.props)):
            lost = [k for k in ("httpOnly", "secure", "sameSite") if o is None or prop(o, k) is None]
            if lost and not (cn.startswith("koa") and lost == ["httpOnly"]):
                hit("JS-ACC-06", n, "missing: " + ", ".join(lost))
    elif cn in ("express-session", "cookie-session", "koa-session") and n.args:
        o = value(a)
        if o is not None and o.k == "Obj":
            s = prop(o, "secret")
            if s is not None and text(s) is not None and strip(s).k in ("Str", "Tpl"):
                hit("JS-ACC-15", s, "the session secret is in the source")
            elif cn == "express-session" and prop(o, "store") is None and not any(p.k == "Spread" for p in o.props):
                hit("JS-ACC-15", n, "sessions are kept in memory: they are lost at a restart, and memory grows")
            if prop(o, "cookie") is None or value(prop(o, "cookie")) is not None and value(prop(o, "cookie")).k == "Obj" and prop(prop(o, "cookie"), "secure") is None:
                hit("JS-ACC-06", n, "secure and sameSite are not set")
    elif cn == "cors" and not n.args:
        pass
    elif re.search(r"(^|\.)(setHeader|header|set)$", cn) and a is not None and len(n.args) > 1:
        h = (text(a) or "").lower()
        v = text(n.args[1])
        x = strip(n.args[1])
        if h == "access-control-allow-origin":
            t = ftext(n, u)
            if look.cname(x) in ("http.req.headers.origin", "http.req.get()", "http.req.header()", "koa.ctx.headers.origin", "koa.ctx.request.headers.origin") or v == "*" and re.search(r"Allow-Credentials['\"]\s*,\s*['\"]?true", t, re.I):
                if not re.search(r"includes\(|indexOf\(|\.has\(|===|test\(", t) or v == "*":
                    hit("JS-ACC-09", n, "every origin is repeated" if v != "*" else "")
        elif h == "content-security-policy" and v is not None and weak_csp(v):
            hit("JS-BRW-06", n, weak_csp(v))
        elif h == "cache-control" and v and "public" in v and re.search(r"req\.(user|session)|authorization", t_(n, u)):
            hit("JS-FRM-11", n)
        elif h == "strict-transport-security" and False:
            pass


def t_(n, u):
    return ftext(n, u)


def weak_csp(v):
    if "unsafe-eval" in v:
        return "unsafe-eval"
    if re.search(r"script-src[^;]*'unsafe-inline'", v) and "nonce-" not in v and "strict-dynamic" not in v or "default-src" in v and "script-src" not in v and re.search(r"default-src[^;]*'unsafe-inline'", v):
        return "unsafe-inline"
    if re.search(r"(script|default)-src[^;]*(\s\*(\s|;|$)|\shttps?:(\s|;|$)|\sdata:)", v):
        return "scripts from everywhere"
    return None


def servers(n, cn, name, a, hit, u, look, project):
    if name == "listen" and n.f.k == "Mem" and (re.search(r"express|createServer|fastify|koa|http|net|server|app|restify|polka|connect", look.cname(n.f.obj), re.I)):
        hosts = [text(x) for x in n.args if text(x) is not None and strip(x).k in ("Str", "Tpl", "Id")]
        o = value(a) if a is not None and strip(a).k in ("Obj", "Id") else None
        if o is not None and o.k == "Obj":
            h = prop(o, "host")
            if h is None or text(h) in ("0.0.0.0", "::", ""):
                hit("JS-NET-04", n, "no host is named" if h is None else text(h))
        elif not n.args or a.k == "Fn":
            pass
        elif any(h in ("0.0.0.0", "::") for h in hosts):
            hit("JS-NET-04", n, "0.0.0.0")
        elif len(n.args) == 1 or strip(n.args[1]).k == "Fn":
            if not re.search(r"\.sock\b|pipe", u.text_of(a)):
                hit("JS-NET-04", n, "no host is named, so it is every interface")
    if cn in ("http.get", "https.get", "http.request", "https.request", "axios", "axios.get", "axios.post", "axios.request", "axios.put", "axios.patch", "axios.delete", "fetch", "node-fetch", "got", "request", "net.connect", "net.createConnection", "undici.fetch", "undici.request") and not browser_code(u):
        t = ftext(n, u) if n.fn is not None else stmt(n, u)
        if not re.search(r"timeout|AbortSignal|signal|setTimeout|abort", t, re.I) and not re.search(r"axios\.defaults\.timeout|timeout\s*:", u.text) and (server_code(u) or handler(n)):
            hit("JS-NET-03", n)
    if name in ("setTimeout",) and n.f.k == "Mem" and False:
        pass
    if re.match(r"express\.(json|urlencoded|raw|text)$|^body-parser(\.\w+)?$|^koa-(body|bodyparser)$|^multer$|^formidable(\.\w+)?$|^express-fileupload$|^busboy$", cn):
        o = value(a) if a is not None else None
        lim = next((prop(o, k) for k in ("limit", "limits", "jsonLimit", "maxFileSize", "maxFileSizeBytes") if o is not None and prop(o, k) is not None), None)
        if re.match(r"multer|formidable|express-fileupload|busboy", cn):
            if lim is None:
                hit("JS-NET-05", n, f"{cn} has no limit of its own")
        elif lim is not None and re.search(r"^\s*(\d{3,}\s*mb|\d+\s*gb|infinity)", str(fixed(lim) if fixed(lim) is not None else u.text_of(lim)), re.I):
            hit("JS-NET-05", n, f"limit {fixed(lim)}")
    if cn in ("http.req.on",) and a is not None and text(a) == "data":
        pass
    if name == "set" and a is not None and text(a) == "trust proxy" and len(n.args) > 1 and fixed(n.args[1]) is True or name == "enable" and a is not None and text(a) == "trust proxy":
        hit("JS-NET-10", n)
    if cn in ("fetch",) and False:
        pass
    if re.search(r"^(cors)$", cn) and n.args:
        pass
    if re.search(r"(httpProxy|http-proxy)\.createProxyServer$|http-proxy-middleware", cn) and re.search(r"secure\s*:\s*false", u.text_of(n)):
        hit("JS-TLS-01", n, "secure: false")
    for x in n.args[:3]:
        s = strip(x)
        if s.k in ("Str", "Tpl") and re.match(r"(http|ws|ftp|telnet|amqp|redis|mongodb|ldap)://", begins(s)) and not local(begins(s)) and re.search(r"fetch|axios|got|request|get|post|connect|WebSocket|createClient|open|load|goto|download|subscribe|url", cn, re.I) and not re.search(r"createElementNS|setAttributeNS|\$schema|expect|describe|schema|includes|startsWith|replace|Error|log|equal|test|indexOf|namespace|prefix", cn, re.I) and not re.search(r"opcfoundation\.org|w3\.org|schemas?\.|/UA/|\.xsd", begins(s)):
            hit("JS-NET-07", s, begins(s)[:60].split("?")[0] if "@" not in begins(s) else "")


def local(t):
    return re.match(r"\w+://(localhost|127\.|\[::1\]|0\.0\.0\.0|\$|www\.w3\.org|schemas\.|purl\.org|xmlns|ns\.adobe|example\.|json-schema)|^\w+://$", t) is not None


def server_code(u):
    got = getattr(u, "server_", None)
    if got is None:
        got = u.server_ = bool(re.search(r"require\(\s*['\"](node:)?(express|http|https|fs|child_process|net|koa|fastify|worker_threads|crypto|path|os|axios|got|node-fetch)['\"]|from\s+['\"](node:)?(express|http|https|fs|child_process|net|koa|fastify|crypto|path|os|got|node-fetch)['\"]|process\.(env|argv)", u.text))
    return got


def browser_code(u):
    from checks_flow import browser
    return browser(u)


def storage(n, cn, name, a, hit, u, look, project):
    t = u.text_of(n)
    # rights and temporary files
    if re.search(r"(^|\.)(chmod|chmodSync|fchmod|mkdir|mkdirSync|writeFile|writeFileSync|open|openSync|createWriteStream|umask)$", cn) and cn.split(".")[0] in ("fs", "process", "fs-extra"):
        for x in walk(n, "Num", "Str"):
            v = x.v if x.k == "Num" else None
            s = getattr(x, "text", "") if x.k == "Num" else x.v
            if x.k == "Num" and re.match(r"0[oO]?[0-7]{3,4}$", s) and int(re.sub(r"^0[oO]?", "", s), 8) & 0o002 or x.k == "Str" and re.fullmatch(r"0?[0-7]{3}", s) and int(s, 8) & 0o002 or cn.endswith("umask") and v == 0:
                hit("JS-FIL-07", n, s)
                break
        else:
            if cn.endswith(("chmod", "chmodSync")) and len(n.args) > 1 and fixed(n.args[1]) in (777, 666):
                hit("JS-FIL-07", n, "777 without 0o is another number, and meant for everybody")
    if re.search(r"(^|\.)(writeFile|writeFileSync|createWriteStream|open|openSync|mkdir|mkdirSync|appendFile|appendFileSync)$", cn) and cn.startswith("fs") and a is not None:
        p = u.text_of(value(a) or a)
        if re.search(r"os\.tmpdir\(\)|tmpdir\(\)|['\"`]/tmp/|['\"`]/var/tmp/|process\.env\.TE?MP", p) and not re.search(r"random|uuid|mkdtemp|nanoid|flag\s*:\s*['\"]wx", p + t, re.I):
            hit("JS-FIL-08", n, "a time or process number can be guessed" if re.search(r"Date\.now|pid", p) else "")
    if re.search(r"(^|\.)(existsSync|statSync|accessSync|lstatSync)$", cn) and cn.startswith("fs") and a is not None:
        s = inside(n, "If")
        if s is not None and s.test.start <= n.start < s.test.end:
            arg = u.text_of(a)
            for c in walk(s.then, "Call"):
                if re.search(r"^fs\.(unlink|unlinkSync|writeFile|writeFileSync|rename|renameSync|chmod|chmodSync|createWriteStream|open|openSync|rmSync)$", look.cname(c.f)) and c.args and u.text_of(c.args[0]) == arg:
                    hit("JS-FIL-06", n, f"used in line {c.line}", [ident(a)])
                    break
    if re.search(r"(^|\.)(writeFile|writeFileSync)$", cn) and cn.startswith("fs") and a is not None and not re.search(r"\.(tmp|bak|part|log|txt|html|csv|map|new)\b|tmp|temp", u.text_of(value(a) or a), re.I):
        if re.search(r"config|setting|state|recipe|setpoint|users|database|\bdb\b|store|\.json", u.text_of(value(a) or a), re.I) and "JSON.stringify" in t + " ".join(u.text_of(value(x) or x, 200) for x in n.args[1:2]) and not re.search(r"rename(Sync)?\(", ftext(n, u)) and (server_code(u)) and re.search(r"config|setting|state|recipe|setpoint|users|database|\bdb\b|store", u.text_of(value(a) or a), re.I):
            hit("JS-FIL-11", n, names=[ident(a)])
    if cn in ("express.static", "serve-static", "koa-static", "@fastify/static") or cn == "http.res.sendFile" and False:
        s = text(a) if a is not None else None
        p = u.text_of(a) if a is not None else ""
        if s in (".", "./", "/", "..", "../") or p in ("__dirname", "process.cwd()", "import.meta.dirname") or re.fullmatch(r"path\.(join|resolve)\(\s*(__dirname|process\.cwd\(\))\s*(,\s*['\"](\.|\./|/|\.\.)?['\"]\s*)?\)", p):
            hit("JS-FIL-09", n, "the whole project folder is open")
    # archives
    if re.search(r"(extractAllTo|extractEntryTo|unzipper\.Extract|\.extract|decompress|gunzip|unzip|inflate|brotliDecompress)(Sync)?$", cn) or cn in ("unzipper.Extract", "extract-zip", "tar.x", "tar.extract", "decompress"):
        if re.search(r"^zlib\.(gunzip|unzip|inflate|brotliDecompress|inflateRaw)(Sync)?$", cn) and "maxOutputLength" not in t and (handler(n) or any(v for v in [ident(a)] if v and re.search(r"body|upload|payload|chunk|message", v, re.I))):
            hit("JS-FIL-04", n, "maxOutputLength is missing")
        elif "zlib" not in cn and not re.search(r"size|limit|max", ftext(n, u), re.I) and handler(n):
            hit("JS-FIL-04", n)
    if re.search(r"^fs\.(createWriteStream|writeFile|writeFileSync|mkdirSync|outputFile)$", cn) and a is not None:
        p = u.text_of(value(a) or a)
        if re.search(r"\b(entry|header|file|zipEntry|item|e)\.(path|name|entryName|fileName|relativePath|filename)\b", p) and re.search(r"zip|tar|archive|extract|entry", u.text, re.I) and not re.search(r"originalname|mimetype|req\.", p):
            f = ftext(n, u)
            if not re.search(r"startsWith\(|path\.relative|\.includes\(\s*['\"]\.\.|\.indexOf\(\s*['\"]\.\.|path\.basename", f):
                hit("JS-FIL-03", n, names=[ident(a)])
        elif re.search(r"\boriginalname\b|\boriginalFilename\b|files?\.\w*name\b", p) and "basename" not in p:
            hit("JS-FIL-05", n)
    if cn == "multer.diskStorage":
        g = prop(a, "filename")
        if g is not None and "originalname" in u.text_of(g) and not re.search(r"extname|basename|replace\(|uuid|random", u.text_of(g)):
            hit("JS-FIL-05", g, "the name of the sender is used")
    if re.search(r"^fs\.(readFile|readFileSync|createReadStream|promises\.readFile)$", cn) and handler(n) and re.search(r"startsWith\(", ftext(n, u)) and re.search(r"path\.(resolve|join)", ftext(n, u)) and "realpath" not in ftext(n, u) and re.search(r"upload|user|public|share|storage", ftext(n, u), re.I):
        hit("JS-FIL-10", n)
    # parsers
    if re.search(r"^(libxmljs2?\.(parseXml|parseXmlString)|xml2js\.(parseString|Parser)|DOMParser|@?xmldom.*)$", cn) and False:
        pass
    if re.search(r"^(xml2js\.(parseString|parseStringPromise)|xml2js\.Parser\(\)\.parseString(Promise)?|sax\.parser|node-expat.*|xml-js\.\w+|xml2json(\.\w+)?)$", cn) and handler(n) and not re.search(r"length|limit|size", ftext(n, u)) and re.search(r"xml2json|node-expat", cn):
        hit("JS-PAR-05", n, "this parser follows entities")
    if cn.startswith("yaml.") and re.search(r"maxAliasCount\s*:\s*(-1|Infinity)", t):
        hit("JS-PAR-05", n, "the limit for aliases is switched off")
    if re.search(r"^(yaml|js-yaml)\.(parse|load|safeLoad|parseDocument)$", cn) and handler(n) and "maxAliasCount" not in t and cn.startswith("js-yaml") and not re.search(r"\.length\s*[<>]", ftext(n, u)):
        hit("JS-PAR-05", n, "aliases can grow without a limit")
    if name in ("passthrough", "catchall") and re.search(r"zod|\bz\b", look.cname(n.f)) or name == "unknown" and re.search(r"^joi", cn, re.I) and (not n.args or fixed(a) is True):
        hit("JS-PAR-06", n, f"{name}() lets unknown fields pass")
    if name == "transaction" and False:
        pass
    if name in ("query", "execute") and a is not None and re.match(r"\s*(begin|start transaction)", text(a) or "", re.I) or name == "beginTransaction":
        f = ftext(n, u)
        if not re.search(r"rollback", f, re.I):
            hit("JS-SQL-07", n, "rollback is missing")
        elif not re.search(r"catch[\s\S]{0,400}rollback|rollback[\s\S]{0,200}catch|finally[\s\S]{0,300}rollback|if\s*\(\s*(err|error|e)\b[\s\S]{0,200}rollback", f, re.I):
            hit("JS-SQL-07", n, "rollback is not in catch")


def pages(n, cn, name, a, hit, u, look, project):
    if name == "postMessage" and len(n.args) > 1 and text(n.args[1]) == "*" and not re.search(r"Worker|port", look.cname(n.f)):
        hit("JS-BRW-02", n)
    if re.search(r"(^|\.)(local|session)Storage\.setItem$", cn) and a is not None and SECRETNAME.search(re.sub(r"[^\w]", "", (text(a) or ident(a)))) and len(n.args) > 1:
        hit("JS-BRW-03", n, names=[text(a) or ident(a)])
    if name in ("addEventListener", "on") and a is not None and text(a) == "message" or False:
        g = callback(n.args[1]) if len(n.args) > 1 else None
        if g is not None and any(b.role == "dom.message" for b in getattr(g, "pbinds", ())):
            origin(g, n, hit, u)
    if cn in ("ws.Server", "ws.WebSocketServer") and False:
        pass
    if name == "add" and cn == "?cache.add" or name in ("put", "add", "addAll") and re.search(r"caches\.open\(\)|\?cache", look.cname(n.f)) and u.text.find("self.addEventListener") >= 0:
        t = ftext(n, u)
        if name == "put" and not re.search(r"destination|\.(css|js|png|html)|includes\(|startsWith\(|request\.method|/static|assets", t):
            hit("JS-BRW-08", n)
    if name == "write" and cn == "http.res.write" and False:
        pass
    if cn in ("document.createElement",) and a is not None and text(a) == "script" and n.up is not None and n.up.k == "Dtor" and n.up.id.k == "Id":
        nm = n.up.id.name
        m = re.search(rf"\b{re.escape(nm)}\.src\s*=\s*(['\"`])((https?:)?//[^'\"`]+)", ftext(n, u))
        if m and not re.search(rf"\b{re.escape(nm)}\.integrity", ftext(n, u)):
            hit("JS-BRW-05", n, m[2][:80])
    if name in ("replace", "replaceAll") and a is not None and a.k == "Re" and re.search(r"script|<\[\^>\]|on\\w|javascript", a.v, re.I) and re.search(r"<", a.v) and "g" in a.flags + "g":
        if not re.fullmatch(r"<\[\^>\][+*]>", a.v) or re.search(r"innerHTML|dangerously|\.send\(|html", u.text, re.I):
            hit("JS-DOM-09", n)


def origin(g, n, hit, u):
    t = u.text_of(g)
    if not re.search(r"\.origin\b|\.source\s*(!==?|===?)", t):
        if re.search(r"\.data\b|\{\s*data", t):
            hit("JS-BRW-01", n, "origin is never looked at")
    elif re.search(r"\.origin\s*\.\s*(includes|indexOf|startsWith|endsWith|match)\(", t):
        hit("JS-BRW-01", n, "a part of the origin is not enough")


def logs(n, cn, name, a, hit, u, look):
    if re.search(r"(^|\.)\??(log|logger|console|winston|pino|bunyan|log4js|debug|LOG)(\(\))?(\.\w+\(\))*\.(info|warn|error|debug|log|verbose|trace|fatal|dir)$", cn) and n.args:
        for x in n.args:
            for y in walk(x, "Id", "Mem", into=False):
                nm = ident(y)
                if y.k == "Mem" and y.up is not None and y.up.k == "Mem" and y.up.obj is y:
                    continue
                if SECRETNAME.search(nm) and not re.search(r"(length|exists|valid|present|type|name|count|expired|is[A-Z])", nm) and not (y.up is not None and (y.up.k == "Un" and y.up.op in ("!", "typeof") or y.up.k == "Bin" and y.up.op not in ("+",) or y.up.k == "Cond" and y.up.test is y or y.up.k == "Log")) and not (y.up is not None and y.up.k == "Call" and (y.up.f is y or re.search(r"mask|redact|hash|hide", ident(y.up.f), re.I))):
                    hit("JS-LOG-01", n, names=[nm])
                    return
                if look.cname(y) in ("http.req", "http.req.headers", "http.req.body", "process.env") and y.up is n:
                    hit("JS-LOG-01", n, f"{plain_(look.cname(y))} as a whole", [nm])
                    return
        if cn.startswith("console.") and server_code(u) and handler(n):
            hit("JS-LOG-05", n, once="console")
    if re.match(r"http\.res(\.(status|code)\(\))?\.(send|json|end|write)$", cn) and n.args:
        t = u.text_of(a)
        x = strip(a)
        if re.search(r"\b(err|error|e|ex)\.stack\b", t) or x.k == "Id" and re.fullmatch(r"err|error|ex|e", x.name) or re.search(r"\b(err|error|e|ex)\.message\b", t) and re.search(r"\.(query|execute|find|readFile|exec|connect)\(", ftext(n, u)) and re.search(r"catch|if\s*\(\s*err", ftext(n, u)) or x.k == "Obj" and any(p.k == "Prop" and strip(p.value).k == "Id" and re.fullmatch(r"err|error|ex", strip(p.value).name) and p.value.bind is not None and p.value.bind.kind in ("catch", "param") for p in x.props if p.value is not None):
            hit("JS-LOG-02", n)


def plain_(cn):
    return cn.replace("http.", "")


def programs(n, cn, name, a, hit, u, look):
    if not re.match(r"child_process\.(exec|execSync|spawn|spawnSync|execFile|execFileSync)$|^execa(\.\w+)?$|^cross-spawn(\.\w+)?$", cn) or a is None:
        return
    t = begins(a)
    whole = u.text_of(n)
    if re.search(r"(--?pass(word)?[= ]|-p['\"]?\s*[+$]|--token[= ]|PGPASSWORD=|-u\s+\$?\{?\w+:\$?\{?\w*pass|sshpass -p|net use .*pass)", whole, re.I) or len(n.args) > 1 and value(n.args[1]) is not None and value(n.args[1]).k == "Arr" and any(x is not None and re.match(r"--?(p|pass|password|token|secret)(=|$)", begins(x)) for x in value(n.args[1]).items):
        hit("JS-CMD-05", n)
    prog = (text(a) or t).split(" ")[0]
    if prog and re.fullmatch(r"(\.{1,2}/)?[\w.-]+(\.exe)?", prog) and (re.search(r"sudo|setuid|root|admin", ftext(n, u)) or prog.startswith(".")) and not prog.startswith("node"):
        hit("JS-CMD-03", n, prog, [prog])
    if name in ("exec", "execFile", "spawn") and cn.startswith("child_process"):
        cb = callback(n.args[-1]) if n.args and strip(n.args[-1]).k in ("Fn",) else None
        if name in ("exec", "execFile") and n.up is not None and n.up.k == "Expr" and cb is None:
            hit("JS-CMD-06", n, "nobody hears that it failed")
        elif name == "spawn" and n.up is not None and n.up.k == "Expr":
            hit("JS-CMD-06", n, "nobody hears that it failed")
    if name == "spawnSync" and n.up is not None and n.up.k == "Expr":
        hit("JS-CMD-06", n, "spawnSync does not throw; status and error are in its result")


def v_New(n, hit, u, look, project):
    cn = look.cname(n.f)
    a = strip(n.args[0]) if n.args else None
    if cn in ("ws.Server", "ws.WebSocketServer", "WebSocketServer") or cn == "ws.Server":
        o = value(a) if a is not None else None
        t = u.text
        if (o is None or prop(o, "verifyClient") is None) and not re.search(r"\.origin\b|headers\.origin|headers\[['\"]origin|authenticate|verify\(|authorization|token", t):
            hit("JS-BRW-07", n)
        if o is None or prop(o, "maxPayload") is None:
            hit("JS-NET-05", n, "maxPayload is 100 MB")
    elif cn == "socket.io.Server" or cn == "socket.io" and False:
        o = value(n.args[-1]) if n.args else None
        c = value(prop(o, "cors")) if o is not None and prop(o, "cors") is not None else None
        if c is not None and c.k == "Obj" and fixed(prop(c, "origin")) in ("*", True):
            hit("JS-BRW-07", n, "cors origin *")
    elif cn in ("WebSocket", "EventSource") and a is not None and re.match(r"(ws|http)://", begins(a)) and not local(begins(a)):
        hit("JS-NET-07", n, begins(a)[:60])
    elif cn == "Function" and False:
        pass
    elif cn in ("DOMParser",) and False:
        pass


def v_Debugger(n, hit, u, look, project):
    hit("JS-LOG-03", n)


def v_Str(n, hit, u, look, project):
    v = n.v
    if len(v) > 15 and KEYLIKE.search(v) and not re.search(r"EXAMPLE|example|xxxx", v):
        hit("JS-SEC-01", n)
    m = re.search(r"\w+://([^/\s:@'\"]+):([^/\s@'\"$<>{}]{3,})@[\w.-]", v)
    if m and not re.fullmatch(r"(x+|\*+|pass(word)?|pwd|secret|token|user|<.*|\$.*|%.*|example)", m[2], re.I):
        hit("JS-SEC-04", n)
    if weak_csp(v) and re.search(r"(script|default)-src", v) and not (n.up is not None and n.up.k == "Call"):
        hit("JS-BRW-06", n, weak_csp(v))
    if re.search(r"^https?://(www\.)?(example|test|localhost)[\w.]*/(backdoor|debug|admin)", v):
        hit("JS-LOG-03", n)


def v_Tpl(n, hit, u, look, project):
    if n.texts and KEYLIKE.search("".join(n.texts)):
        hit("JS-SEC-01", n)


def v_Mem(n, hit, u, look, project):
    if n.computed or n.up is None:
        return
    d = dotted(n)
    if d and re.fullmatch(r"(process\.env|import\.meta\.env)\.(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|NUXT_PUBLIC_|PUBLIC_|GATSBY_|VUE_APP_)\w*(SECRET|PASSWORD|PRIVATE|TOKEN|API_?KEY|CREDENTIAL)\w*", d) and not re.search(r"PUBLISHABLE|SITE_?KEY|MAPS|PUBLIC_KEY|FIREBASE|ANON", d):
        hit("JS-BRW-09", n, names=[n.prop])
    if n.prop == "remoteAddress" and False:
        pass


def v_Jsx(n, hit, u, look, project):
    at = {a.name: a for a in n.attrs if a.k == "Attr"}
    if n.tag == "a" and "target" in at and text(at["target"].value) == "_blank" and "href" in at and (text(at["href"].value) is None or re.match(r"https?:", text(at["href"].value))):
        rel = text(at["rel"].value) if "rel" in at else ""
        if rel is not None and not re.search(r"noopener|noreferrer", rel) and re.search(r"opener", rel):
            hit("JS-BRW-04", n)
    if n.tag == "iframe" and "sandbox" in at:
        s = text(at["sandbox"].value) or ""
        if "allow-scripts" in s and "allow-same-origin" in s:
            hit("JS-BRW-10", n)
    if n.tag == "script" and "src" in at and re.match(r"(https?:)?//", text(at["src"].value) or "") and "integrity" not in at:
        hit("JS-BRW-05", n, text(at["src"].value)[:80])


# ---------------------------------------------------------------- the routes of a server
def routes(hit, u, look, project):
    """Which address has a check before it."""
    info = getattr(project, "guard_info", None)
    if info is None:
        every = "\n".join(v.text for v in project.units if v.host is None)
        info = project.guard_info = {"limit": re.search(r"express-rate-limit|rate-limiter-flexible|@fastify/rate-limit|koa-ratelimit|ThrottlerModule|express-slow-down|rateLimit\(", every) is not None, "helmet": re.search(r"\bhelmet\b|koa-helmet|@fastify/helmet", every) is not None, "csrf": re.search(r"csurf|csrf|xsrf|sameSite|lusca|doubleCsrf", every, re.I) is not None,
                                          "session": re.search(r"express-session|cookie-session|koa-session|\.cookie\(|cookies\.set", every) is not None, "any_guard": re.search(r"passport|jsonwebtoken|express-jwt|isAuthenticated|requireAuth|authenticate|express-session|authorization", every, re.I) is not None}
    guarded_from = None
    first_open = None
    for n in walk(u.tree, "Call"):
        cn = look.cname(n.f)
        if n.f.k != "Mem" or n.f.computed or not re.search(r"express|fastify|router|koa|polka|restify|\?app|\?server|\?router", cn, re.I):
            continue
        name = n.f.prop
        if name == "use":
            t = " ".join(u.text_of(x, 200) for x in n.args if x.k != "Fn") + " ".join(u.text_of(callback(x), 600) for x in n.args if callback(x) is not None and x.k == "Fn")
            path = text(n.args[0]) if n.args and text(n.args[0]) is not None and strip(n.args[0]).k == "Str" else None
            if GUARDS.search(t) and not re.search(r"session\(\s*\{|expressSession|cookieParser|csrf", t) or re.search(r"isAuthenticated|req\.user\b", t):
                if guarded_from is None and (path is None or path == "/"):
                    guarded_from = n
                    if first_open is not None and re.search(r"auth|login|jwt|protect", t, re.I):
                        hit("JS-ACC-14", first_open, f"the check begins in line {n.line}")
            continue
        if name not in WRITES | {"get"} or len(n.args) < 2:
            continue
        path = text(n.args[0])
        if path is None and strip(n.args[0]).k != "Re" or path is not None and not path.startswith(("/", "*")):
            continue
        path = path or ""
        before = n.args[1:-1]
        h = callback(n.args[-1])
        body = project.look_of(h).unit.text_of(h) if h is not None else ""
        checks_ = " ".join(u.text_of(x) for x in before) + " " + re.sub(r"console\.\w+\([^)]*\)", "", body)
        has = bool(GUARDS.search(" ".join(u.text_of(x) for x in before))) or bool(re.search(r"req(uest)?\.(user|session|isAuthenticated|auth)|jwt\.verify|verify\w*\(|authorization|authenticate|hasPermission|checkRole|can\(|requireAuth|getServerSession|\bauth\(|x-api-key|apiKey|res(ponse)?\.locals\.user", checks_, re.I)) or guarded_from is not None and guarded_from.start < n.start
        writes = name in WRITES and name != "all" or re.search(r"\.(save|insert\w*|update\w*|delete\w*|remove|destroy|write\w*|unlink|exec)\(", body)
        if not has and writes and name in WRITES and not OPENPATH.search(path) and body:
            hit("JS-ACC-01", n, f"{name.upper()} {path}", [path])
        if not has and first_open is None and name in WRITES and not OPENPATH.search(path):
            first_open = n
        if re.search(r"log-?in|signin|password|otp|token|reset", path, re.I) and name in ("post",) and not info["limit"]:
            hit("JS-NET-11", n, path, [path])
        if name in ("post",) and re.search(r"log-?in|signin", path, re.I) and re.search(r"req\.session\.\w+\s*=", body) and "regenerate" not in body:
            hit("JS-ACC-07", n, path)
        if has and h is not None and not re.search(r"admin|role|owner|tenant|req\.user\.(id|_id|sub)|userId|createdBy|session\.user\.(id|_id)|\.user\b[\s\S]{0,60}(===|!==)", " ".join(u.text_of(x) for x in before) + body, re.I):
            m = re.search(r"\.(findById\w*|findByPk|findUnique|findOne|deleteOne|updateOne|findByIdAndUpdate|destroy|delete)\(\s*(req\.(params|query|body)\.\w+|\{[^}]*req\.(params|query|body)\.\w*id\w*)", body, re.I)
            if m:
                hit("JS-ACC-10", n, f"{name.upper()} {path}", [path])


def whole(hit, u, look, project):
    info = getattr(project, "guard_info", {})
    app = next((n for n in walk(u.tree, "Call") if look.cname(n) == "express()"), None)
    if app is not None:
        if not info.get("helmet") and "x-powered-by" not in u.text and re.search(r"\.listen\(", u.text):
            hit("JS-FRM-01", app)
        if info.get("session") and not info.get("csrf") and any(re.search(r"\.(post|put|delete|patch)\(\s*['\"]/", v.text) for v in project.units):
            hit("JS-ACC-08", app, "no token and no sameSite was found")
        t = u.text
        if re.search(r"\.set\(\s*['\"]view engine", t) and not re.search(r"Content-Security-Policy|contentSecurityPolicy|helmet", t, re.I) and not info.get("helmet"):
            hit("JS-BRW-06", app, "no policy was found")

VISIT = {k[2:]: v for k, v in list(globals().items()) if k.startswith("v_")}
del role_of, jsmodel
