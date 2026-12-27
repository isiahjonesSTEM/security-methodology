"""Reads files that describe or record an application, and turns what stands out into questions. It opens files only. It never connects, sends or runs anything.

Each question names the checks that it belongs to. A pattern is not a defect, and no pattern is no proof.
"""
import base64
import json
import os
import re
import time
import xml.etree.ElementTree as ET

import plain_yaml as Y


class NotRead(Exception):
    """A file that is not one of the kinds below, or that cannot be read whole."""


LIMIT = 60_000_000
VERBS = ("get", "put", "post", "delete", "options", "head", "patch", "trace", "query")
CHANGES = ("put", "post", "delete", "patch")
ACTS = re.compile(r"(?i)(?:^|[/_.\-]|(?<=[a-z]))(set(?!tings)|write|start|stop|open|close|reset|bypass|override|force|acknowledge|ack|command|cmd|control|trip|enable|disable|load|download|upload|reboot|restart|delete|setpoint|unlock|release|shutdown|firmware|update)(?=$|[/_.\-A-Z{?])")
SECRET_NAME = re.compile(r"(?i)(pass(word|wd|phrase)?|secret|token|api[-_]?key|private[-_]?key|credential|access[-_]?key|client[-_]?secret|session(id)?)$")
SECRET = re.compile(r"""(?ix)(?:-----BEGIN\ [A-Z ]*PRIVATE\ KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}|\bxox[abp]-[A-Za-z0-9-]{20,}|(?:password|passwd|pwd|secret|api[_-]?key|token)["']?\s*[:=]\s*["']?(?!\s*(?:null|none|true|false|changeme\b)?\s*["']?\s*$)(?![<${%*])[^\s"'<>{}$]{6,})""")
LEAK = re.compile(r"(?i)(Traceback \(most recent call last\)|at [\w.$]+\([\w]+\.java:\d+\)|System\.\w+Exception|SQLSTATE\[|ORA-\d{5}|Unclosed quotation mark|You have an error in your SQL syntax|Stack trace:|Fatal error: .* on line \d+)")
IP = re.compile(r"\b(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+)\b")
hide = lambda t: re.sub(r"[^\s=:\"']{4,}$", "***", str(t)[:60])


class Found:
    def __init__(self):
        self.rows, self.routes, self.seen, self.kinds = [], {}, {}, []

    def hit(self, checks, place, text):
        self.rows.append((checks.split(), place, text))


def tag(e):
    return e.tag.rpartition("}")[2]


# ---------- API descriptions
def ref(doc, x, deep=0):
    while isinstance(x, dict) and "$ref" in x and deep < 20:
        p, deep = str(x["$ref"]), deep + 1
        if not p.startswith("#/"):
            return {}
        x = doc
        for k in p[2:].split("/"):
            x = x.get(k.replace("~1", "/").replace("~0", "~"), {}) if isinstance(x, dict) else {}
    return x if isinstance(x, dict) else {}


def openapi(d, f, out):
    out.kinds.append("api")
    schemes = (d.get("components") or {}).get("securitySchemes") or d.get("securityDefinitions") or {}
    urls = [s.get("url", "") for s in d.get("servers") or [] if isinstance(s, dict)] + [f"{s}://{d.get('host', '')}" for s in d.get("schemes") or []]
    for u in urls:
        if u.startswith("http://"):
            out.hit("ASVS:12.2.1 API:API8:2023 ASVS:4.1.2", f, f"The server {u} is plain HTTP")
    for n, s in schemes.items():
        s = ref(d, s)
        if s.get("type") == "http" and str(s.get("scheme", "")).lower() == "basic" or s.get("type") == "basic":
            out.hit("API:API2:2023 ASVS:13.2.1", f, f"The login {n} sends name and password with each call")
        if s.get("type") == "apiKey" and s.get("in") == "query":
            out.hit("ASVS:14.2.1 API:API2:2023", f, f"The access key {n} stands in the URL, so it lands in logs")
        flows = s.get("flows") or ({s.get("flow"): s} if s.get("flow") else {})
        for k in flows:
            if k in ("implicit", "password"):
                out.hit("ASVS:10.4.4", f, f"The login {n} uses the {k} flow, which is no longer allowed")
        for k, fl in flows.items():
            for u in ("authorizationUrl", "tokenUrl"):
                if isinstance(fl, dict) and str(fl.get(u, "")).startswith("http://"):
                    out.hit("ASVS:12.2.1", f, f"{u} of {n} is plain HTTP")
    if not schemes:
        out.hit("API:API2:2023 ASVS:8.1.1", f, "The description names no login at all")
    everywhere = d.get("security")
    base = str(d.get("basePath") or "").rstrip("/") if "swagger" in d else ""
    for path, item in (d.get("paths") or {}).items():
        item = ref(d, item)
        for verb in [v for v in VERBS if v in item]:
            op = item[verb] or {}
            place = f"{f}: {verb.upper()} {path}"
            sec = op.get("security", everywhere)
            out.routes[f"{verb.upper()} {base}{path}"] = f
            open_ = sec is None or sec == [] or any(x == {} for x in sec if isinstance(sec, list))
            acts = verb in CHANGES or ACTS.search(path) or ACTS.search(str(op.get("operationId", "")))
            if open_:
                out.hit("API:API2:2023 API:API5:2023 ASVS:8.2.1", place, ("**It changes something, and anybody may call it** without a login" if acts else "Anybody may call it without a login") + ". Is that meant?")
            elif not {"401", "403"} & {str(k) for k in op.get("responses") or {}}:
                out.hit("ASVS:8.1.1", place, "It needs a login, but the description does not say what a caller without the right gets (401, 403)")
            if verb == "get" and ACTS.search(path) and not re.search(r"(?i)(status|state|list|history|log)", path):
                out.hit("ASVS:3.5.3", place, "A reading method on something that sounds like a command. Does it change anything?")
            params = [ref(d, p) for p in (item.get("parameters") or []) + (op.get("parameters") or [])]
            for p in params:
                n, sc = str(p.get("name", "")), ref(d, p.get("schema") or p)
                if p.get("in") == "query" and SECRET_NAME.search(n):
                    out.hit("ASVS:14.2.1", place, f"The secret {n} stands in the URL")
                if p.get("in") == "path" and re.search(r"(?i)(id|uuid|key|number|unit|tenant|site|device)$", n):
                    out.hit("API:API1:2023 ASVS:8.2.2", place, f"{n} chooses an object. Is each caller held to its own?")
                limits(d, sc, n, place, out)
                if verb == "get" and re.search(r"(?i)^(limit|size|count|page_?size|per_?page|top|first)$", n) and "maximum" not in sc:
                    out.hit("API:API4:2023 ASVS:2.4.1", place, f"{n} has no largest value")
            body = ref(d, op.get("requestBody"))
            shapes = [c.get("schema") for c in (body.get("content") or {}).values() if isinstance(c, dict)] + [p.get("schema") for p in params if p.get("in") == "body"]
            for kind in (body.get("content") or {}):
                if "multipart" in kind or "octet-stream" in kind:
                    out.hit("ASVS:5.2.1 ASVS:5.2.2 ASVS:5.1.1", place, "It takes files. Which types and sizes, and what happens to them?")
                if "xml" in kind:
                    out.hit("ASVS:1.5.1", place, "It takes XML. Are external entities off?")
            for sc in shapes:
                walk(d, sc, "", place, out, 0)
    return out


def limits(d, sc, n, place, out):
    t = sc.get("type")
    t = t[0] if isinstance(t, list) and t else t
    if t in ("number", "integer") and not ({"minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "enum", "const"} & set(sc)):
        out.hit("ASVS:2.2.1", place, f"The number {n} has no smallest or largest value")
    if t == "string" and not ({"maxLength", "enum", "const", "pattern"} & set(sc)) and sc.get("format") not in ("date", "date-time", "uuid", "ipv4", "ipv6", "email", "binary"):
        out.hit("ASVS:2.2.1", place, f"The text {n} has no length, list or pattern")


def walk(d, sc, n, place, out, deep):
    sc = ref(d, sc)
    if deep > 4 or not sc:
        return
    for x in (sc.get("allOf") or []) + (sc.get("oneOf") or []) + (sc.get("anyOf") or []):
        walk(d, x, n, place, out, deep + 1)
    if sc.get("properties"):
        if sc.get("additionalProperties", True) is not False and "allOf" not in sc and not deep:
            out.hit("ASVS:15.3.3 API:API3:2023", place, "Fields that are not described are not refused. What if a caller adds role, owner or limit?")
        for k, x in sc["properties"].items():
            y = ref(d, x)
            if y.get("readOnly"):
                continue
            if re.search(r"(?i)^(is_?admin|role|roles|owner|permission|permissions|tenant|tenant_?id|approved|safety|bypass|privilege)$", k):
                out.hit("ASVS:15.3.3 API:API3:2023", place, f"The caller can send the field {k}. Who may set it?")
            walk(d, y, k, place, out, deep + 1)
    elif sc.get("type") == "array":
        if "maxItems" not in sc:
            out.hit("API:API4:2023", place, f"The list {n or 'in the body'} has no largest size")
        walk(d, sc.get("items"), n + "[]", place, out, deep + 1)
    elif n:
        limits(d, sc, n, place, out)


def asyncapi(d, f, out):
    out.kinds.append("mqtt")
    for n, s in (d.get("servers") or {}).items():
        s = ref(d, s)
        p = str(s.get("protocol", ""))
        if p in ("mqtt", "ws", "amqp", "kafka", "stomp", "nats", "http", "redis"):
            out.hit("ASVS:12.3.1 ISVS:4.1.1", f, f"The server {n} speaks {p} without TLS")
        if not s.get("security"):
            out.hit("ISVS:4.2.2 ASVS:13.2.1", f, f"The server {n} names no login")
    for n, c in (d.get("channels") or {}).items():
        out.routes[f"CHANNEL {ref(d, c).get('address') or n}"] = f
        if ACTS.search(n) or ACTS.search(str(ref(d, c).get("address", ""))):
            out.hit("ISVS:4.2.2 PLANT:SCADA-4", f"{f}: {n}", "The channel sounds like a command. Which identities may publish to it, and does the receiver check range, rate and age?")


def graphql(t, f, out):
    out.kinds.append("graphql")
    t = re.sub(r'""".*?"""|"[^"\n]*"|#[^\n]*', "", t, flags=re.S)
    for kind, body in re.findall(r"\btype\s+(Query|Mutation|Subscription)\b[^{]*\{(.*?)\n\}", t, re.S):
        for n, args, rest in re.findall(r"^\s*(\w+)\s*(\([^)]*\))?\s*:\s*([^\n]+)", body, re.M):
            out.routes[f"{kind.upper()} {n}"] = f
            place = f"{f}: {kind} {n}"
            if not re.search(r"@\w*(auth|role|access|permission|require)\w*", rest, re.I):
                out.hit("API:API5:2023 ASVS:8.2.1" if kind != "Query" else "API:API1:2023 ASVS:8.2.2", place, "The schema names no rule for who may use it. Where is it checked?")
            if re.search(r"\bID\b", args or ""):
                out.hit("API:API1:2023 ASVS:8.2.2", place, "An ID chooses the object. Is each caller held to its own?")
            if "[" in rest and not re.search(r"\b(first|last|limit|top)\b", args or ""):
                out.hit("ASVS:4.3.1 API:API4:2023", place, "It returns a list without a limit")
    out.hit("ASVS:4.3.1 ASVS:4.3.2", f, "Is there a limit for depth and cost of a query, and who gets the schema in production?")


def proto(t, f, out):
    out.kinds.append("api")
    t = re.sub(r"//[^\n]*|/\*.*?\*/", "", t, flags=re.S)
    for s, body in re.findall(r"\bservice\s+(\w+)\s*\{(.*?)\n\}", t, re.S):
        for m, a, b in re.findall(r"\brpc\s+(\w+)\s*\(([^)]*)\)\s*returns\s*\(([^)]*)\)", body):
            out.routes[f"RPC {s}/{m}"] = f
            if ACTS.search(re.sub(r"(?<=[a-z])(?=[A-Z])", "_", m)):
                out.hit("API:API5:2023 ASVS:8.2.1", f"{f}: {s}/{m}", "It sounds like a command. A proto file does not say who may call it. Where is it checked?")
            if "stream" in a:
                out.hit("API:API4:2023", f"{f}: {s}/{m}", "The caller sends a stream. What ends it, and what limits it?")
    if re.search(r"ServerReflection|reflection\.v1", t):
        out.hit("ASVS:13.4.5", f, "The server tells its interfaces to anybody (reflection)")


# ---------- recordings of a browser or a proxy
def har(d, f, out):
    out.kinds.append("web")
    hosts, done = {}, set()

    def once(checks, place, text, key=None):
        if (key or text, place) not in done:
            done.add((key or text, place))
            out.hit(checks, place, text)
    for e in d["log"].get("entries") or []:
        q, r = e.get("request") or {}, e.get("response") or {}
        m = re.match(r"(https?|wss?)://([^/?#]+)([^?#]*)(\?[^#]*)?", q.get("url", ""))
        if not m:
            continue
        scheme, host, path, query = m[1], m[2], m[3] or "/", m[4] or ""
        verb, place = str(q.get("method", "GET")).upper(), f"{f}: {host}"
        out.seen.setdefault(f"{verb} {path}", f)
        rh = [(h["name"].lower(), str(h.get("value", ""))) for h in r.get("headers") or [] if h.get("name")]
        qh = {h["name"].lower(): str(h.get("value", "")) for h in q.get("headers") or [] if h.get("name")}
        h = dict(rh)
        page = "text/html" in h.get("content-type", "") or "text/html" in str((r.get("content") or {}).get("mimeType", ""))
        if scheme in ("http", "ws"):
            once("ASVS:12.2.1 ASVS:12.3.1", place, "Traffic without TLS" + (", with a login in it" if {"authorization", "cookie"} & set(qh) else ""))
        for x in re.findall(r"[?&]([^=&]+)=([^&]+)", query):
            if SECRET_NAME.search(x[0]):
                once("ASVS:14.2.1", f"{f}: {verb} {host}{path}", f"The secret {x[0]} stands in the URL")
        if verb == "GET" and ACTS.search(path) and not re.search(r"(?i)(status|state|list|history|log|\.(js|css|png|svg|woff2?))", path):
            once("ASVS:3.5.3", f"{f}: GET {host}{path}", "A reading method on something that sounds like a command. Does it change anything?")
        if verb.lower() in CHANGES and scheme.startswith("http") and "cookie" in qh and not any(re.search(r"csrf|xsrf|requested-with|requestverification", k) for k in qh) and "authorization" not in qh:
            once("ASVS:3.5.1 WSTG:WSTG-SESS-05", f"{f}: {verb} {host}{path}", "It changes something with only a cookie as proof. Could a foreign page send it?")
        if page and int(r.get("status") or 0) < 400:
            hosts.setdefault(host, []).append((scheme, h))
        for k, v in rh:
            if k == "set-cookie":
                for c in v.split("\n"):
                    cookie(c, place, once)
        if h.get("access-control-allow-origin") == "*" and h.get("access-control-allow-credentials", "").lower() == "true" or qh.get("origin") and h.get("access-control-allow-origin") == qh["origin"] and h.get("access-control-allow-credentials", "").lower() == "true" and host not in qh["origin"]:
            once("ASVS:3.4.2 WSTG:WSTG-CLNT-07", place, "Another origin may read answers together with the login. Is that origin on a list?")
        for k in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
            if re.search(r"\d+\.\d+", h.get(k, "")):
                once("ASVS:13.4.6 WSTG:WSTG-INFO-02", place, f"The header {k} shows a version", k)
        text = str((r.get("content") or {}).get("text") or "")[:300_000]
        if LEAK.search(text):
            once("ASVS:16.5.1 WSTG:WSTG-ERRH-02", f"{f}: {verb} {host}{path}", "The answer shows the inside of the program in an error")
        if "json" in h.get("content-type", ""):
            for k in dict.fromkeys(re.findall(r'"((?:\w*(?:password|passwd|secret|private_?key))\w*)"\s*:\s*"[^"]{4,}"', text, re.I)):
                once("API:API3:2023 ASVS:15.3.1", f"{f}: {verb} {host}{path}", f"The answer has a field {k}. Does the caller need it?")
        auth = qh.get("authorization", "")
        if auth.lower().startswith("basic "):
            once("ASVS:13.2.1 API:API2:2023", place, "Name and password travel with each call (Basic)")
        for t in dict.fromkeys(re.findall(r"\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]*", auth + " " + qh.get("cookie", "") + " " + query)):
            jwt(t, place, once)
        if re.search(r"private|no-store", h.get("cache-control", "")) is None and "json" in h.get("content-type", "") and ({"authorization", "cookie"} & set(qh)):
            once("ASVS:14.3.2", place, "Answers after a login may be kept by the browser (no Cache-Control: no-store)")
        if verb in ("TRACE", "TRACK") and int(r.get("status") or 0) < 400:
            once("ASVS:13.4.4", place, f"{verb} works")
    for host, pages in hosts.items():
        place, tls = f"{f}: {host}", any(s == "https" for s, _ in pages)
        lack = lambda name: [h for _, h in pages if name not in h]
        if tls and lack("strict-transport-security"):
            out.hit("ASVS:3.4.1 WSTG:WSTG-CONF-07", place, "Pages without Strict-Transport-Security")
        for _, h in pages:
            age = re.search(r"max-age=(\d+)", h.get("strict-transport-security", ""))
            if age and int(age[1]) < 31536000:
                once("ASVS:3.4.1", place, "Strict-Transport-Security for less than a year")
            csp = h.get("content-security-policy", "")
            if "unsafe-inline" in csp and "nonce-" not in csp and "sha256-" not in csp or "unsafe-eval" in csp:
                once("ASVS:3.4.3", place, "The content policy allows inline script or eval")
        for name, ids, text in (("content-security-policy", "ASVS:3.4.3 ASVS:3.4.6 WSTG:WSTG-CLNT-09", "Pages without a Content-Security-Policy, so another site may also frame them"), ("x-content-type-options", "ASVS:3.4.4", "Pages without X-Content-Type-Options: nosniff"), ("referrer-policy", "ASVS:3.4.5", "Pages without a Referrer-Policy")):
            if lack(name):
                out.hit(ids, place, text)


def cookie(c, place, once):
    n, _, rest = c.partition("=")
    flags = {x.strip().split("=")[0].lower() for x in rest.split(";")[1:]}
    n = n.strip()
    if not n:
        return
    if "secure" not in flags:
        once("ASVS:3.3.1 WSTG:WSTG-SESS-02", place, f"The cookie {n} may travel without TLS (no Secure)")
    if re.search(r"(?i)sess|sid|auth|token|jwt|login", n) and "httponly" not in flags and not re.search(r"(?i)csrf|xsrf", n):
        once("ASVS:3.3.4 WSTG:WSTG-SESS-02", place, f"Scripts can read the cookie {n} (no HttpOnly)")
    if "samesite" not in flags:
        once("ASVS:3.3.2 WSTG:WSTG-SESS-02", place, f"The cookie {n} does not say when other sites may send it (no SameSite)")


def jwt(t, place, once):
    part = lambda x: json.loads(base64.urlsafe_b64decode(x + "=" * (-len(x) % 4)))
    try:
        head, body = map(part, t.split(".")[:2])
    except (ValueError, UnicodeDecodeError):
        return
    if str(head.get("alg", "")).lower() == "none" or not t.split(".")[2]:
        once("ASVS:9.1.1 ASVS:9.1.2", place, "A token without a signature is in use")
    if {"jku", "x5u", "jwk"} & set(head):
        once("ASVS:9.1.3", place, "The token says where its key is. Is that place on a list?")
    if "exp" not in body:
        once("ASVS:9.2.1", place, "The token has no end")
    elif isinstance(body.get("iat"), (int, float)) and isinstance(body["exp"], (int, float)) and body["exp"] - body["iat"] > 86400:
        once("ASVS:9.2.1 NHI:NHI7:2025", place, f"The token lives {(body['exp'] - body['iat']) / 86400:.0f} days")
    if "aud" not in body:
        once("ASVS:9.2.3", place, "The token does not say for whom it is (aud)")
    for k in body:
        if SECRET_NAME.search(k):
            once("ASVS:14.1.1", place, f"The token holds {k}, and anybody can read it")


# ---------- containers, clusters, pipelines, brokers, servers
def dockerfile(t, f, out):
    out.kinds.append("container")
    t = re.sub(r"\\\r?\n", " ", t)
    user, final, stages = None, None, set()
    for line in t.splitlines():
        m = re.match(r"\s*(\w+)\s+(.*)", line)
        if not m or line.strip().startswith("#"):
            continue
        op, a = m[1].upper(), m[2].strip()
        if op == "FROM":
            img = re.sub(r"--platform=\S+\s+", "", a).split()
            if img[0] not in stages and "$" not in img[0]:
                image(img[0], f, out)
            stages |= {img[2]} if len(img) > 2 and img[1].upper() == "AS" else set()
            user, final = None, img[0]
        elif op == "USER":
            user = a.split(":")[0]
        elif op in ("ENV", "ARG") and any(SECRET_NAME.search(k) and v.strip("\"'") for k, v in re.findall(r"(\w+)[= ]+(\S+)", a)):
            out.hit("DOCKER:D06 ASVS:13.3.1", f, f"{op} puts a secret into the image: {hide(a)}")
        elif op == "ADD" and re.match(r"https?://", a):
            out.hit("DOCKER:D08 SCVS:4.13", f, f"ADD fetches {a.split()[0][:80]} without a check of its hash")
        elif op == "RUN" and re.search(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh\b", a):
            out.hit("DOCKER:D08 CICD:CICD-SEC-3", f, "RUN pipes a download into a shell")
        elif op == "RUN" and re.search(r"(curl\s[^|;&]*(-k\b|--insecure)|--no-check-certificate|--trusted-host|strict-ssl\s+false)", a):
            out.hit("SCVS:4.16 ASVS:12.3.2", f, "RUN switches off the check of a certificate")
    if final and user in (None, "root", "0"):
        out.hit("DOCKER:D01 K8S:K01:2025", f, "The container runs as root")


def image(name, place, out):
    if "@sha256:" in name or name == "scratch":
        return
    v = name.rsplit("/", 1)[-1].partition(":")[2]
    if v in ("", "latest"):
        out.hit("DOCKER:D08 DOCKER:D02 SCVS:5.6", place, f"The image {name} has no fixed version")


def compose(d, f, out):
    out.kinds.append("container")
    for n, s in (d.get("services") or {}).items():
        if not isinstance(s, dict):
            continue
        place = f"{f}: {n}"
        if s.get("image"):
            image(str(s["image"]), place, out)
        if s.get("privileged") is True:
            out.hit("DOCKER:D05 PLANT:VIRT-2", place, "The container is privileged: it can reach the host")
        for k in ("network_mode", "pid", "ipc"):
            if s.get(k) == "host":
                out.hit("DOCKER:D03 PLANT:VIRT-2", place, f"It shares {k.split('_')[0]} with the host")
        for x in s.get("volumes") or []:
            src = str(x.get("source", "") if isinstance(x, dict) else str(x).split(":")[0])
            if "docker.sock" in src or src in ("/", "/etc", "/root", "/var/run", "/proc", "/sys"):
                out.hit("DOCKER:D05 PLANT:VIRT-2", place, f"It gets {src} of the host")
        for x in s.get("ports") or []:
            x = str(x.get("published", "") if isinstance(x, dict) else x)
            if x.count(":") == 1 or x.startswith("0.0.0.0"):
                out.hit("DOCKER:D03 ASVS:13.4.5", place, f"Port {x} is open on every network of the host. Is that meant?")
        env = s.get("environment") or {}
        env = env if isinstance(env, dict) else dict((str(e).split("=", 1) + [""])[:2] for e in env)
        for k, v in env.items():
            if SECRET_NAME.search(str(k)) and v and not str(v).startswith("$"):
                out.hit("DOCKER:D06 ASVS:13.3.1", place, f"The secret {k} stands in the file")
        lim = ((s.get("deploy") or {}).get("resources") or {}).get("limits") or {}
        if not (s.get("mem_limit") or lim.get("memory")) or not (s.get("cpus") or lim.get("cpus")):
            out.hit("DOCKER:D07 PLANT:VIRT-1", place, "No limit for memory and processor. What does it take from the others?")


def pods(d):
    k, sp = d.get("kind"), d.get("spec") or {}
    if k == "Pod":
        return sp
    if k == "CronJob":
        sp = ((sp.get("jobTemplate") or {}).get("spec")) or {}
    return ((sp.get("template") or {}).get("spec")) if k in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet", "ReplicationController") else None


def kubernetes(docs, f, out):
    out.kinds.append("kubernetes")
    spaces, policies = set(), set()
    for d in docs:
        k, meta = d.get("kind"), d.get("metadata") or {}
        place = f"{f}: {k} {meta.get('name', '?')}"
        p = pods(d)
        if p:
            spaces.add(meta.get("namespace") or "default")
            for h in ("hostNetwork", "hostPID", "hostIPC"):
                if p.get(h) is True:
                    out.hit("K8S:K01:2025 PLANT:VIRT-2", place, f"{h}: it shares this with the host")
            for v in p.get("volumes") or []:
                if isinstance(v, dict) and v.get("hostPath"):
                    out.hit("K8S:K01:2025 PLANT:VIRT-2", place, f"It gets {(v['hostPath'] or {}).get('path')} of the host")
            if p.get("automountServiceAccountToken") is not False:
                out.hit("K8S:K02:2025 NHI:NHI5:2025", place, "It gets a token for the cluster. Does it need one?")
            top = p.get("securityContext") or {}
            for c in (p.get("containers") or []) + (p.get("initContainers") or []):
                w, s = f"{place}, {c.get('name')}", c.get("securityContext") or {}
                image(str(c.get("image", "")), w, out)
                if s.get("privileged") is True:
                    out.hit("K8S:K01:2025 PLANT:VIRT-2", w, "The container is privileged: it can reach the host")
                if s.get("runAsNonRoot", top.get("runAsNonRoot")) is not True and not s.get("runAsUser", top.get("runAsUser")):
                    out.hit("K8S:K01:2025 DOCKER:D01", w, "Nothing stops it from running as root")
                if s.get("allowPrivilegeEscalation") is not False:
                    out.hit("K8S:K01:2025", w, "It may gain more rights (allowPrivilegeEscalation)")
                if s.get("readOnlyRootFilesystem") is not True:
                    out.hit("K8S:K01:2025 DOCKER:D09", w, "Its files can be changed while it runs")
                lim = (c.get("resources") or {}).get("limits") or {}
                if not lim.get("memory") or not lim.get("cpu"):
                    out.hit("CNAS:CNAS-9 PLANT:VIRT-1", w, "No limit for memory and processor. What does it take from the others?")
                for e in c.get("env") or []:
                    if isinstance(e, dict) and SECRET_NAME.search(str(e.get("name", ""))) and e.get("value"):
                        out.hit("K8S:K03:2025 ASVS:13.3.1", w, f"The secret {e['name']} stands in the file")
        elif k == "Secret" and (d.get("data") or d.get("stringData")):
            out.hit("K8S:K03:2025 ASVS:13.3.1", place, "A secret stands in a file. Base64 protects nothing")
        elif k in ("Role", "ClusterRole"):
            for r in d.get("rules") or []:
                if "*" in (r.get("verbs") or []) or "*" in (r.get("resources") or []):
                    out.hit("K8S:K02:2025", place, "A role with * for actions or things")
                if "secrets" in (r.get("resources") or []) and {"get", "list", "watch", "*"} & set(r.get("verbs") or []):
                    out.hit("K8S:K03:2025 ASVS:13.3.2", place, "The role reads secrets")
        elif k == "ClusterRoleBinding" and (d.get("roleRef") or {}).get("name") == "cluster-admin":
            out.hit("K8S:K02:2025", place, f"cluster-admin for {', '.join(str(s.get('name')) for s in d.get('subjects') or [])}")
        elif k == "NetworkPolicy":
            policies.add(meta.get("namespace") or "default")
        elif k == "Service" and (d.get("spec") or {}).get("type") in ("NodePort", "LoadBalancer"):
            out.hit("K8S:K06:2025 K8S:K05:2025", place, f"{d['spec']['type']}: open outside the cluster. Is that meant?")
        elif k == "Ingress" and not (d.get("spec") or {}).get("tls"):
            out.hit("ASVS:12.2.1", place, "Ingress without TLS")
    for s in sorted(spaces - policies):
        out.hit("K8S:K05:2025", f"{f}: namespace {s}", "No NetworkPolicy here, so everything may talk to everything")


def workflow(d, t, f, out):
    out.kinds.append("pipeline")
    on = d.get("on") or d.get("true") or {}
    if "pull_request_target" in (on if isinstance(on, (dict, list)) else [on]):
        out.hit("CICD:CICD-SEC-4", f, "pull_request_target: a stranger's change may run with your secrets")
    perm = d.get("permissions")
    if perm == "write-all" or perm is None and any(isinstance(j, dict) and "permissions" not in j for j in (d.get("jobs") or {}).values()):
        out.hit("CICD:CICD-SEC-5 NHI:NHI5:2025", f, "The jobs do not limit their rights (permissions)")
    for n, j in (d.get("jobs") or {}).items():
        for s in (j or {}).get("steps") or [] if isinstance(j, dict) else []:
            u, place = str(s.get("uses", "")), f"{f}: {n}"
            if u and not u.startswith("./") and not re.search(r"@[0-9a-f]{40}$|@sha256:", u):
                out.hit("CICD:CICD-SEC-3 SCVS:5.6", place, f"{u} can change without notice. Fix it to a commit")
            run = str(s.get("run", ""))
            if re.search(r"\$\{\{\s*github\.(event\.(issue|pull_request|comment|review|head_commit|discussion)[\w.]*\.(title|body|ref|label|message|name|email)|head_ref)", run):
                out.hit("CICD:CICD-SEC-4 ASVS:1.2.5", place, "Text from outside goes into a command")
            if re.search(r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh\b", run):
                out.hit("CICD:CICD-SEC-3", place, "A download goes straight into a shell")


def mosquitto(t, f, out):
    out.kinds.append("mqtt")
    g = lambda k: re.findall(rf"^\s*{k}\s+(.+?)\s*$", t, re.M)
    if "true" in g("allow_anonymous"):
        out.hit("ISVS:4.2.2 ASVS:13.2.1", f, "The broker lets in anybody (allow_anonymous true)")
    if not g("acl_file") and not re.search(r"dynamic.security|auth_plugin|^plugin", t, re.M):
        out.hit("ISVS:4.2.2", f, "No list says who may read and write which topic (acl_file)")
    for x in re.split(r"(?m)^\s*listener\s+", t)[1:]:
        if not re.search(r"^\s*(certfile|psk_file|keyfile)", x, re.M):
            out.hit("ISVS:4.1.1 ASVS:12.3.1", f, f"The listener {x.split()[0]} has no TLS")
    if g("certfile") and "true" not in g("require_certificate"):
        out.hit("ISVS:4.2.3", f, "Clients do not need a certificate")


def nginx(t, f, out):
    out.kinds.append("web")
    t = re.sub(r"(?m)#[^\n]*", "", t)
    for v in re.findall(r"ssl_protocols\s+([^;]+);", t):
        old = [x for x in v.split() if x in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")]
        if old:
            out.hit("ASVS:12.1.1 WSTG:WSTG-CRYP-01", f, f"Old protocols are on: {' '.join(old)}")
    for a, ids, x in ((r"autoindex\s+on", "ASVS:13.4.3", "Directory listings are on"), (r"server_tokens\s+on", "ASVS:13.4.6", "The version is shown (server_tokens on)"), (r"proxy_ssl_verify\s+off", "ASVS:12.3.2", "The certificate of the server behind is not checked"), (r"add_header\s+Access-Control-Allow-Origin\s+['\"]?\$http_origin", "ASVS:3.4.2", "Every origin is allowed, whatever it is"), (r"stub_status", "ASVS:13.4.5", "A status page. Who can reach it?")):
        if re.search(a, t):
            out.hit(ids, f, x)
    if "server_tokens" not in t:
        out.hit("ASVS:13.4.6", f, "The version is shown, because server_tokens is not off")
    if re.search(r"proxy_pass\s+http://", t) and "limit_req" not in t:
        out.hit("ASVS:2.4.1 API:API4:2023", f, "Nothing limits the rate of calls (limit_req)")


def sbom(d, f, out):
    cyc = d.get("bomFormat") == "CycloneDX"
    parts = [(c.get("name"), c.get("version"), c.get("purl"), c.get("hashes"), c.get("licenses")) for c in d.get("components") or []] if cyc else [(c.get("name"), c.get("versionInfo"), next((r.get("referenceLocator") for r in c.get("externalRefs") or [] if r.get("referenceType") == "purl"), None), c.get("checksums"), None if c.get("licenseDeclared") in (None, "NOASSERTION", "NONE") else 1) for c in d.get("packages") or []]
    for i, ids, x in ((1, "SCVS:5.6 SCVS:1.1", "without a version"), (2, "SCVS:1.7 SCVS:2.12", "without a name that a machine can use (purl)"), (3, "SCVS:2.18", "without a hash"), (4, "SCVS:2.14", "without a license")):
        lack = [str(p[0]) for p in parts if not p[i]]
        if lack:
            out.hit(ids, f, f"{len(lack)} of {len(parts)} parts {x}: {', '.join(lack[:4])}" + ("..." if len(lack) > 4 else ""))
    if cyc and not d.get("serialNumber") or not cyc and not d.get("documentNamespace"):
        out.hit("SCVS:2.3", f, "The list has no ID of its own")
    if not ((d.get("metadata") or {}).get("timestamp") if cyc else (d.get("creationInfo") or {}).get("created")):
        out.hit("SCVS:2.7", f, "The list has no time")
    if not parts:
        out.hit("SCVS:2.9 ASVS:15.1.2", f, "The list is empty")


def manifest(root, f, out):
    out.kinds.append("mobile")
    n = lambda e, k: e.get("{http://schemas.android.com/apk/res/android}" + k)
    app = root.find("application")
    if app is None:
        return
    for k, ids, x in (("debuggable", "MASVS:MASVS-RESILIENCE-4 MOBILE:M8", "The app can be debugged"), ("usesCleartextTraffic", "MASVS:MASVS-NETWORK-1 MOBILE:M5", "The app may talk without TLS"), ("allowBackup", "MASVS:MASVS-STORAGE-2 MOBILE:M9", "The data of the app goes into backups")):
        if n(app, k) == "true":
            out.hit(ids, f, x)
    if n(app, "networkSecurityConfig") is None:
        out.hit("MASVS:MASVS-NETWORK-2", f, "No network security file, so the app does not name its own servers")
    for e in app:
        main = any(n(a, "name") == "android.intent.action.MAIN" for a in e.iter("action"))
        if tag(e) in ("activity", "service", "receiver", "provider") and n(e, "exported") == "true" and not n(e, "permission") and not main:
            out.hit("MASVS:MASVS-PLATFORM-1 MOBILE:M8", f"{f}: {n(e, 'name')}", f"Any other app may use this {tag(e)}")


def text_secrets(t, f, out):
    for i, line in enumerate(t.splitlines()[:200_000], 1):
        m = SECRET.search(line[:2000])
        if m and not re.search(r"(?i)example|placeholder|your[-_ ]|xxxx|\*\*\*\*", line):
            out.hit("ASVS:13.3.1 NHI:NHI2:2025", f"{f}:{i}", f"It looks like a secret: {hide(m[0])}")


def look(paths):
    out = Found()
    for path in paths:
        f, low = os.path.basename(path), os.path.basename(path).lower()
        with open(path, "rb") as fh:
            raw = fh.read(LIMIT + 1)
        if len(raw) > LIMIT:
            raise NotRead(f"{f} is larger than {LIMIT // 1_000_000} MB. Give a part of it")
        if b"\0" in raw[:4000] and not raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            raise NotRead(f"{f} is not text. Give an export, a description or a recording")
        t = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", errors="replace")
        kind(t, f, low, out)
    if out.routes and out.seen:          # what answers, against what is described
        shape = {k: re.compile("^" + re.sub(r"\\\{[^/]*?\\\}", "[^/]+", re.escape(k)) + "/?$") for k in out.routes}
        for k, f in sorted(out.seen.items()):
            if re.search(r"\.(js|css|png|jpe?g|svg|gif|ico|woff2?|map|html?)$", k) or k.startswith("OPTIONS"):
                continue
            if not any(p.match(k) or re.search(p.pattern[1:].replace("\\ ", r"\ (?:/[^/]+)*?", 1), k) for p in shape.values()):
                out.hit("API:API9:2023 OT:OT1", f"{f}: {k}", "It answers, and no description names it")
    return out


def kind(t, f, low, out):
    s = t.lstrip()
    if low.startswith("dockerfile") or low.endswith(".dockerfile") or low == "containerfile":
        return dockerfile(t, f, out)
    if low.endswith((".graphql", ".gql", ".graphqls")):
        return graphql(t, f, out)
    if low.endswith(".proto"):
        return proto(t, f, out)
    if "mosquitto" in low and low.endswith(".conf"):
        return mosquitto(t, f, out)
    if low.endswith(".conf") and re.search(r"\b(server|http)\s*\{", t):
        return nginx(t, f, out)
    if s.startswith("<"):
        if b"<!DOCTYPE" in t.encode()[:5000] or "<!ENTITY" in t:
            raise NotRead(f"{f}: XML with its own entities is not opened")
        try:
            root = ET.fromstring(re.sub(r"^\s*<\?xml[^>]*\?>", "", t))
        except ET.ParseError as exc:
            raise NotRead(f"{f}: {exc}") from exc
        if tag(root) == "manifest":
            return manifest(root, f, out)
        raise NotRead(f"{f}: XML with <{tag(root)}> is not a kind that is known here")
    docs = None
    if s[:1] in "{[" and s:
        try:
            docs = [json.loads(t)]
        except ValueError as exc:
            if low.endswith((".json", ".har")):
                raise NotRead(f"{f}: {exc}") from exc
    if docs is None and low.endswith((".yml", ".yaml")):
        try:
            docs = Y.load_all(t)
        except Y.NotRead as exc:
            raise NotRead(f"{f}: this reader does not know {exc}. Save it as JSON, or write it out plainly") from exc
    docs = [d for d in docs or [] if isinstance(d, dict)]
    d = docs[0] if docs else {}
    if "openapi" in d or "swagger" in d:
        openapi(d, f, out)
    elif "asyncapi" in d:
        asyncapi(d, f, out)
    elif isinstance(d.get("log"), dict) and "entries" in d["log"]:
        har(d, f, out)
    elif d.get("bomFormat") == "CycloneDX" or "spdxVersion" in d:
        sbom(d, f, out)
    elif any("kind" in x and "apiVersion" in x for x in docs):
        kubernetes([y for x in docs for y in (x.get("items") or [] if x.get("kind") == "List" else [x]) if isinstance(y, dict)], f, out)
    elif "jobs" in d and ("on" in d or "true" in d):
        workflow(d, t, f, out)
    elif isinstance(d.get("services"), dict):
        compose(d, f, out)
    elif low.endswith((".env", ".ini", ".cfg", ".conf", ".properties", ".toml", ".txt", ".config", ".ps1", ".sh", ".bat", ".cmd", ".sql", ".json", ".yml", ".yaml")):
        n = len(out.rows)
        text_secrets(t, f, out)
        out.kinds.append("text")
        return n
    else:
        raise NotRead(f"{f} is not a kind that is known here. `kinds` lists them")
    if low.endswith((".yml", ".yaml", ".json")) and "log" not in d and "bomFormat" not in d:
        text_secrets("\n".join(x for x in t.splitlines() if "-----BEGIN" in x or re.search(r"AKIA|gh[pousr]_", x)), f, out)


KINDS = [("OpenAPI 3 and Swagger 2", ".json, .yaml", "Login, open calls, limits, IDs, fields, files, plain HTTP"), ("AsyncAPI", ".json, .yaml", "TLS and login of brokers, command channels"), ("GraphQL schema", ".graphql", "Rules, IDs, lists without a limit"), ("gRPC", ".proto", "Calls that sound like commands, streams"),
         ("Recording of a browser or proxy", ".har", "TLS, headers, cookies, tokens, errors, secrets in URLs, calls that no description names"), ("Dockerfile", "Dockerfile", "Root, versions, secrets, downloads"), ("Docker Compose", ".yml", "Host access, open ports, secrets, limits"), ("Kubernetes", ".yml, .json", "Host access, rights, secrets, network, limits"),
         ("GitHub Actions", ".yml", "Foreign code, rights, versions"), ("Mosquitto", "mosquitto.conf", "Login, topics, TLS"), ("nginx", ".conf", "TLS, listings, versions, rates"), ("SBOM: CycloneDX, SPDX", ".json", "Versions, hashes, licenses, ID, time"), ("Android manifest", "AndroidManifest.xml, as text", "Debug, plain text, backup, open parts"),
         ("Settings and scripts", ".env, .ini, .cfg, .ps1, .sh, .sql and more", "Secrets")]
now = time.time
