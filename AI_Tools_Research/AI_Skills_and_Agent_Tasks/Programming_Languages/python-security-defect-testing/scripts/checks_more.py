"""Checks beyond injection and TLS: error handling, concurrency, resources, network, AI and web use.

Called by scan.py. Read-only; works on the parsed source only.
"""
import ast

import checks_safety
import interfaces

RULES = {
    "PY-ERR-01": ("CWE-390", "Broad exception caught and dropped without a trace"),
    "PY-ERR-02": ("CWE-584", "return, break or continue in finally hides exceptions"),
    "PY-ERR-03": ("CWE-703", "assert used to check an argument; it disappears with python -O"),
    "PY-LOG-01": ("CWE-595", "Identity comparison (is) with a literal value"),
    "PY-LOG-02": ("CWE-665", "Mutable default argument changed in the function, so calls share state"),
    "PY-CRY-01": ("CWE-208", "Secret or signature compared with ==, which leaks timing"),
    "PY-CRY-02": ("CWE-328", "MD5 or SHA-1 applied to a password, token or signature"),
    "PY-CON-01": ("CWE-367", "File checked by name, then used by name; it can change in between"),
    "PY-CON-02": ("CWE-667", "Lock acquired without with or a finally that releases it"),
    "PY-CON-03": ("CWE-1322", "Blocking call inside async code stops every other task"),
    "PY-CON-04": ("CWE-703", "Async task started and dropped; it can vanish and its errors are lost"),
    "PY-RES-01": ("CWE-775", "File opened and never closed"),
    "PY-NET-01": ("CWE-400", "Network call without a timeout can wait forever"),
    "PY-NET-02": ("CWE-130", "Socket data unpacked without checking that all of it arrived"),
    "PY-NET-03": ("CWE-319", "Clear text network protocol"),
    "PY-NET-04": ("CWE-1327", "Service listens on every network interface"),
    "PY-NET-05": ("CWE-322", "SSH host key accepted without checking it"),
    "PY-NET-06": ("CWE-319", "Data exchanged with an outside service over clear text http"),
    "PY-XML-01": ("CWE-776", "XML parsed without limits on entity expansion"),
    "PY-IMP-01": ("CWE-470", "Module to import chosen by variable text"),
    "PY-NAT-01": ("CWE-427", "Native library loaded by a name or path that is not fixed"),
    "PY-LCF-01": ("CWE-94", "Logging configuration accepted over a socket"),
    "PY-AIM-01": ("CWE-494", "Model repository allowed to run its own code when loaded"),
    "PY-WEB-01": ("CWE-79", "HTML template engine without automatic escaping"),
    "PY-WEB-02": ("CWE-1336", "Template text built from a variable"),
    "PY-JWT-01": ("CWE-347", "Token accepted without checking its signature"),
}
RULES.update(checks_safety.RULES)
SECRETISH = ("password", "passwd", "secret", "token", "signature", "hmac", "digest", "api_key", "apikey", "mac")
REQUESTS = {f"requests.{m}" for m in ("get", "post", "put", "patch", "delete", "head", "options", "request")}
NO_TIMEOUT = REQUESTS | {"urllib.request.urlopen", "socket.create_connection", "smtplib.SMTP", "smtplib.SMTP_SSL",
                         "ftplib.FTP", "imaplib.IMAP4_SSL", "http.client.HTTPConnection",
                         "http.client.HTTPSConnection"}
TIMEOUT_POSITION = {"urllib.request.urlopen": 2, "socket.create_connection": 1}
CLEAR = {"telnetlib.Telnet", "ftplib.FTP", "poplib.POP3", "imaplib.IMAP4", "nntplib.NNTP"}
BLOCKING = REQUESTS | {"time.sleep", "urllib.request.urlopen", "subprocess.run", "subprocess.call",
                       "subprocess.check_output", "subprocess.check_call", "os.system", "socket.create_connection"}
XML = {"xml.etree.ElementTree.parse", "xml.etree.ElementTree.fromstring", "xml.etree.ElementTree.iterparse",
       "xml.etree.ElementTree.XML", "xml.dom.minidom.parse", "xml.dom.minidom.parseString", "xml.sax.parse",
       "xml.sax.parseString", "xml.dom.pulldom.parse", "xml.dom.pulldom.parseString"}
CHECKS = {"os.path.exists", "os.path.isfile", "os.path.isdir", "os.access", "os.path.lexists"}
USES = {"open", "os.remove", "os.unlink", "os.rename", "os.replace", "os.chmod", "os.chown", "os.mkdir",
        "os.makedirs", "shutil.copy", "shutil.move", "shutil.rmtree", "os.rmdir", "os.symlink"}
MUTATORS = {"append", "extend", "insert", "update", "add", "setdefault", "pop", "remove", "clear"}


def run(s, tree):
    """s is the Scanner after its own pass; findings are added to it."""
    parent = {c: p for p in ast.walk(tree) for c in ast.iter_child_nodes(p)}
    functions = (ast.FunctionDef, ast.AsyncFunctionDef)
    is_test = any(part.startswith("test") or part == "conftest.py" for part in s.path.split("/"))

    def up(node, kinds, stop=()):
        node = parent.get(node)
        while node is not None and not isinstance(node, stop):
            if isinstance(node, kinds):
                return node
            node = parent.get(node)
        return None

    def add(rule, node, head_only=False, inside=None, **extra):
        names, owner, n = [], None, node
        conditions = []
        while n in parent:
            child, n = n, parent[n]
            if isinstance(n, functions + (ast.ClassDef,)):
                owner = owner or n
                names.append(n.name)
            elif isinstance(n, ast.If) and owner is None and child is not n.test:
                test = ast.unparse(n.test)
                conditions.insert(0, test if child in n.body else f"not ({test})")
        held = s.scope.name, s.scope_nodes, s.conditions
        s.scope.name = ".".join(reversed(names)) or "<module>"
        s.scope_nodes, s.conditions = [owner] if owner else [], conditions
        if head_only:       # report the def line, not the whole function
            names.insert(0, node.name)
            s.scope.name, s.scope_nodes = ".".join(reversed(names)), [node]
            first = ast.copy_location(ast.Pass(), node)
            first.end_lineno = node.lineno
            s.add(rule, first, **extra)
        else:
            s.add(rule, node, **extra)
        s.scope.name, s.scope_nodes, s.conditions = held

    def secretish(node):
        name = node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else \
            node.slice.value if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) else ""
        parts = str(name).lower()
        return any(parts == w or parts.endswith("_" + w) or parts.startswith(w + "_") for w in SECRETISH) \
            and not parts.endswith(("_type", "_name", "_field", "_len", "_length", "_id", "_url", "_path", "_file"))

    interfaces.run(s, tree, add)
    checks_safety.run(s, tree, add)
    for node in ast.walk(tree):
        # ---- error handling and logic
        if isinstance(node, ast.ExceptHandler):
            kinds = node.type.elts if isinstance(node.type, ast.Tuple) else [node.type]
            broad = any(k is None or s.dotted(k) in ("Exception", "BaseException") for k in kinds)
            if broad and all(isinstance(b, (ast.Pass, ast.Continue)) or isinstance(b, ast.Expr)
                             and isinstance(b.value, ast.Constant) for b in node.body):
                add("PY-ERR-01", node)
        elif isinstance(node, (ast.Try, getattr(ast, "TryStar", ast.Try))):
            for b in node.finalbody:
                for n in ast.walk(b):
                    if isinstance(n, ast.Return) and up(n, functions + (ast.Lambda,)) is up(node, functions + (ast.Lambda,)) \
                            or isinstance(n, (ast.Break, ast.Continue)) and \
                            not up(n, (ast.For, ast.While, ast.AsyncFor), stop=(type(node),)):
                        add("PY-ERR-02", n)
        elif isinstance(node, ast.Assert) and not is_test:
            f = up(node, functions)
            if f:
                args = {a.arg for a in f.args.posonlyargs + f.args.args + f.args.kwonlyargs} - {"self", "cls"}
                if any(isinstance(n, ast.Name) and n.id in args for n in ast.walk(node.test)):
                    add("PY-ERR-03", node)
        elif isinstance(node, ast.Compare):
            for op, right in zip(node.ops, node.comparators):
                if isinstance(op, (ast.Is, ast.IsNot)) and any(
                        isinstance(x, ast.Constant) and type(x.value) in (int, str, bytes, float)
                        for x in (node.left, right)):
                    add("PY-LOG-01", node)
                if isinstance(op, (ast.Eq, ast.NotEq)) and not is_test and \
                        (secretish(node.left) or secretish(right)) and \
                        not isinstance(node.left, ast.Constant) and not isinstance(right, ast.Constant) and \
                        not any(isinstance(x, ast.Call) and s.dotted(x.func) == "getpass.getpass"
                                for x in (node.left, right)):   # typing a new password twice
                    add("PY-CRY-01", node)
        elif isinstance(node, functions):
            a = node.args
            pairs = list(zip((a.posonlyargs + a.args)[::-1], a.defaults[::-1])) + \
                [(k, d) for k, d in zip(a.kwonlyargs, a.kw_defaults) if d]
            for arg, default in pairs:
                if isinstance(default, (ast.List, ast.Dict, ast.Set)) or isinstance(default, ast.Call) and \
                        s.dotted(default.func) in ("list", "dict", "set"):
                    for n in ast.walk(node):
                        hit = isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and \
                            n.func.attr in MUTATORS and getattr(n.func.value, "id", "") == arg.arg or \
                            isinstance(n, ast.Subscript) and isinstance(n.ctx, (ast.Store, ast.Del)) and \
                            getattr(n.value, "id", "") == arg.arg
                        if hit:
                            add("PY-LOG-02", n, parameter=arg.arg)
                            break
        # ---- races
        elif isinstance(node, ast.If):
            for c in ast.walk(node.test):
                if isinstance(c, ast.Call) and s.dotted(c.func) in CHECKS and c.args:
                    name = ast.dump(c.args[0])
                    use = next((n for b in node.body + node.orelse for n in ast.walk(b) if isinstance(n, ast.Call)
                                and s.dotted(n.func) in USES and any(ast.dump(x) == name for x in n.args)), None)
                    if use:
                        add("PY-CON-01", use, checked_on_line=c.lineno)
                        break
        elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            name = s.dotted(node.value.func) or ""
            if name.endswith(".acquire") and s.uses("threading", "multiprocessing", "asyncio"):
                f = up(node, functions) or tree
                owner = name[:-len(".acquire")]
                safe = any(isinstance(t, ast.Try) and any(isinstance(n, ast.Call) and
                           s.dotted(n.func) == owner + ".release" for b in t.finalbody for n in ast.walk(b))
                           for t in ast.walk(f))
                if not safe:
                    add("PY-CON-02", node)
            if name in ("asyncio.create_task", "asyncio.ensure_future"):
                add("PY-CON-04", node)
        if not isinstance(node, ast.Call):
            continue
        # ---- calls
        name = s.dotted(node.func) or ""
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        spread = any(k.arg is None for k in node.keywords)
        inner = up(node, functions + (ast.Lambda,))
        if isinstance(inner, ast.AsyncFunctionDef) and name in BLOCKING:
            add("PY-CON-03", node)
        if name in NO_TIMEOUT and "timeout" not in kw and not spread and \
                len(node.args) <= TIMEOUT_POSITION.get(name, 99):
            add("PY-NET-01", node)
        for x in list(node.args) + list(kw.values()):
            first = x.values[0] if isinstance(x, ast.JoinedStr) and x.values else x
            if isinstance(first, ast.Constant) and isinstance(first.value, str) and name.split(".")[0] in (
                    "requests", "httpx", "urllib", "aiohttp", "urllib3") and interfaces.outside_host(first.value, "http"):
                add("PY-NET-06", node, host=interfaces.outside_host(first.value, "http"))
        if name in CLEAR:
            add("PY-NET-03", node)
        if name in ("struct.unpack", "int.from_bytes") and any(
                isinstance(x, ast.Call) and isinstance(x.func, ast.Attribute) and x.func.attr in ("recv", "recvfrom")
                for a in node.args for x in ast.walk(a)):
            add("PY-NET-02", node)
        texts = [x.value for a in list(node.args) + list(kw.values()) for x in
                 ([a] + (a.elts if isinstance(a, ast.Tuple) else [])) if isinstance(x, ast.Constant)]
        binding = method in ("bind", "run", "create_server", "start_server") or name.split(".")[-1].endswith("Server") \
            or name == "uvicorn.run"
        if binding and ("0.0.0.0" in texts or "::" in texts) or method == "bind" and node.args and \
                isinstance(node.args[0], ast.Tuple) and node.args[0].elts and \
                getattr(node.args[0].elts[0], "value", None) == "" and not is_test:
            add("PY-NET-04", node)
        if method == "set_missing_host_key_policy" and node.args and any(
                (s.dotted(n) or "").endswith(("AutoAddPolicy", "WarningPolicy")) for n in ast.walk(node.args[0])
                if isinstance(n, (ast.Name, ast.Attribute))):
            add("PY-NET-05", node)
        if name in XML and not (node.args and isinstance(node.args[0], ast.Constant)):
            add("PY-XML-01", node)
        if name in ("importlib.import_module", "__import__") and node.args and \
                not isinstance(node.args[0], ast.Constant):
            add("PY-IMP-01", node)
        if name in ("ctypes.CDLL", "ctypes.WinDLL", "ctypes.OleDLL", "ctypes.PyDLL", "ctypes.cdll.LoadLibrary",
                    "ctypes.windll.LoadLibrary") and node.args and \
                not (isinstance(node.args[0], ast.Constant) and
                     (node.args[0].value is None or str(node.args[0].value).startswith(("/", "C:")))):
            add("PY-NAT-01", node)
        if name == "logging.config.listen":
            add("PY-LCF-01", node)
        if "trust_remote_code" in kw and s.constant(kw["trust_remote_code"]) is True:
            add("PY-AIM-01", node)
        if name in ("jinja2.Environment", "jinja2.Template"):
            auto = kw.get("autoescape")
            if auto is None and name == "jinja2.Environment" or auto is not None and s.is_false(auto):
                add("PY-WEB-01", node)
        if name in ("flask.render_template_string", "jinja2.Template") and node.args and \
                not s.all_literal(node.args[0]):
            add("PY-WEB-02", node)
        if name == "jwt.decode":
            off = "verify" in kw and s.is_false(kw["verify"])
            if isinstance(kw.get("options"), ast.Dict):
                off = off or any(isinstance(k, ast.Constant) and k.value == "verify_signature" and s.is_false(v)
                                 for k, v in zip(kw["options"].keys, kw["options"].values))
            if off:
                add("PY-JWT-01", node)
        if name in ("hashlib.md5", "hashlib.sha1") and node.args and not (
                "usedforsecurity" in kw and s.is_false(kw["usedforsecurity"])) and any(
                secretish(n) for n in ast.walk(node.args[0]) if isinstance(n, (ast.Name, ast.Attribute, ast.Subscript))):
            add("PY-CRY-02", node)
        if name == "open":
            p = parent.get(node)
            if isinstance(p, ast.Attribute) and p.attr in ("read", "write", "readlines", "readline", "writelines"):
                add("PY-RES-01", node)
            elif isinstance(p, ast.Call) and node in p.args and s.dotted(p.func) in ("json.load", "yaml.safe_load",
                                                                                    "csv.reader", "tomllib.load"):
                add("PY-RES-01", node)
