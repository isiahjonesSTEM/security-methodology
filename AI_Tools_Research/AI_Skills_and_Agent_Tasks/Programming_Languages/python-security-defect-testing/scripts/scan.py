#!/usr/bin/env python3
"""Find candidate security defects in Python source: every check is listed in references/checks.md.

A result here is a candidate, not a confirmed defect. prove.py confirms or rejects it.

Read-only. Parses source with the ast module; never imports or runs the code it scans.
Python 3.9 or later, standard library only.

  python3 scan.py PATH [--out findings.json] [--dispositions FILE]

Exit codes: 0 = every file parsed and nothing open
            1 = at least one open candidate
            2 = nothing open, but at least one file could not be scanned (result incomplete)
"""
import argparse
import ast
import datetime as dt
import hashlib
import io
import json
import os
import re
import sys
import tokenize

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks_more      # noqa: E402
import checks_safety    # noqa: E402
import interfaces       # noqa: E402
import legacy           # noqa: E402

GUARD = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "Workflow_and_Traceability", "exposure-guard")
sys.path.append(GUARD)
sys.path.append(os.path.join(GUARD, "..", "attribution"))
try:
    import attribution  # noqa: E402    who, what, when, where, how and why
except ImportError:
    attribution = None
try:
    import exposure     # noqa: E402
except ImportError:     # the skill was downloaded without the rest of the catalog
    exposure = None

VERSION = "1.0.0"
SKIP_DIRS = {".git", ".hg", ".svn", ".tox", ".venv", "venv", "node_modules",
             "__pycache__", "site-packages", "build", "dist", ".eggs"}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "request",
                "send", "stream"}
HTTPX_CLIENTS = {"httpx.Client", "httpx.AsyncClient"}
LEGACY_PROTOCOLS = {"ssl.PROTOCOL_TLS", "ssl.PROTOCOL_SSLv23", "ssl.PROTOCOL_TLSv1",
                    "ssl.PROTOCOL_TLSv1_1", "ssl.PROTOCOL_TLSv1_2"}
RULES = {
    "PY-TLS-01": ("CWE-295", "Certificate validation turned off for a requests or httpx call"),
    "PY-TLS-02": ("CWE-295", "Certificate validation turned off for a whole requests session"),
    "PY-TLS-03": ("CWE-295", "Certificate validation turned off on an ssl context"),
    "PY-TLS-04": ("CWE-295", "Unverified ssl context function used"),
    "PY-TLS-05": ("CWE-295", "Certificate validation turned off in a urllib3 pool"),
    "PY-TLS-06": ("CWE-295", "Certificate validation turned off in aiohttp"),
    "PY-TLS-07": ("CWE-295", "ssl context created with a protocol that does not validate by default"),
    "PY-TLS-08": ("CWE-297", "Hostname check turned off, certificate chain still validated"),
    "PY-CMD-01": ("CWE-78", "Operating system command built from variable text"),
    "PY-SQL-01": ("CWE-89", "SQL statement built from variable text"),
    "PY-DES-01": ("CWE-502", "Data loaded in a format that can run code"),
    "PY-EVL-01": ("CWE-95", "Variable text run as Python code"),
    "PY-SEC-01": ("CWE-798", "Password, key or token written in source"),
    "PY-TAR-01": ("CWE-22", "Tar archive extracted without a path filter"),
    "PY-TMP-01": ("CWE-377", "Temporary file name that another process can claim first"),
    "PY-DBG-01": ("CWE-489", "Flask debug mode turned on in source"),
    "PY-RND-01": ("CWE-338", "Secret value made with a predictable random generator"),
}
RULES.update(checks_more.RULES)
RULES.update(legacy.RULES)
RULES.update(interfaces.RULES)
if exposure:
    RULES.update({k: v[:2] for k, v in exposure.RULES.items()})
SHELL_CALLS = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
SHELL_OPTION = {"subprocess.run", "subprocess.call", "subprocess.check_call",
                "subprocess.check_output", "subprocess.Popen"}
LOADERS = {f"{m}.{f}" for m in ("pickle", "_pickle", "cPickle", "dill", "cloudpickle", "marshal")
           for f in ("load", "loads", "Unpickler")} | \
    {"shelve.open", "joblib.load", "pandas.read_pickle", "yaml.unsafe_load", "yaml.unsafe_load_all",
     "yaml.full_load", "yaml.full_load_all"}
SAFE_YAML = {"yaml.SafeLoader", "yaml.CSafeLoader", "yaml.BaseLoader", "yaml.CBaseLoader"}
SQL_METHODS = {"execute", "executemany", "executescript"}
SQL_WORDS = re.compile(r"\b(select|insert|update|delete|replace|create|drop|alter|pragma|merge|exec|with)\b", re.I)
SECRET_NAME = re.compile(r"(^|_)(password|passwd|pwd|passphrase|secret|token|api_?key|access_?key|"
                         r"private_?key|secret_?key|auth_?key|credential)s?$", re.I)
RANDOM_NAME = re.compile(r"(^|_)(password|passwd|secret|token|key|nonce|salt|otp|session_?id|csrf|iv)$", re.I)
PLACEHOLDER = re.compile(r"^(|x+|\*+|\.+|none|null|todo|changeme|change[-_ ]?me|example|placeholder|"
                         r"your[-_ ].*|<.*>|\{.*\}|\$\{?.*|env:.*|test|dummy|redacted)$", re.I)


FIXED = object()    # marks a name that only ever holds values written in the source


class Scope:
    def __init__(self, name, parent=None):
        self.name, self.parent = name, parent
        self.texts = {}           # variable name -> True when it holds text built from variables
        self.tar_names = set()
        self.constants = {}       # variable name -> list of assigned constant nodes, or None
        self.context_kind = {}    # "ctx" or "self.ctx" -> client | server | legacy
        self.context_node = {}
        self.writes = {}          # context name -> {"verify": [...], "host": [...]}
        self.server_side = False

    def lookup_tar(self, name):
        return name in self.tar_names or bool(self.parent and self.parent.lookup_tar(name))

    def lookup(self, table, key):
        scope = self
        while scope:
            if key in getattr(scope, table):
                return getattr(scope, table)[key]
            scope = scope.parent
        return None


class Scanner(ast.NodeVisitor):
    def __init__(self, path, text):
        self.path, self.lines = path, text.splitlines()
        self.alias, self.found = {}, []
        self.scope = Scope("<module>")
        self.conditions, self.scope_nodes = [], []

    # ---------- name resolution ----------
    def dotted(self, node):
        if isinstance(node, ast.Name):
            return self.alias.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self.dotted(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    def constant(self, node):
        """The literal value of a node, following a name that is only ever set to one literal."""
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name):
            values = self.scope.lookup("constants", node.id)
            if values and all(v is not None and v[0] is not FIXED for v in values) and \
                    len({repr(v[0]) for v in values}) == 1:
                return values[0][0]
        return Ellipsis

    def is_false(self, node):
        return self.constant(node) is False

    def is_cert_none(self, node):
        if self.dotted(node) in ("ssl.CERT_NONE", "ssl.VerifyMode.CERT_NONE"):
            return True
        value = self.constant(node)
        return value == "CERT_NONE" or value == "NONE" or (value == 0 and value is not False)

    def all_literal(self, node):
        """True when the value is fixed in the source: literals, and names only ever set to one."""
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Name) or isinstance(node, ast.Attribute) and \
                getattr(node.value, "id", "") in ("self", "cls"):
            values = self.scope.lookup("constants", node.id if isinstance(node, ast.Name) else node.attr)
            return bool(values) and all(v is not None for v in values)
        if isinstance(node, ast.IfExp):     # either branch is fixed, whatever decides between them
            return self.all_literal(node.body) and self.all_literal(node.orelse)
        if isinstance(node, (ast.JoinedStr, ast.BinOp, ast.List, ast.Tuple, ast.Set)):
            return all(self.all_literal(c) for c in ast.iter_child_nodes(node)
                       if isinstance(c, ast.expr))
        if isinstance(node, ast.FormattedValue):
            return self.all_literal(node.value)
        return False

    def built_text(self, node):
        """Text assembled from something that is not fixed in the source."""
        if isinstance(node, ast.Name):
            return bool(self.scope.lookup("texts", node.id))
        if isinstance(node, ast.JoinedStr):
            return not self.all_literal(node)
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            return self.has_text(node) and not self.all_literal(node)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            return self.has_text(node.func.value) and \
                not all(self.all_literal(a) for a in node.args + [k.value for k in node.keywords])
        return False

    def has_text(self, node):
        return any(isinstance(n, ast.Constant) and isinstance(n.value, str) or isinstance(n, ast.JoinedStr)
                   or isinstance(n, ast.Name) and (isinstance(self.constant(n), str) or
                                                   self.scope.lookup("texts", n.id))
                   for n in ast.walk(node))

    def sql_text(self, node):
        if isinstance(node, ast.Name):
            return True     # the assigned text was checked for SQL words when it was built
        return any(isinstance(n, ast.Constant) and isinstance(n.value, str) and SQL_WORDS.search(n.value)
                   or isinstance(n, ast.Name) and isinstance(self.constant(n), str)
                   and SQL_WORDS.search(self.constant(n)) for n in ast.walk(node))

    def secret(self, name, value, node):
        text = value.value if isinstance(value, ast.Constant) else None
        if isinstance(text, (str, bytes)) and SECRET_NAME.search(name):
            shown = text.decode("latin-1") if isinstance(text, bytes) else text
            if len(shown) >= 4 and not PLACEHOLDER.match(shown) and shown.lower() != name.lower():
                self.add("PY-SEC-01", node, hide=value, name=name)

    def uses(self, *modules):
        return any(v.split(".")[0] in modules for v in self.alias.values())

    # ---------- recording ----------
    def add(self, rule, node, hide=None, **extra):
        snippet = "\n".join(self.lines[node.lineno - 1:node.end_lineno]).strip()
        if hide is not None:    # a secret never leaves the scanned file; only its hash feeds the fingerprint
            digest = hashlib.sha256(repr(hide.value).encode()).hexdigest()[:8]
            snippet = f"{extra['name']} = <value hidden, sha256 starts {digest}>"
        cwe, title = RULES[rule]
        owner = self.scope_nodes[-1] if self.scope_nodes else None
        self.found.append({
            "rule": rule, "cwe": cwe, "title": title, "file": self.path,
            "line": node.lineno, "end_line": node.end_lineno, "column": node.col_offset + 1,
            "scope": self.scope.name,
            "scope_lines": [owner.lineno, owner.end_lineno] if owner else None,
            "code": snippet, "only_when": list(self.conditions),
            "names": sorted({n.id for n in ast.walk(node) if isinstance(n, ast.Name)}), **extra})

    # ---------- structure ----------
    def visit_Import(self, node):
        for a in node.names:
            self.alias[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]

    def visit_ImportFrom(self, node):
        for a in node.names:
            self.alias[a.asname or a.name] = f"{node.module or ''}.{a.name}"

    def enter(self, node):
        for d in getattr(node, "decorator_list", []):
            self.visit(d)
        name = node.name if self.scope.name == "<module>" else f"{self.scope.name}.{node.name}"
        self.scope = Scope(name, self.scope)
        self.scope_nodes.append(node)
        held, self.conditions = self.conditions, []
        self.collect_constants(node.body)
        for child in node.body:
            self.visit(child)
        self.finish_scope()
        self.conditions = held
        self.scope_nodes.pop()
        self.scope = self.scope.parent

    visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = enter

    def visit_Module(self, node):
        self.collect_constants(node.body)
        for child in node.body:
            self.visit(child)
        self.finish_scope()

    def collect_constants(self, body):
        def note(target, entry):
            if isinstance(target, ast.Name):
                self.scope.constants.setdefault(target.id, []).append(entry)
            elif isinstance(target, (ast.Tuple, ast.List, ast.Starred)):
                for t in getattr(target, "elts", None) or [target.value]:
                    note(t, entry and (FIXED,))

        stack = list(body)[::-1]
        while stack:        # in source order, so a loop can use a table defined above it
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                continue
            if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
                value = n.value
                entry = None if value is None or isinstance(n, ast.AugAssign) else \
                    (value.value,) if isinstance(value, ast.Constant) else (FIXED,) if self.all_literal(value) else None
                for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                    note(t, entry)
            elif isinstance(n, (ast.For, ast.AsyncFor, ast.comprehension)):
                note(n.target, (FIXED,) if self.all_literal(n.iter) else None)
            elif isinstance(n, ast.withitem) and n.optional_vars is not None:
                note(n.optional_vars, None)
            stack.extend(list(ast.iter_child_nodes(n))[::-1])
        owner = self.scope_nodes[-1] if self.scope_nodes else None
        if isinstance(owner, (ast.FunctionDef, ast.AsyncFunctionDef)):
            a = owner.args
            for arg in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
                self.scope.constants.setdefault(arg.arg, []).append(None)

    def visit_If(self, node):
        self.visit(node.test)
        test = ast.unparse(node.test)
        self.conditions.append(test)
        for child in node.body:
            self.visit(child)
        self.conditions[-1] = f"not ({test})"
        for child in node.orelse:
            self.visit(child)
        self.conditions.pop()

    # ---------- calls ----------
    def visit_Call(self, node):
        name = self.dotted(node.func) or ""
        method = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        root = name.split(".")[0]
        kw = {k.arg: k.value for k in node.keywords if k.arg}
        if "server_side" in kw and self.constant(kw["server_side"]) is True:
            self.scope.server_side = True

        if "verify" in kw and self.is_false(kw["verify"]):
            direct = root in ("requests", "httpx")
            if direct or (method in HTTP_METHODS and self.uses("requests", "httpx")):
                self.add("PY-TLS-01", node, library=root if direct else "requests or httpx")
        if name == "ssl._create_unverified_context":
            self.add("PY-TLS-04", node, process_wide=False)
        self.injection_checks(node, name, method, kw)
        if self.uses("urllib3") and ("cert_reqs" in kw or "assert_hostname" in kw):
            if "cert_reqs" in kw and self.is_cert_none(kw["cert_reqs"]):
                self.add("PY-TLS-05", node, library="urllib3")
            elif "assert_hostname" in kw and self.is_false(kw["assert_hostname"]):
                self.add("PY-TLS-08", node, library="urllib3")
        if self.uses("aiohttp"):
            off = [k for k in ("ssl", "verify_ssl") if k in kw and self.is_false(kw[k])]
            if off and (root == "aiohttp" or method in HTTP_METHODS or method == "ws_connect"):
                self.add("PY-TLS-06", node, library="aiohttp")
        self.generic_visit(node)

    def injection_checks(self, node, name, method, kw):
        first = node.args[0] if node.args else kw.get("args") or kw.get("command") or kw.get("cmd")
        shell = name in SHELL_CALLS or (name in SHELL_OPTION and "shell" in kw
                                        and self.constant(kw["shell"]) is True)
        if shell and first is not None and not self.all_literal(first):
            self.add("PY-CMD-01", node)
        if method in SQL_METHODS and node.args and self.built_text(node.args[0]) and self.sql_text(node.args[0]):
            self.add("PY-SQL-01", node)
        if name in ("eval", "exec") and node.args and not self.all_literal(node.args[0]):
            self.add("PY-EVL-01", node)
        if name in LOADERS:
            self.add("PY-DES-01", node)
        elif name in ("yaml.load", "yaml.load_all"):
            loader = kw.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            if loader is None or self.dotted(loader) not in SAFE_YAML:
                self.add("PY-DES-01", node)
        elif name == "torch.load" and "weights_only" in kw and self.is_false(kw["weights_only"]):
            self.add("PY-DES-01", node)
        elif name == "numpy.load" and "allow_pickle" in kw and self.constant(kw["allow_pickle"]) is True:
            self.add("PY-DES-01", node)
        if method in ("extractall", "extract") and "filter" not in kw:
            owner = self.dotted(node.func.value)
            if owner and self.scope.lookup_tar(owner) or \
                    isinstance(node.func.value, ast.Call) and self.is_tar(node.func.value):
                self.add("PY-TAR-01", node)
        elif method in ("extractall", "extract") and self.constant(kw["filter"]) == "fully_trusted" and \
                self.uses("tarfile"):
            self.add("PY-TAR-01", node)
        if name == "tempfile.mktemp":
            self.add("PY-TMP-01", node)
        if method == "run" and self.uses("flask") and "debug" in kw and self.constant(kw["debug"]) is True:
            self.add("PY-DBG-01", node)
        for key, value in kw.items():
            self.secret(key, value, node)

    def is_tar(self, node):
        return self.dotted(node.func) in ("tarfile.open", "tarfile.TarFile", "tarfile.TarFile.open")

    def visit_With(self, node):
        for item in node.items:
            if isinstance(item.context_expr, ast.Call) and self.is_tar(item.context_expr) and \
                    item.optional_vars is not None:
                self.scope.tar_names.add(self.dotted(item.optional_vars))
        self.generic_visit(node)

    visit_AsyncWith = visit_With

    # ---------- assignments ----------
    def context_kind_of(self, value):
        if not isinstance(value, ast.Call):
            return None
        name = self.dotted(value.func)
        args = value.args + [k.value for k in value.keywords]
        if name == "ssl.create_default_context":
            server = any(self.dotted(a) == "ssl.Purpose.CLIENT_AUTH" for a in args)
            return "server" if server else "client"
        if name == "ssl.SSLContext":
            proto = self.dotted(args[0]) if args else None
            if proto == "ssl.PROTOCOL_TLS_SERVER":
                return "server"
            if proto is None and not args or proto in LEGACY_PROTOCOLS:
                return "legacy"
            return "client"
        return None

    def visit_Assign(self, node):
        for target in node.targets:
            if isinstance(target, (ast.Tuple, ast.List)) and isinstance(node.value, (ast.Tuple, ast.List)) \
                    and len(target.elts) == len(node.value.elts):
                for t, v in zip(target.elts, node.value.elts):
                    self.assign(t, v, node)
            else:
                self.assign(target, node.value, node)
        if not (self.dotted(node.targets[0]) == "ssl._create_default_https_context"
                and self.dotted(node.value) == "ssl._create_unverified_context"):
            self.visit(node.value)

    def visit_AugAssign(self, node):
        if isinstance(node.target, ast.Name) and isinstance(node.op, ast.Add) and \
                self.has_text(node) and not self.all_literal(node.value):
            start = self.scope.constants.get(node.target.id) or []
            if any(v and isinstance(v[0], str) and SQL_WORDS.search(v[0]) for v in start) or \
                    self.sql_text(node.value):
                self.scope.texts[node.target.id] = True
        self.visit(node.value)

    def visit_Dict(self, node):
        for k, v in zip(node.keys, node.values):
            label = isinstance(v, ast.Constant) and sum(     # the same value twice is a label, not a secret
                isinstance(o, ast.Constant) and o.value == v.value for o in node.values) > 1
            if isinstance(k, ast.Constant) and isinstance(k.value, str) and not label:
                self.secret(k.value, v, v)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self.assign(node.target, node.value, node)
            self.visit(node.value)

    def assign(self, target, value, node):
        name = self.dotted(target)
        if isinstance(target, ast.Subscript) and isinstance(self.constant(target.slice), str):
            self.secret(self.constant(target.slice), value, node)
        if name is None:
            return
        last = name.split(".")[-1]
        self.secret(last, value, node)
        if isinstance(value, ast.Call) and self.is_tar(value):
            self.scope.tar_names.add(name)
        if isinstance(target, ast.Name):
            built = self.built_text(value)
            if built and (self.sql_text(value) or isinstance(value, ast.Name)):
                self.scope.texts[name] = True
            elif name in self.scope.texts and not self.conditions:
                self.scope.texts[name] = False
        if RANDOM_NAME.search(last) and any(
                isinstance(n, ast.Call) and (self.dotted(n.func) or "").startswith("random.")
                and self.dotted(n.func) not in ("random.SystemRandom",)
                and not (self.dotted(n.func) or "").startswith("random.SystemRandom.") for n in ast.walk(value)):
            self.add("PY-RND-01", node)
        if name == "ssl._create_default_https_context" and \
                self.dotted(value) == "ssl._create_unverified_context":
            self.add("PY-TLS-04", node, process_wide=True)
            return
        kind = self.context_kind_of(value)
        if kind:
            holder = self.scope
            if name.startswith("self.") and holder.parent:
                holder = holder.parent
            holder.context_kind[name], holder.context_node[name] = kind, value
        if not isinstance(target, ast.Attribute):
            return
        owner = self.dotted(target.value)
        if target.attr == "verify" and self.is_false(value) and self.uses("requests"):
            self.add("PY-TLS-02", node, library="requests")
        elif target.attr in ("verify_mode", "check_hostname") and self.uses("ssl"):
            off = self.is_cert_none(value) if target.attr == "verify_mode" else self.is_false(value)
            slot = "verify" if target.attr == "verify_mode" else "host"
            self.scope.writes.setdefault(owner, {"verify": [], "host": []})[slot].append(
                (off, node, list(self.conditions)))

    def finish_scope(self):
        """One defect per context: verify_mode and check_hostname are repaired together."""
        held = self.conditions
        for owner, w in self.scope.writes.items():
            kind = self.scope.lookup("context_kind", owner)
            if kind == "server" or self.scope.server_side:
                continue    # a server that does not ask clients for certificates is not this defect
            def off(slot):  # a later unconditional write that turns the check on wins
                state = None
                for is_off, node, cond in w[slot]:
                    if is_off:
                        state = (node, cond)
                    elif not cond:
                        state = None
                return state
            verify, host = off("verify"), off("host")
            if verify or host:
                node, self.conditions = verify or host
                other = host if verify else None
                self.add("PY-TLS-03" if verify else "PY-TLS-08", node, context=owner,
                         related_lines=[other[0].lineno] if other else [])
        self.conditions = held
        if not self.scope.server_side:
            for owner, kind in self.scope.context_kind.items():
                modes = self.scope.writes.get(owner, {}).get("verify", [])
                if kind == "legacy" and not modes:
                    self.add("PY-TLS-07", self.scope.context_node[owner], context=owner)


def fingerprint(items):
    """Stable when lines move; changes when the file, function, rule or flagged code changes."""
    seen = {}
    for f in items:
        key = "|".join([f["rule"], f["file"], f["scope"], " ".join(f["code"].split())])
        n = seen[key] = seen.get(key, 0) + 1
        f["fingerprint"] = hashlib.sha256(f"{key}|{n}".encode()).hexdigest()[:16]


def python_files(root):
    if os.path.isfile(root):
        yield root
        return
    for base, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            if name.endswith((".py", ".pyw")):
                yield os.path.join(base, name)


def load_dispositions(path):
    if not path or not os.path.exists(path):
        return {}
    out = {}
    for d in json.load(open(path, encoding="utf-8"))["dispositions"]:
        missing = [k for k in ("fingerprint", "decision", "reason", "approved_by", "approved_on", "expires")
                   if not str(d.get(k, "")).strip()]
        if missing:
            raise ValueError(f"disposition {d.get('fingerprint', '?')} is missing {', '.join(missing)}")
        if d["decision"] not in ("accepted_risk", "false_positive"):
            raise ValueError(f"disposition {d['fingerprint']}: unknown decision {d['decision']!r}")
        dt.date.fromisoformat(d["expires"])
        out[d["fingerprint"]] = d
    return out


def scan(root, dispositions=None, today=None, facts=None):
    day, today = today, (today or dt.date.today()).isoformat()
    root = os.path.abspath(root)
    base = root if os.path.isdir(root) else os.path.dirname(root)
    findings, not_scanned, count, trees = [], [], 0, []
    for path in python_files(root):
        rel = os.path.relpath(path, base).replace(os.sep, "/")
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
            tree = ast.parse(raw, filename=rel)
            enc = tokenize.detect_encoding(io.BytesIO(raw).readline)[0]
            scanner = Scanner(rel, raw.decode(enc))
            scanner.visit(tree)
            legacy.run(scanner, tree)
            checks_more.run(scanner, tree)
        except (SyntaxError, ValueError, OSError, RecursionError) as exc:
            not_scanned.append({"file": rel, "reason": f"{type(exc).__name__}: {exc}"})
            if isinstance(exc, SyntaxError):
                items = legacy.python2(rel, raw.decode("utf-8", "replace"))
                fingerprint(items)
                findings.extend(items)
            continue
        count += 1
        trees.append((rel, tree, scanner.lines))
        items = sorted(scanner.found, key=lambda f: (f["line"], f["column"], f["rule"]))
        fingerprint(items)
        findings.extend(items)
    if os.path.isdir(root):
        items = checks_safety.project(trees) + legacy.project(base, facts, day) + (exposure.findings(base) if exposure else [])
        fingerprint(items)
        findings.extend(items)
    for f in findings:
        d = (dispositions or {}).get(f["fingerprint"])
        f["status"] = "open" if not d else d["decision"] if d["expires"] >= today else "open"
        if d:
            f["disposition"] = dict(d, expired=d["expires"] < today)
    return {"tool": "python-security-defect-testing/scan.py", "version": VERSION, "exposure_checked": bool(exposure),
            "files_scanned": count, "not_scanned": not_scanned, "findings": findings}


def parse(ap):
    """The arguments, with who, where and why."""
    return attribution.parse(ap) if attribution else ap.parse_args()


def trail(what, about, where, earlier=(), evidence=""):
    """What came before, and this step. Empty when the skill was downloaded without the rest of the catalog."""
    return attribution.stamp(what, about, where, earlier=earlier, evidence=evidence) if attribution else []


def trail_text(rows):
    return "\n" + attribution.section(rows) if attribution and rows else ""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("path")
    ap.add_argument("--out", help="write the full JSON result to this file")
    ap.add_argument("--dispositions", help="human-approved exceptions (JSON)")
    ap.add_argument("--facts", help="package facts from legacy.py --collect")
    a = parse(ap)
    if not os.path.exists(a.path):
        ap.error(f"no such path: {a.path}")
    try:
        result = scan(a.path, load_dispositions(a.dispositions),
                      facts=json.load(open(a.facts, encoding="utf-8")) if a.facts else None)
    except (ValueError, KeyError, OSError) as exc:
        print(f"Disposition or facts file rejected: {exc}", file=sys.stderr)
        return 2
    result["attribution"] = trail("code scanned", f"{len(result['findings'])} candidates", os.path.basename(os.path.abspath(a.path)))
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
    for f in result["findings"]:
        when = f"  only when: {' and '.join(f['only_when'])}" if f["only_when"] else ""
        print(f"{f['status']:<15} {f['rule']} {f['cwe']} {f['fingerprint']} "
              f"{f['file']}:{f['line']} in {f['scope']}{when}")
    for n in result["not_scanned"]:
        print(f"NOT SCANNED     {n['file']}: {n['reason']}")
    if not result["exposure_checked"]:
        print("NOT CHECKED     public exposure: the exposure-guard folder is missing. Download the whole catalog folder.")
    if a.out and exposure and exposure.git(os.path.dirname(os.path.abspath(a.out)), "ls-files", "--error-unmatch", os.path.abspath(a.out)):
        print(f"WARNING         {a.out} is tracked by git. Findings must not be committed.")
    still_open = [f for f in result["findings"] if f["status"] == "open"]
    print(f"{result['files_scanned']} files scanned, {len(result['not_scanned'])} not scanned, "
          f"{len(still_open)} open candidates, {len(result['findings']) - len(still_open)} with a human disposition")
    return 1 if still_open else 2 if result["not_scanned"] else 0


if __name__ == "__main__":
    sys.exit(main())
