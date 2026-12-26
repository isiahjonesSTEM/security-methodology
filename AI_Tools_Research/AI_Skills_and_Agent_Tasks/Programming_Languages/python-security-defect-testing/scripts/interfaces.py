#!/usr/bin/env python3
"""List every API, user and external interface with its inputs, and check the attributes of each one.

  python3 interfaces.py PROJECT [--out interfaces.json]

For each interface: is a login check seen, does it change state, and for every input: is its type, its range
or length, and its allowed values checked before use. Reads source only; it does not call anything.
scan.py uses this file too, so every gap is also a finding with an ID, a place in the fix order and a next skill.
Exit codes: 0 = no gaps seen, 1 = gaps, 2 = error.
"""
import argparse
import ast
import json
import os
import re
import sys

RULES = {
    "PY-API-01": ("CWE-306", "Endpoint that changes something, with no login or permission check seen"),
    "PY-API-02": ("CWE-20", "Outside value used without a type, range or allowed-value check"),
    "PY-API-03": ("CWE-209", "Internal error text sent back to the caller"),
    "PY-API-04": ("CWE-770", "Request body or upload read without a size limit"),
}
AUTH = re.compile(r"auth|login|permission|jwt|role|require_|requires|current_user|api_?key|verify_token|session\[|hmac|principal", re.I)
CHECKER = re.compile(r"valid|check|clean|sanit|escape|secure|quote|fullmatch|match|schema|allow|verify|parse_obj|normalize", re.I)
CONVERT = {"int", "float", "bool", "UUID", "uuid.UUID", "Decimal", "decimal.Decimal", "datetime.date.fromisoformat",
           "datetime.datetime.fromisoformat", "ipaddress.ip_address", "ipaddress.ip_network", "len", "isinstance"}
VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "websocket", "route", "api_route"}
CHANGES = {"POST", "PUT", "PATCH", "DELETE", "WEBSOCKET"}
CLIENTS = ("requests", "httpx", "aiohttp", "session", "client", "self.session", "mock")
REQUEST = re.compile(r"^(flask\.request|request|self\.request|req)\.(args|form|values|json|GET|POST|data|files|headers|cookies|"
                     r"query_params|path_params|query|match_info|view_args|FILES|body)$")
LOOSE = {"str", "Any", "typing.Any", "dict", "list", "object", "bytes", "Dict", "List", "Request", "fastapi.Request"}


NOT_SERVICES = re.compile(r"(^|\.)(w3\.org|openxmlformats\.org|xmlsoap\.org|purl\.org|example\.(com|org|net)|schemas\.microsoft\.com)$|"
                          r"\.(local|localhost|test|invalid|internal|lan)$")


def outside_host(text, scheme="https?"):
    """Host name when text is the address of something beyond this machine and its private network."""
    m = re.match(rf"{scheme}://([^/:?#\s{{}}]+)", text)
    host = m.group(1).split("@")[-1].lower() if m else ""
    if "." not in host or NOT_SERVICES.search(host):
        return None
    if re.match(r"(127|10|192\.168|169\.254|172\.(1[6-9]|2\d|3[01]))\.", host) or host == "0.0.0.0":
        return None
    return host


def endpoint(s, node):
    """(kind, methods, path) when a function or handler method is an interface."""
    for d in node.decorator_list:
        call = d if isinstance(d, ast.Call) else None
        name = s.dotted(call.func if call else d) or ""
        last, owner = name.split(".")[-1], name.rsplit(".", 1)[0]
        kw = {k.arg: k.value for k in call.keywords} if call else {}
        path = call.args[0].value if call and call.args and isinstance(call.args[0], ast.Constant) else ""
        if "." in name and last in VERBS and owner not in CLIENTS and "mock" not in owner and str(path).startswith(("/", "<", "^")) \
                or "." in name and last in VERBS and path == "" and call and call.args and owner not in CLIENTS and "mock" not in owner:
            methods = [e.value.upper() for e in getattr(kw.get("methods"), "elts", []) if isinstance(e, ast.Constant)]
            return "HTTP endpoint", methods or (["GET"] if last in ("route", "api_route") else [last.upper()]), str(path)
        if last == "api_view":
            return "HTTP endpoint", [e.value.upper() for e in getattr(call.args[0] if call and call.args else None, "elts", [])
                                     if isinstance(e, ast.Constant)] or ["GET"], ""
        if last in ("tool", "function_tool") or name.endswith(".resource"):
            return "AI agent tool", ["CALL"], ""
        if last in ("task", "shared_task", "subscriber", "agent"):
            return "Queue or message consumer", ["MESSAGE"], ""
        if last in ("command", "callback") and s.uses("click", "typer"):
            return "Command line", ["RUN"], ""
    return None


def handler(s, cls, node):
    bases = " ".join(s.dotted(b) or "" for b in cls.bases)
    if "HTTPRequestHandler" in bases and node.name.startswith("do_"):
        return "HTTP endpoint", [node.name[3:]], ""
    if re.search(r"(StreamRequestHandler|DatagramRequestHandler|BaseRequestHandler)", bases) and node.name == "handle":
        return "Socket service", ["CONNECT"], ""
    if re.search(r"(APIView|MethodView|Resource|HTTPEndpoint|RequestHandler|\bView|ViewSet)", bases) and node.name in VERBS:
        return "HTTP endpoint", [node.name.upper()], ""
    if bases.split(".")[-1].endswith("Servicer") and not node.name.startswith("_"):
        return "RPC service", ["CALL"], ""
    return None


def inspect_function(s, node, kind, methods, path, cls=None):
    text = "\n".join(ast.unparse(d) for d in node.decorator_list)
    text += "\n" + "\n".join(ast.unparse(d) for d in node.args.defaults + [d for d in node.args.kw_defaults if d])
    names = {(s.dotted(n) or "") for b in node.body for n in ast.walk(b) if isinstance(n, (ast.Name, ast.Attribute))}
    if cls is not None:
        text += "\n" + "\n".join(ast.unparse(b) for b in cls.body if isinstance(b, (ast.Assign, ast.AnnAssign)))
        text += "\n" + "\n".join(ast.unparse(d) for d in cls.decorator_list)
    login = bool(AUTH.search(text) or any(AUTH.search(n) for n in names))
    inputs = {}     # label -> {"names": variables that hold it, "node", "checks"}
    body = [n for b in node.body for n in ast.walk(b)]

    def outside(n):
        if isinstance(n, ast.Subscript) and REQUEST.match(s.dotted(n.value) or ""):
            return ast.unparse(n)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr in ("get", "getlist") and \
                REQUEST.match(s.dotted(n.func.value) or "") and n.args:
            return ast.unparse(n)
        return None
    if kind != "Command line":
        typed = dict(re.findall(r"<(?:(\w+):)?(\w+)>", path) and [(b, a) for a, b in re.findall(r"<(?:(\w+):)?(\w+)>", path)])
        for a in node.args.posonlyargs + node.args.args + node.args.kwonlyargs:
            if a.arg in ("self", "cls", "request", "req", "context", "ctx", "response", "db", "session", "websocket", "client", "userdata"):
                continue
            note = ast.unparse(a.annotation) if a.annotation else ""
            if "Depends" in note or "Depends" in text and re.search(rf"\b{a.arg}\b", text):
                continue
            strict = note and re.split(r"[\[ |]", note)[0] not in LOOSE and not note.startswith("Optional[str")
            inputs[a.arg] = {"names": {a.arg}, "node": a, "type": note or typed.get(a.arg) or "not stated",
                             "checks": (["type"] if strict or typed.get(a.arg) in ("int", "float", "uuid") else [])}
    for n in body:
        label = outside(n)
        if label:
            item = inputs.setdefault(label, {"names": set(), "node": n, "type": "text from the request", "checks": []})
            for m in body:      # x = request.args["a"], and x = int(request.args["a"])
                if isinstance(m, ast.Assign) and any(k is n for k in ast.walk(m.value)):
                    item["names"] |= {t.id for t in m.targets if isinstance(t, ast.Name)}
    raw = sorted({s.dotted(n) for n in body if isinstance(n, ast.Attribute) and s.dotted(n) in
                  ("self.path", "self.headers", "self.rfile", "self.request", "self.data")})
    for label, item in inputs.items():
        def mine(n):
            return any(isinstance(k, ast.Name) and k.id in item["names"] or k is item["node"] for k in ast.walk(n))
        for n in body:
            if isinstance(n, ast.Call):
                name = s.dotted(n.func) or (n.func.attr if isinstance(n.func, ast.Attribute) else "")
                if any(mine(a) for a in n.args) and (name in CONVERT or name.split(".")[-1] in CONVERT):
                    item["checks"].append("length" if name == "len" else "type")
                elif any(mine(a) for a in n.args + [k.value for k in n.keywords]) and CHECKER.search(name):
                    item["checks"].append(f"calls {name}")
                if any(k.arg == "type" and mine(n.func) for k in n.keywords):
                    item["checks"].append("type")
            elif isinstance(n, ast.Compare) and mine(n) and not any(
                    isinstance(c, ast.Constant) and c.value is None for c in n.comparators):
                item["checks"].append("allowed values" if any(isinstance(o, (ast.In, ast.NotIn, ast.Eq)) for o in n.ops) else "range")
    used = [i for i in inputs.values() if any(isinstance(n, ast.Name) and n.id in i["names"] or n is i["node"] for n in body)]
    leaks = []
    for h in (n for n in body if isinstance(n, ast.ExceptHandler)):
        for r in (x for b in h.body for x in ast.walk(b) if isinstance(x, ast.Return) and x.value or
                  isinstance(x, ast.Call) and (s.dotted(x.func) or "").endswith("wfile.write")):
            inside = [k for k in ast.walk(r)]
            if h.name and any(isinstance(k, ast.Name) and k.id == h.name for k in inside) or \
                    any((s.dotted(k) or "") == "traceback.format_exc" for k in inside if isinstance(k, ast.Attribute)):
                leaks.append(r)
    big = [n for n in body if isinstance(n, ast.Call) and not n.args and re.match(
        r"^(flask\.)?request\.(get_data|body|stream\.read)$|^(file|upload|photo|document)\.(file\.)?read$", s.dotted(n.func) or "")]
    return {"kind": kind, "name": node.name if cls is None else f"{cls.name}.{node.name}", "file": s.path, "line": node.lineno,
            "methods": methods, "path": path, "changes_state": bool(set(methods) & CHANGES), "login_check": login,
            "inputs": [{"name": k, "type": v["type"], "checks": sorted(set(v["checks"])), "used": v in used}
                       for k, v in inputs.items()] + [{"name": k, "type": "raw request data", "checks": ["read by hand, not followed"], "used": True}
                                                      for k in (raw if cls is not None else [])]}, inputs, used, leaks, big


def walk(s, tree):
    registered = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Attribute) and isinstance(n.value, ast.Name) and \
                n.targets[0].attr in ("on_message", "on_connect", "on_request"):
            registered[n.value.id] = ("Queue or message consumer", ["MESSAGE"], "")
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.args and isinstance(n.args[0], ast.Name) and \
                n.func.attr == "register_function":
            registered[n.args[0].id] = ("RPC service", ["CALL"], "")
    for n in ast.walk(tree):
        if isinstance(n, ast.ClassDef):
            for m in n.body:
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    e = handler(s, n, m) or endpoint(s, m)
                    if e:
                        yield m, n, e
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            e = endpoint(s, n) or registered.get(n.name)
            if e and not any(isinstance(c, ast.ClassDef) and n in c.body for c in ast.walk(tree)):
                yield n, None, e


def services(s, tree):
    """Outside services named in the code: third parties that receive or supply data."""
    for n in ast.walk(tree):
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and outside_host(n.value):
            yield {"kind": "External service", "name": outside_host(n.value), "file": s.path, "line": n.lineno,
                   "checks": ["encrypted"] if n.value.startswith("https") else []}


def options(s, tree):
    """Command line options, typed input and environment variables: listed, not counted as gaps."""
    for n in ast.walk(tree):
        if not isinstance(n, (ast.Call, ast.Subscript)):
            continue
        name = s.dotted(n.func if isinstance(n, ast.Call) else n.value) or ""
        if isinstance(n, ast.Call) and name.endswith(".add_argument") and s.uses("argparse") and n.args:
            kw = {k.arg: k.value for k in n.keywords}
            checks = [k for k in ("type", "choices") if k in kw] or (["type"] if "action" in kw else [])
            yield {"kind": "Command line option", "name": getattr(n.args[0], "value", "?"), "file": s.path, "line": n.lineno, "checks": checks}
        elif name in ("os.environ", "os.getenv", "os.environ.get") and (isinstance(n, ast.Subscript) or n.args):
            key = n.slice if isinstance(n, ast.Subscript) else n.args[0]
            yield {"kind": "Environment variable", "name": getattr(key, "value", None) or ast.unparse(key), "file": s.path, "line": n.lineno, "checks": []}
        elif name == "input" and isinstance(n, ast.Call):
            yield {"kind": "Typed input", "name": "input()", "file": s.path, "line": n.lineno, "checks": []}


def run(s, tree, add):
    limit = any(isinstance(n, ast.Constant) and n.value == "MAX_CONTENT_LENGTH" or
                isinstance(n, (ast.Name, ast.Attribute)) and "max_content_length" in (s.dotted(n) or "").lower() for n in ast.walk(tree))
    everywhere = any(isinstance(d, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
        "before_request" in ast.unparse(x) or "middleware" in ast.unparse(x) for x in d.decorator_list) and AUTH.search(ast.unparse(d))
        for d in ast.walk(tree))
    out = []
    for node, cls, (kind, methods, path) in walk(s, tree):
        row, inputs, used, leaks, big = inspect_function(s, node, kind, methods, path, cls)
        row["login_check"] = row["login_check"] or everywhere
        out.append(row)
        if row["changes_state"] and not row["login_check"]:
            add("PY-API-01", node, head_only=True, interface=row["name"])
        if kind != "Command line":
            for label, item in inputs.items():
                if item in used and not item["checks"]:
                    use = next((n for b in node.body for n in ast.walk(b) if n is item["node"] or
                                isinstance(n, ast.Name) and n.id in item["names"] and isinstance(n.ctx, ast.Load)), node.body[0])
                    add("PY-API-02", use, inside=node, input=label, interface=row["name"])
        for n in leaks:
            add("PY-API-03", n, interface=row["name"])
        if not limit:
            for n in big:
                add("PY-API-04", n, interface=row["name"])
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("project")
    ap.add_argument("--out")
    a = ap.parse_args()
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import scan
    base = os.path.abspath(a.project)
    if not os.path.exists(base):
        ap.error(f"no such path: {a.project}")
    rows, opts, skipped = [], [], []
    for path in scan.python_files(base):
        rel = os.path.relpath(path, base if os.path.isdir(base) else os.path.dirname(base)).replace(os.sep, "/")
        try:
            tree = ast.parse(open(path, "rb").read())
        except (SyntaxError, ValueError, OSError):
            skipped.append(rel)
            continue
        s = scan.Scanner(rel, "")
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                s.visit_Import(n)
            elif isinstance(n, ast.ImportFrom):
                s.visit_ImportFrom(n)
        rows += run(s, tree, lambda *x, **y: None)
        opts += options(s, tree)
        opts += services(s, tree)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            json.dump({"interfaces": rows, "options": opts, "not_read": skipped}, fh, indent=2)
    gaps = 0
    for r in rows:
        bad = [i["name"] for i in r["inputs"] if i["used"] and not i["checks"] and r["kind"] != "Command line"]
        login = "login check seen" if r["login_check"] else "NO LOGIN CHECK SEEN" if r["changes_state"] else "open, read only"
        gaps += len(bad) + (r["changes_state"] and not r["login_check"])
        print(f"{r['kind']}: {'/'.join(r['methods'])} {r['path']} {r['name']}  {r['file']}:{r['line']}  {login}")
        for i in r["inputs"]:
            print(f"    {i['name']}  type: {i['type']}  checks: {', '.join(i['checks']) or ('NONE SEEN' if i['used'] else 'not used')}")
    for host in sorted({o["name"] for o in opts if o["kind"] == "External service"}):
        at = [o for o in opts if o["kind"] == "External service" and o["name"] == host]
        plain = "" if all(o["checks"] for o in at) else "  CLEAR TEXT"
        print(f"External service: {host}  {at[0]['file']}:{at[0]['line']}" + (f" and {len(at) - 1} more" if len(at) > 1 else "") + plain)
    kinds = {k: sum(o["kind"] == k for o in opts) for k in sorted({o["kind"] for o in opts})}
    by_hand = sum(any(c == "read by hand, not followed" for i in r["inputs"] for c in i["checks"]) for r in rows)
    print(f"{len(rows)} interfaces, {gaps} gaps, {by_hand} that parse requests by hand and need input testing" + "".join(f", {n} {k.lower()}{'s' if n != 1 else ''}" for k, n in kinds.items()))
    for f in skipped:
        print(f"NOT READ  {f}")
    return 1 if gaps else 0


if __name__ == "__main__":
    sys.exit(main())
