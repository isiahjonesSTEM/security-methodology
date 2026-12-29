#!/usr/bin/env python3
"""Checks that depend on where a value comes from and what was already checked. flow.py calls them while it walks the code."""
import re

import checks_proto
from checks_more import More
import patterns
from flow import NO, Silent, plain, prop, strip, text, value, walk
from jslook import begins, callback, caught, fixed, inside

EXEC = re.compile(r"^((mz|fs-extra-promise)/)?(child_process|cross-spawn|execa|shelljs|sync-exec|async-execute|node-cmd|child-process-promise|child-process-es6-promise|exec-sh|promisify-child-process|cp|zx|exec-then|async-exec)(\.(\w+))?$|(^this|\.)\.?(child_process|childProcess|cp)\.(\w+)$|^(util\.)?promisify\(\)$")
SHELL = {"exec", "execSync", "execAsync"}
DIRECT = {"spawn", "spawnSync", "execFile", "execFileSync", "fork"}
FS = re.compile(r"^(fs|fs\.promises|fs-extra|graceful-fs|jsonfile|Deno|Bun|mz/fs|original-fs)\.(readFile|readFileSync|writeFile|writeFileSync|appendFile|appendFileSync|createReadStream|createWriteStream|unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync|open|openSync|readdir|readdirSync|mkdir|mkdirSync|mkdirs|rename|renameSync|copyFile|copyFileSync|copy|move|remove|stat|statSync|lstat|access|accessSync|exists|existsSync|chmod|symlink|readTextFile|writeTextFile|readJson|writeJson|outputFile|cp|cpSync|truncate|watch|file|write|realpath)$")
FETCH = re.compile(r"^(fetch|node-fetch|cross-fetch|undici\.(fetch|request|stream)|axios(\.(get|post|put|delete|patch|head|request))?|axios\.create\(\)\.(get|post|put|delete|patch|request)|got(\.\w+)?|request(\.(get|post|put|del|delete|patch|head))?|request-promise(-native)?(\.\w+)?|superagent\.(get|post|put|del|patch)|needle(\.\w+)?|https?\.(get|request)|http2\.connect|ky(\.\w+)?|phin|bent|urllib\.request|wreck\.\w+|download|image-downloader\.image)$")
BROWSER_GO = re.compile(r"^(?:\?)?(puppeteer|playwright).*\.goto$|\?(page|browserPage)\.goto$")
SQLCALL = re.compile(r"(mysql|mysql2|pg|postgres|sqlite3|better-sqlite3|mssql|oracledb|mariadb|tedious|knex|sequelize|typeorm|prisma|PrismaClient|sql\.js|snowflake|clickhouse|odbc|ibm_db|cassandra|node:sqlite|sqlite|bun:sqlite|DatabaseSync|wa-sqlite|libsql).*\.(query|execute|run|all|get|each|exec|prepare|raw|batch|unsafe|queryRaw|simpleExecute|streamQuery)$")
SQLNAME = re.compile(r"(^|\.)\??(db|database|conn|connection|pool|client|con|sql|knex|sequelize|mysql|pg|tx|trx|session|dbConn|dbClient|database_|dataSource|queryRunner|manager|repository|stmt|sqlite|entityManager)(\(\))?\.(query|execute|run|all|get|each|exec|prepare|raw|unsafe)$", re.I)
RAW = re.compile(r"(\.(literal|raw|whereRaw|havingRaw|orderByRaw|groupByRaw|joinRaw|selectRaw|fromRaw|\$queryRawUnsafe|\$executeRawUnsafe|createSqlQuery|unsafe))$")
ORMTEXT = re.compile(r"\.(where|andWhere|orWhere|having|orderBy|addOrderBy|groupBy|addSelect|innerJoin|leftJoin|createQueryBuilder)$")
SQLTEXT = re.compile(r"^\s*(--[^\n]*\n\s*)?(select\b.*|insert\s+(or \w+ )?into\b.*|update\s+\S*.*|delete\s+from\b.*|create\s+(table|view|index|database|user|or)\b.*|drop\s+\w+.*|alter\s+\w+.*|merge\s+into\b.*|exec(ute)?\s+\w+.*|with\s+\w+\s+as\b.*|replace\s+into\b.*|truncate\s+.*|call\s+\w+.*|use\s+\w*|grant\b.*|show\b.*|pragma\b.*)", re.I | re.S)
NOSQL = re.compile(r"\.(find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndRemove|findOneAndReplace|findById|findByIdAndUpdate|updateOne|updateMany|update|deleteOne|deleteMany|remove|countDocuments|count|exists|aggregate|distinct|where|replaceOne|findAndModify)$")
MONGOISH = re.compile(r"mongo|model\(\)|\.collection\(\)|monk|nedb|couch|\?[A-Z]\w+\.|\?(collection|coll|users?|col|model|db)\.|Model\.", re.I)
HTML_RES = re.compile(r"^(http\.res(\.(status|type|set|header|code)\(\))*\.(send|end|write)|http\.res\.status\(\)\.send|hapi\.h\.response|hono\.c\.html)$")
JQHTML = {"html", "append", "prepend", "after", "before", "replaceWith", "wrap", "wrapAll", "wrapInner", "parseHTML"}
JQ = re.compile(r"^(\$|jQuery)(\(\)(\.\w+\(\))*)?\.|^\?\$\w+(\.\w+\(\))*\.|^\$\.|^jQuery\.")
MERGE = re.compile(r"^(lodash|_|lodash/fp|underscore)\.(merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep)$|^(lodash\.(merge|mergewith|defaultsdeep|set)|deepmerge|merge-deep|deep-extend|extend|just-extend|merge|mixin-deep|defaults-deep|assign-deep|merge-options|deep-assign|merge-recursive|object-merge|hoek\.\w+|@hapi/hoek\.\w+)$|^(\$|jQuery)\.extend$")
SETPATH = re.compile(r"^(lodash\.set|_\.set|lodash\.setWith|set-value|dot-prop\.set|dot-prop|object-path\.set|dset|dset\.dset|just-safe-set|property-expr\.setter|jsonpath\.value|jsonpath\.apply|objectpath\.set|dottie\.set|nested-property\.set|@hapi/hoek\.set|unset-value|dot-object\.(set|str|object)|flat\.unflatten|undefsafe|keypath|setvalue)$")
UNSAFE_LOAD = re.compile(r"^(node-serialize|serialize-to-js|funcster|cryo|serialijse|un-eval|node-serialize-to-js|bson-old)\.(unserialize|deserialize|deepDeserialize|parse|deserializeUnsafe)$|^v8\.deserialize$|^(js-yaml|yaml)\.(loadAll|load)$")
EVALUATOR = re.compile(r"^(jsonata|expr-eval|mathjs|angular-expressions|static-eval|notevil|safe-eval|safer-eval|jsonpath|jsonpath-plus|JSONPath|eval5|sval|expression-eval|filtrex|json-logic-js|vm2|sandboxjs|isolated-vm)(\(\))?(\.\w+)*$|\.(\$eval|\$parse|compileExpression)$|^angular\.\$parse$")
TEMPLATES = re.compile(r"^(handlebars|ejs|pug|jade|nunjucks|lodash|_|underscore|mustache|dot|doT|swig|eta|squirrelly|twig|liquidjs|hogan\.js|art-template|velocityjs|marko|consolidate\.\w+|Handlebars)(\(\))?\.(compile|render|renderString|template|parseAndRender|compileClient|precompile|renderSync|parse)$|^lodash\.template$|\.renderString$")
RESP_OUT = re.compile(r"^http\.res(\.status\(\)|\.code\(\))?\.(send|json|end|write|jsonp)$")
SIZE_FN = re.compile(r"^(Buffer\.(alloc|allocUnsafe|allocUnsafeSlow)|Array|Buffer|ArrayBuffer|SharedArrayBuffer|Uint8Array|Uint16Array|Uint32Array|Float32Array|Float64Array)$")
AI = re.compile(r"(openai|anthropic|@anthropic-ai/sdk|@google/gen\w*|ollama|langchain|@langchain/\w+|cohere\w*|mistral\w*|groq\w*|ai\.(generateText|streamText)|\?(llm|openai|anthropic|chatModel|genAI)).*(\.create|\.invoke|\.call|\.generate\w*|\.chat|\.complete|\.stream|generateText|streamText)$", re.I)
WRITE_DEV = re.compile(r"\.(writeRegisters?|writeCoils?|writeSingleRegister|writeSingleCoil|writeMultipleRegisters|writeMultipleCoils|writeFC(5|6|15|16)|writeItems|writeTag|writeTagGroup|writeSymbol|writeProperty|writeSingleNode|writeVariable|writeRaw|writeAttribute|plcWrite|writeValue|setTagValue|SetTagValue|writeTagValue|writeOutput|digitalWrite|analogWrite|writeSync|setpoint|writeSetpoint)$|^(digitalWrite|analogWrite|Tags\(\)\.Write|setPoint)$")
DEV_LIB = re.compile(r"modbus|jsmodbus|nodes7|s7|opcua|ads|ethernet-ip|st-ethernet-ip|bacnet|onoff|rpio|pigpio|johnny-five|serialport|knx|snmp|plc|scada|hmi|HMIRuntime|Tags|\?(client|plc|device|tag|session|master|conn|relay|pump|valve|motor|heater|led|out|port|gateway)\b|^digitalWrite|^analogWrite|omron|mc-protocol|this\.", re.I)
AIOUT = re.compile(r"(openai|anthropic|ollama|langchain|llm|genai|chatmodel|gemini|mistral|cohere)", re.I)

TOOL = {"JS-CMD-01", "JS-CMD-02", "JS-FIL-01", "JS-SQL-01", "JS-SQL-04", "JS-NET-01", "JS-COD-01"}
EXTENSION = re.compile(r"\b(chrome|browser)\.(runtime|tabs|storage|scripting)\.")


def loose(e, u, deep):
    """A part of a command that is not fixed: a parameter or a field, joined with other text."""
    e = strip(e)
    if deep > 6 or fixed(e) is not None:
        return None
    look = u.look
    if e.k == "Tpl":
        parts = e.items
    elif e.k == "Bin" and e.op == "+":
        parts = [e.a, e.b]
    elif e.k == "Arr":
        parts = [x for x in e.items if x is not None]
    elif e.k == "Cond":
        parts = [e.a, e.b]
    elif e.k == "Log":
        parts = [e.a, e.b]
    elif e.k == "Call" and e.f.k == "Mem" and e.f.prop in ("join", "concat", "trim", "toString", "replace"):
        parts = [e.f.obj, *(e.args if e.f.prop == "concat" else ())]
    elif e.k == "Call" and (look.cname(e.f) in ("util.format", "sprintf-js.sprintf", "String", "JSON.stringify") or re.match(r"path\.", look.cname(e.f) or "")):
        parts = e.args
    elif e.k == "Id":
        b = getattr(e, "bind", None)
        if b is None or b.kind in ("import", "function", "class"):
            return None
        if b.kind == "param":
            return e if deep else None
        vals = [w[1] for w in b.writes if hasattr(w[1], "k")] + ([b.init] if hasattr(b.init, "k") and not b.key else [])
        for v in vals:
            if v is not e and strip(v).k != "Id" or deep == 0:
                got = loose(v, u, deep + 1)
                if got is not None:
                    return got
        return None
    elif e.k == "Mem" and not e.computed:
        cn = look.cname(e)
        root = e
        while root.k in ("Mem", "Call"):
            root = strip(root.obj if root.k == "Mem" else root.f)
        if re.match(r"(process|os|path|module)\.", cn) or e.prop in ("length", "pid", "version", "port") or root.k == "Id" and getattr(root, "bind", None) is not None and root.bind.kind in ("import", "const") and root.bind.scope is look.top:
            return None
        return e if deep else None
    else:
        return None
    for p in parts:
        got = loose(p.e if p.k == "Spread" else p, u, deep + 1)
        if got is not None:
            return got
    return None


def short(e):
    """In a?.b.c nothing after the question mark runs when a is missing."""
    while e.k in ("Mem", "Call", "NonNull"):
        if getattr(e, "opt", False) and not getattr(e, "paren", False):
            return True
        if getattr(e, "paren", False):
            return False
        e = e.obj if e.k == "Mem" else e.f if e.k == "Call" else e.e
    return False


def say(v):
    return f"value comes from {v.why}" if v.why else ""


class FlowChecks(More, Silent):
    def __init__(self, reports):
        self.reports, self.engine = reports, None

    # nothing to say about these
    def on_enter(self, f, env, top): pass
    def on_drop(self, n, v): pass
    def on_name(self, n, v, env): pass
    def on_assign(self, n, target, v, env): pass
    def on_cond(self, n, a, b): pass
    def on_logic(self, n, a, b): pass

    def on_unary(self, n, v):
        self.more_unary(n, v)

    def hit(self, rule, n, v=None, note="", names=(), **kw):
        e = self.engine
        r = self.reports.get(e.u.path)
        if r is None:
            return
        why = say(v) if v is not None else ""
        if v is not None and v.t and not v.out:
            return
        if v is not None and v.why and "tool" in v.why and rule in TOOL:
            rule = "JS-MCP-01"
        r.hit(rule, getattr(n, "at", n.line), n.fn, "; ".join(x for x in (note, why) if x), names or name_of(n), outside=bool(v is not None and v.t - {"caller", "env"}), end_line=n.end_line if n.end_line - n.line < 12 else None, once=kw.get("once"))

    @staticmethod
    def app(v):
        """From outside of the program, not only from the caller of a module."""
        return bool(v.t - {"caller", "env"} & v.t) and v.out

    # ------------------------------------------------ calls
    def on_call(self, n, cn, args, base, env):
        self.engine.now = FlowChecks.last = env
        a = args[0] if args else None
        last = cn.rsplit(".", 1)[-1]
        self.code(n, cn, last, args, base)
        self.commands(n, cn, last, args)
        self.databases(n, cn, last, args, base)
        self.files(n, cn, last, args, base)
        self.net(n, cn, last, args)
        self.pages(n, cn, last, args, base)
        self.objects(n, cn, last, args)
        self.texts(n, cn, last, args, base)
        self.plant(n, cn, last, args, base, env)
        self.more_call(n, cn, last, args, base)
        if cn in ("jsonwebtoken.decode", "jose.decodeJwt", "jwt-decode", "jwt-decode.jwtDecode", "jwt_decode", "jwt-simple.decode") and a is not None and a.out and not re.search(r"verify\(", self.engine.u.text[n.fn.start:n.fn.end] if n.fn else ""):
            if cn != "jwt-simple.decode" or len(args) > 2 and args[2].c is True:
                self.hit("JS-ACC-03", n, a)
        if AI.search(cn) and args:
            sys_ = [m for m in walk(n, "Obj") if (text(prop(m, "role")) or "") in ("system", "developer")]
            for m in sys_ + [n.args[0]] if n.args else []:
                x = prop(m, "content") if m in sys_ else prop(m, "system", "systemInstruction")
                if x is not None and strip(x).k in ("Tpl", "Bin", "Id", "Mem", "Call"):
                    v = self.engine.quiet(x, env)
                    if v.out and v.ty not in ("number", "boolean"):
                        self.hit("JS-INJ-09", x, v)
        if SIZE_FN.match(cn) and a is not None and a.out and a.ty in ("number", None) and not a.high:
            self.hit("JS-BIN-03", n, a)
        if last in ("setTimeout", "setInterval") and len(args) > 1 and args[1].out and self.app(args[1]) and not args[1].high:
            self.hit("JS-NUM-15", n, args[1], "used as a waiting time")
        if last == "repeat" and a is not None and a.out and not a.high and base.ty in ("string", None) or last in ("padStart", "padEnd") and a is not None and a.out and not a.high:
            self.hit("JS-RES-09", n, a)
        if last in ("push", "unshift") and n.args and any(x.k == "Spread" for x in n.args):
            v = args[[x.k for x in n.args].index("Spread")]
            if self.app(v) and "len" not in v.ok:
                self.hit("JS-ARR-13", n, v)

    # ---- text that becomes code
    def code(self, n, cn, last, args, base):
        a = args[0] if args else None
        if a is None:
            return
        x = strip(n.args[0])
        if cn in ("eval", "execScript", "window.eval", "Function", "vm.runInThisContext", "vm.runInNewContext", "vm.runInContext", "vm.compileFunction", "globalThis.eval", "setImmediate") and a.may("code") and a.ty != "function" and x.k != "Fn":
            self.hit("JS-COD-02" if cn.startswith("vm.") else "JS-COD-01", n, a)
        elif cn in ("setTimeout", "setInterval") and a.may("code") and a.ty in ("string",) and x.k != "Fn":
            self.hit("JS-COD-01", n, a, "text given to a timer")
        elif re.search(r"^vm2(\.VM\(\)|\.NodeVM\(\)|\(\))\.run$", cn) and a.may("code"):
            self.hit("JS-COD-02", n, a, "vm2 has no maintainer and can be left")
        elif re.search(r"^vm\.Script\(\)\.run|\.executeJavaScript$|webContents\.executeJavaScript|\.evaluateJavaScript$|\.injectJavaScript$", cn) and a.may("code"):
            self.hit("JS-COD-01", n, a)
        elif EVALUATOR.search(cn) and any(v.may("code") for v in args):
            self.hit("JS-COD-07", n, next(v for v in args if v.may("code")), plain(cn))
        elif TEMPLATES.search(cn) and a.may("code") and a.ty != "object" and not (cn.endswith(".render") and cn.split(".")[0] not in ("ejs", "mustache", "eta", "dot", "twig", "squirrelly", "art-template", "pug", "jade")):
            self.hit("JS-COD-03", n, a, plain(cn))
        if re.search(r"^(http\.res|\?res)\.render$|^\?app\.render$|express\(\)\.render$", cn) and len(args) > 1:
            y = strip(n.args[1])
            if args[1].out and args[1].any and y.k != "Obj" or y.k == "Obj" and any(p.k == "Spread" and self.engine.quiet(p.e, _env()).out for p in y.props):
                self.hit("JS-COD-06", n, args[1])
        if cn in ("require", "import", "require.resolve", "module.createRequire()", "importScripts") and a.may("path") and "in" not in a.ok and not (x.k in ("Tpl", "Bin") and re.match(r"\.{1,2}/", begins(n.args[0])) and "path1" in a.ok):
            if cn != "require.resolve" and self.app(a):
                self.hit("JS-COD-04", n, a)
        if last in ("then",) and base.ty == "promise":
            return

    def on_pick(self, n, f, base, key, env):
        """obj[name](...)"""
        if key.out and key.ty not in ("number",) and not ({"own", "key", "checked"} & key.ok) and not base.t:
            if self.app(key):
                self.hit("JS-COD-05", n, key)

    # ---- commands
    def commands(self, n, cn, last, args):
        m = EXEC.match(cn)
        if not m or not args:
            return
        name = last if "." in cn else "exec" if re.match(r"(sync-exec|node-cmd|exec-sh|async-execute|exec-then|async-exec)$", cn) else "spawn"
        opts = next((x for x in n.args[1:] if value(x) is not None and value(x).k == "Obj"), None)
        shell = prop(opts, "shell") if opts is not None else None
        in_shell = name in SHELL or cn in ("execa.command", "execa.commandSync", "shelljs.exec", "node-cmd.run", "node-cmd.get", "node-cmd.runSync") or shell is not None and fixed(shell) not in (False, None) or name in ("command", "commandSync")
        a = args[0]
        fixed_cmd = text(n.args[0])
        if in_shell:
            v = a if a.may("cmd") else next((v for v in args[1:2] if v.may("cmd") and (shell is not None) and v.ty != "object"), None)
            if v is not None:
                self.hit("JS-CMD-01", n, v)
            elif fixed_cmd is None and a.c is NO and "cmd" not in a.ok and a.ty not in ("function", "number"):
                x = loose(n.args[0], self.engine.u, 0)
                if x is not None and not self.engine.peek(x, self.engine.now).ok & {"cmd", "checked"}:
                    self.hit("JS-CMD-01", n, None, f"{self.engine.u.text_of(x, 40)} is not fixed; look where it comes from", names=[name1(strip(x))])
        elif name in DIRECT | {"spawn", "sync"}:
            if a.may("cmd") and self.app(a) and "in" not in a.ok:
                self.hit("JS-CMD-01", n, a, "the program itself is chosen from outside")
            elif a.t == {"caller"} and a.may("cmd") and name not in ("fork",) and strip(n.args[0]).k in ("Tpl", "Bin"):
                self.hit("JS-CMD-01", n, a)
            lst = value(n.args[1]) if len(n.args) > 1 else None
            v = args[1] if len(args) > 1 else None
            if v is not None and v.t and lst is not None:
                sh = fixed_cmd or ""
                if re.search(r"(^|/)(sh|bash|zsh|cmd(\.exe)?|powershell(\.exe)?|pwsh)$", sh) and v.may("cmd"):
                    self.hit("JS-CMD-01", n, v, "the program is a shell")
                elif re.search(r"\.(bat|cmd)$|^(npm|npx|yarn|pnpm)$", sh) and v.may("cmd"):
                    self.hit("JS-CMD-04", n, v)
                elif lst.k == "Arr" and self.app(v) and "cmdarg" not in v.ok:
                    ends_ = [text(x) for x in lst.items if x is not None]
                    for i, x in enumerate(lst.items):
                        if x is None or "--" in ends_[:i]:
                            continue
                        y = self.engine.quiet(x.e if x.k == "Spread" else x, _env())
                        w = y if y.t else (v if strip(x).k in ("Id", "Mem") else None)
                        if w is not None and w.out and w.ty != "number" and "cmdarg" not in w.ok and strip(x).k not in ("Tpl", "Bin") and "path" not in w.ok:
                            if i == 0 or not (ends_[i - 1] or "").startswith("-") or True:
                                self.hit("JS-CMD-02", n, w)
                                break
                elif lst.k != "Arr" and self.app(v) and v.any and "cmdarg" not in v.ok:
                    self.hit("JS-CMD-02", n, v)
        if self.app(a) or any(self.app(v) for v in args[1:2]):
            e = prop(opts, "env") if opts is not None else None
            if e is not None and (strip(e).k == "Mem" and strip(e).prop == "env" or strip(e).k == "Obj" and any(p.k == "Spread" and strip(p.e).k == "Mem" and strip(p.e).prop == "env" for p in strip(e).props)):
                self.hit("JS-CMD-07", e)

    # ---- databases
    def databases(self, n, cn, last, args, base):
        if not args:
            return
        a, x = args[0], strip(n.args[0])
        sqlish = (SQLCALL.search(cn) or SQLNAME.search(cn)) and not re.search(r"\.(redis|cache|map|headers|searchParams)", cn, re.I)
        q = a
        if x.k == "Obj":                                       # query({text: ...})
            t = prop(x, "text", "sql", "sqlText", "query")
            if t is not None:
                q, x = self.engine.quiet(t, _env()) if a.props is None else a.props.get("text") or a.props.get("sql") or a.props.get("sqlText") or a.props.get("query") or a, strip(t)
        sql_text = SQLTEXT.match(q.txt or begins(x) or "")
        if sqlish or sql_text and last in ("query", "execute", "run", "all", "get", "each", "exec", "prepare", "raw", "$queryRawUnsafe", "$executeRawUnsafe"):
            if q.may("sql") and (q.ty == "string" or sqlish and self.app(q)) and "in" not in q.ok:
                if RAW.search(cn):
                    self.hit("JS-SQL-04", n, q)
                elif re.search(r"(order|group)\s+by\s+['\"`]?$|\bfrom\s+['\"`]?$|\binto\s+['\"`]?$|\bupdate\s+['\"`]?$|\btable\s+['\"`]?$", self.before(x) or "", re.I):
                    self.hit("JS-SQL-05", n, q)
                else:
                    self.hit("JS-SQL-01", n, q)
            if len(args) > 1 and re.search(r"mysql", cn) or len(args) > 1 and sqlish and "?" in (text(n.args[0]) or ""):
                v = args[1]
                items = value(n.args[1])
                for y in items.items if items is not None and items.k == "Arr" else [items]:
                    if y is None:
                        continue
                    w = self.engine.quiet(y, _env()) if y is not items else v
                    if self.app(w) and w.any and w.ty not in ("string", "number") and "type" not in w.ok and "shape" not in w.ok:
                        self.hit("JS-SQL-06", n, w)
                        break
        elif RAW.search(cn) and a.may("sql") and re.search(r"sequelize|knex|Sequelize|prisma|\?(db|trx|qb|sql|query)|typeorm|drizzle|sql", cn, re.I):
            self.hit("JS-SQL-04", n, a)
        elif ORMTEXT.search(cn) and a.may("sql") and a.ty == "string" and x.k in ("Tpl", "Bin") and not MONGOISH.search(cn):
            self.hit("JS-SQL-04", n, a)
        elif re.search(r"\.(orderBy|order|groupBy|orderByRaw|addOrderBy)$", cn) and a.out and self.app(a) and a.may("sql") and not ({"in", "key", "checked", "own"} & a.ok):
            self.hit("JS-SQL-05", n, a)
        if NOSQL.search(cn) and (MONGOISH.search(cn) or base.ty is None and re.search(r"One|Many|Documents|findBy", last)):
            f0 = strip(n.args[0])
            orm = f0.k == "Obj" and any(p.k == "Prop" and p.key == "where" for p in f0.props) and not re.search(r"prisma", self.engine.u.text, re.I)       # Sequelize and TypeORM take no operators from plain objects
            v = self.object_with(n.args[0], a) if not orm else None
            if v is not None:
                self.hit("JS-SQL-02", n, v)
        if last in ("mapReduce", "group", "$where") and any(v.may("code") and v.ty == "string" for v in args) and MONGOISH.search(cn):
            self.hit("JS-SQL-03", n, next(v for v in args if v.may("code")))
        for y in walk(n.args[0], "Prop") if x.k == "Obj" else ():
            if y.key in ("$where", "$function", "$accumulator") and y.value is not None and self.engine.quiet(y.value, _env()).may("code"):
                self.hit("JS-SQL-03", y, self.engine.quiet(y.value, _env()))
        if re.search(r"redis", cn, re.I) and last in ("eval", "evalsha", "sendCommand") and a.may("code") and strip(n.args[0]).k in ("Tpl", "Bin") or re.search(r"influx|neo4j|session\(\)|\?session|cypher|gremlin", cn, re.I) and last in ("query", "queryRaw", "run", "submit", "queryRows", "collectRows") and a.may("sql") and a.ty == "string" and not sql_text and not SQLCALL.search(cn):
            self.hit("JS-SQL-08", n, a)
        for y in walk(n.args[0], "Prop") if x.k == "Obj" and re.search(r"elastic|opensearch|\?(es|client)\.search", cn, re.I) else ():
            if y.key == "query_string" and y.value is not None:
                w = prop(y.value, "query")
                if w is not None and self.engine.quiet(w, _env()).may("sql"):
                    self.hit("JS-SQL-08", y, self.engine.quiet(w, _env()))

    @staticmethod
    def before(x):
        """The fixed text right before the first outside part."""
        if x.k == "Tpl":
            return x.texts[0]
        if x.k == "Bin" and x.op == "+":
            t = text(x.a)
            return t if t is not None else FlowChecks.before(strip(x.a)) if strip(x.a).k in ("Bin", "Tpl") else None
        return None

    def object_with(self, node, v):
        """An outside value that can be an object with $ operators, in a filter."""
        x = strip(node)
        if x.k == "Obj":
            for p in x.props:
                if p.k == "Prop" and p.value is not None and not p.computed:
                    y = strip(p.value)
                    w = self.engine.quiet(y, self.engine.now) if y.k != "Obj" else None
                    if y.k == "Obj":
                        if any(isinstance(q.key, str) and q.key in ("$eq", "$in") for q in y.props if q.k == "Prop"):
                            continue
                        w = self.object_with(y, None)
                    if w is not None and self.app(w) and w.any and w.ty not in ("string", "number", "boolean") and not ({"type", "shape"} & w.ok):
                        return w
            return None
        if v is not None and self.app(v) and v.any and v.ty not in ("string", "number") and not ({"type", "shape"} & v.ok):
            return v
        return None

    # ---- files
    def files(self, n, cn, last, args, base):
        if not args:
            return
        a = args[0]
        if FS.match(cn) or cn in ("http.res.sendFile", "http.res.download", "send", "koa-send", "http.res.sendfile", "serve-static"):
            both = args[:2] if last in ("rename", "renameSync", "copyFile", "copyFileSync", "copy", "move", "cp", "cpSync", "symlink") else args[:1]
            if cn in ("send", "koa-send"):
                both = args[1:2]
            for v in both:
                if v.out and v.ty not in ("number", "object", "boolean") and v.t - {"caller", "env", "args", "file"}:
                    if v.may("path"):
                        opts = next((x for x in n.args[1:] if value(x) is not None and value(x).k == "Obj"), None)
                        if cn in ("http.res.sendFile", "http.res.download", "send", "koa-send") and opts is not None and prop(opts, "root") is not None:
                            return
                        if "starts" in v.ok and "resolved" in v.ok:
                            self.hit("JS-FIL-02", n, v, "startsWith without a separator at the end")
                        elif cn.startswith(("http.res", "send", "koa-send")) and not v.txt:
                            self.hit("JS-FIL-09", n, v)
                        else:
                            self.hit("JS-FIL-01", n, v, "checked before the path was resolved" if {"starts", "dots"} & v.ok else "")
                        return
        if last in ("mv",) and re.search(r"files?\b", cn) and a.may("path") and a.out:
            self.hit("JS-FIL-05", n, a)
        if last in ("writeFile", "writeFileSync", "createWriteStream", "outputFile") and "originalname" in "".join(map(str, [getattr(m, "prop", "") for m in walk(n.args[0], "Mem")])) and "path" not in a.ok:
            pass

    # ---- other servers
    def net(self, n, cn, last, args):
        if not args:
            return
        a = args[0]
        if FETCH.match(cn) or BROWSER_GO.search(cn) or cn in ("net.connect", "net.createConnection", "tls.connect", "dns.lookup") or cn.endswith("sendNotification"):
            v = a
            x = strip(n.args[0])
            if x.k == "Obj" and a.props is not None:
                v = next((a.props[k] for k in ("url", "uri", "baseURL", "host", "hostname") if k in a.props and a.props[k].out), None)
            if v is None or not self.app(v) or v.ty in ("number", "boolean") or v.t <= {"answer", "file", "args"} or not v.t - {"answer", "file", "args", "env", "caller"}:
                return
            if browser(self.engine.u):
                return
            if {"host", "url", "checked", "in"} & v.ok:
                return
            begin = begins(x if x.k != "Obj" else prop(x, "url", "uri", "baseURL", "host", "hostname") or x)
            if re.match(r"(https?|wss?)://[^/?#]+[/?#]", begin) or begin.startswith("/") and not begin.startswith("//") or v.txt and re.match(r"(https?|wss?)://[^/?#]+[/?#]", v.txt):
                return
            if "tested" in v.ok or "starts" in v.ok or "dots" in v.ok:
                self.hit("JS-NET-02", n, v)
            else:
                self.hit("JS-NET-01", n, v)
        if re.search(r"httpProxy|http-proxy|createProxyServer|createProxyMiddleware|\?proxy", cn) and last in ("web", "ws", "createProxyMiddleware") and len(args) > 2 or cn in ("http-proxy-middleware.createProxyMiddleware",):
            o = prop(n.args[-1], "target")
            r = prop(n.args[-1], "router")
            if r is not None and callback(r) is not None and re.search(r"req\.(query|body|params|headers)", self.engine.u.text_of(r)):
                self.hit("JS-NET-09", n, None, "the request names the target")
            elif o is not None and self.engine.quiet(o, self.engine.now).out:
                self.hit("JS-NET-09", n, self.engine.quiet(o, self.engine.now))

    # ---- pages
    def pages(self, n, cn, last, args, base):
        if not args:
            return
        a, x = args[0], strip(n.args[0])
        if cn in ("document.write", "document.writeln") and a.may("html"):
            self.hit("JS-DOM-01", n, a)
        elif last == "insertAdjacentHTML" and len(args) > 1 and args[1].may("html"):
            self.hit("JS-DOM-01", n, args[1])
        elif last == "createContextualFragment" and a.may("html"):
            self.hit("JS-DOM-01", n, a)
        elif last in JQHTML and JQ.search(cn) and a.may("html") and a.ty not in ("object", "function"):
            self.hit("JS-DOM-01", n, a)
        elif cn in ("$", "jQuery") and a.may("html") and a.ty == "string" and x.k != "Str" and a.t & {"page", "web", "answer"} and not re.match(r"[#.\w\[]", a.txt or begins(x) or ""):
            self.hit("JS-DOM-01", n, a, "text that begins with < becomes HTML")
        elif HTML_RES.match(cn) and a.may("html") and a.ty not in ("object", "array") and self.app(a) and a.t - {"file", "answer"}:
            whole = self.engine.u.text[n.fn.start:n.end] if n.fn else self.engine.u.text[:n.end]
            if not re.search(r"(text/plain|application/(json|octet-stream|pdf|xml)|image/|text/csv)|\.type\(\s*['\"](json|text|txt)|\.json\(", whole):
                if a.any and x.k in ("Mem", "Id") and a.ty is None and "body" in a.why:
                    pass
                self.hit("JS-DOM-02", n, a)
        elif re.search(r"(^|\.)(setAttribute|setAttributeNS)$", cn) and len(args) > 1:
            k, v = args[-2], args[-1]
            if k.may("html") and k.out:
                self.hit("JS-DOM-10", n, k)
            elif v.may("html") and type(k.c) is str and re.match(r"(on\w+|style|srcdoc)$", k.c, re.I):
                self.hit("JS-DOM-10" if k.c == "style" else "JS-DOM-06", n, v)
            elif v.may("url") and type(k.c) is str and k.c.lower() in ("href", "src", "action", "formaction", "xlink:href") and not re.match(r"(https?:)?/|[#?]", v.txt or begins(n.args[-1])):
                self.hit("JS-DOM-04", n, v)
        elif re.search(r"(^|\.)(location\.(assign|replace)|window\.open|open)$", cn) and cn not in ("fs.open", "fs.promises.open") and a.may("url") and a.t & {"page", "web", "answer", "user"} and not re.match(r"(https?:)?/|[#?.]", a.txt or begins(x)) and "http" not in cn and browser(self.engine.u):
            self.hit("JS-DOM-04", n, a)
        elif re.search(r"bypassSecurityTrust(Html|Script|Url|ResourceUrl|Style)$", last) and (a.out or a.ty is None and x.k not in ("Str",)) and "html" not in a.ok:
            self.hit("JS-DOM-03", n, a if a.t else None, last)
        if re.search(r"(^|\.)electron\.shell\.openExternal$|^\?shell\.openExternal$", cn) and a.may("url") and not ({"host", "checked", "starts"} & a.ok) and a.out or last in ("loadURL",) and a.out and a.may("url") and not ({"host", "checked"} & a.ok):
            self.hit("JS-ELE-04", n, a)

    # ---- objects
    def objects(self, n, cn, last, args):
        if len(args) >= 1 and SETPATH.match(cn):
            k = args[0] if cn in ("property-expr.setter", "flat.unflatten") else args[1] if len(args) > 1 else None
            if k is not None and k.out and self.app(k) and not ({"key", "own", "in"} & k.ok):
                self.hit("JS-PRO-03", n, k)
                return
        if len(args) > 1 and MERGE.match(cn) and not SETPATH.match(cn):
            deep = not cn.endswith(".extend") or args[0].c is True
            v = next((v for v in args[1 if args[0].c is not True else 2:] if v.out and v.any and self.app(v) and "shape" not in v.ok), None)
            if v is not None and deep:
                self.hit("JS-PRO-04", n, v)
        if cn in ("Object.assign", "lodash.assign", "_.assign", "lodash.extend", "_.extend") and len(args) > 1:
            v = next((v for v in args[1:] if v.out and v.any and self.app(v) and v.t & {"web", "net"} and "shape" not in v.ok and v.ty != "string"), None)
            t = strip(n.args[0])
            if v is not None and t.k in ("Id", "Mem", "This", "New") and not re.search(r"options|params|filter|query|log|payload|result|response|out", name1(t), re.I):
                self.hit("JS-OBJ-03", n, v)
        if re.search(r"\.(create|build|insertOne|insertMany|insert|findByIdAndUpdate|findOneAndUpdate|updateOne|update|updateAttributes|save|bulkCreate|upsert)$", cn) and args and (MONGOISH.search(cn) or re.search(r"\?[A-Z]\w*\.|sequelize|repository|prisma", cn, re.I)):
            i = 1 if re.search(r"(AndUpdate|updateOne|\.update)$", cn) and len(args) > 1 else 0
            x = strip(n.args[i])
            v = args[i]
            if x.k == "Obj" and prop(x, "$set", "data") is not None:
                x = strip(prop(x, "$set", "data"))
                v = self.engine.quiet(x, self.engine.now)
            if self.app(v) and v.any and x.k != "Obj" and "shape" not in v.ok or x.k == "Obj" and any(p.k == "Spread" and self.whole(self.engine.quiet(p.e, self.engine.now)) for p in x.props):
                self.hit("JS-FRM-03", n, v)
        if UNSAFE_LOAD.match(cn) and args[:1] and args[0].out:
            if cn == "yaml.load" or cn == "js-yaml.load":
                sch = prop(n.args[1], "schema") if len(n.args) > 1 else None
                if self.engine.u.yaml4 and not (sch is not None and "UNSAFE" in self.engine.u.text_of(sch).upper()):
                    return
                if sch is not None and re.search(r"SAFE|JSON|FAILSAFE|CORE", self.engine.u.text_of(sch)) and "UNSAFE" not in self.engine.u.text_of(sch).upper():
                    return
            self.hit("JS-PAR-03", n, args[0], plain(cn))

    def whole(self, v):
        return self.app(v) and v.any and "shape" not in v.ok

    # ---- text
    def texts(self, n, cn, last, args, base):
        a = args[0] if args else None
        if a is None:
            return
        rx, subject = None, None
        if last in ("test", "exec") and base is not None and base.ty == "regex":
            rx, subject = base, a
        elif last in ("match", "replace", "replaceAll", "search", "split", "matchAll") and a.ty == "regex":
            rx, subject = a, base
        if rx is not None and type(rx.c) is tuple and subject.out and subject.ty not in ("number", "boolean") and "len" not in subject.ok:
            why = patterns.slow(*rx.c)
            if why and (why.startswith("grows with every") or subject.t - {"caller", "file", "env", "args"} or subject.t == {"caller"}):
                self.hit("JS-TXT-01", n, subject, why)
        if cn == "RegExp" and a.may("regex"):
            self.hit("JS-TXT-02", n, a)
        if last in ("match", "search") and a.may("regex") and a.ty == "string" and self.app(a) and strip(n.args[0]).k not in ("Str", "Re") and base.ty in ("string", None) and not base.t:
            self.hit("JS-TXT-02", n, a)
        if cn == "JSON.parse" and a.out and a.t - {"caller", "file"} and not caught(n):
            f = n.fn
            if not (f is not None and f.asyn and inside(n, "Try")):
                self.hit("JS-PAR-01", n, a)
        if cn in ("decodeURIComponent", "decodeURI") and a.out and a.t - {"caller", "file"} and not caught(n):
            self.hit("JS-TXT-14", n, a)
        if re.match(r"http\.res\.(setHeader|set|header|append|cookie)$", cn) and len(args) > 1 and args[1].may("hdr") and self.app(args[1]) and args[1].t & {"web"}:
            if last != "cookie":
                self.hit("JS-INJ-01", n, args[1])
        if re.match(r"(http\.res\.redirect|koa\.ctx\.redirect|http\.res\.writeHead|hono\.c\.redirect|next/navigation\.redirect|next/server\.NextResponse\.redirect|Response\.redirect)$", cn):
            i = 1 if len(args) > 1 and args[0].ty == "number" else 0
            v = args[i]
            x = strip(n.args[i])
            if last == "writeHead":
                h = next((y for y in n.args if value(y) is not None and value(y).k == "Obj"), None)
                loc = prop(h, "Location", "location") if h is not None else None
                if loc is None:
                    return
                v, x = self.engine.quiet(loc, self.engine.now), strip(loc)
            if v.may("url") and self.app(v) and not ({"host", "checked", "in"} & v.ok):
                t = v.txt or begins(x)
                if not re.match(r"(https?:)?//[^/?#]+[/?#]|/[^/\\]|[?#]", t) or re.match(r"/$", t):
                    self.hit("JS-INJ-02", n, v, "a check with startsWith('/') lets //host pass" if "rel" in v.ok else "")
        if re.search(r"(^|\.)(log|logger|console|winston|pino|bunyan|log4js|debug)(\(\))?(\.\w+\(\))*\.(info|warn|error|debug|log|verbose|trace|fatal)$", cn) and any(v.may("log") and v.ty == "string" and v.t & {"web", "net"} and strip(x).k in ("Tpl", "Bin") for v, x in zip(args, n.args)):
            v = next(v for v, x in zip(args, n.args) if v.may("log") and v.t & {"web", "net"} and strip(x).k in ("Tpl", "Bin"))
            self.hit("JS-INJ-03", n, v, once=f"log {n.fn.scope if n.fn else ''}")
        if re.search(r"(ldapjs?|ldapts|activedirectory|\?ldap\w*|\?client)(\.\w+\(\))?\.(search|searchEntries|findUser)$", cn):
            for y in walk(n, "Prop"):
                if y.key == "filter" and y.value is not None:
                    w = self.engine.quiet(y.value, self.engine.now)
                    if w.may("ldap") and w.ty == "string":
                        self.hit("JS-INJ-04", y, w)
        if re.search(r"^(xpath|xpath\.\w+|libxmljs.*\.(get|find)|.*\.evaluate|xpath\.useNamespaces\(\))$", cn) and a.may("sql") and a.ty == "string" and strip(n.args[0]).k in ("Tpl", "Bin", "Id") and re.search(r"//|@|\[", a.txt or begins(n.args[0]) or ""):
            self.hit("JS-INJ-05", n, a)
        if re.search(r"(nodemailer|\?transporter|\?mailer|\?transport|sendgrid|mailgun).*\.(sendMail|send)$", cn):
            for y in walk(n.args[0], "Prop"):
                if y.key in ("to", "from", "cc", "bcc", "subject", "replyTo", "headers") and y.value is not None:
                    w = self.engine.quiet(y.value, self.engine.now)
                    if w.may("hdr") and self.app(w) and w.t & {"web", "net"}:
                        self.hit("JS-INJ-07", y, w)
                        break
                if y.key == "html" and y.value is not None:
                    w = self.engine.quiet(y.value, self.engine.now)
                    if w.may("html") and self.app(w):
                        self.hit("JS-DOM-02", y, w, "in a mail")

    # ---- equipment
    def plant(self, n, cn, last, args, base, env):
        if not WRITE_DEV.search(cn) or not DEV_LIB.search(cn) or len(args) < 1:
            return
        v = next((v for v in reversed(args) if v.out), None)
        if v is not None and v.t & {"web", "net", "page", "user", "answer", "bus"}:
            if v.ty != "boolean" and not (v.low and v.high) and "checked" not in v.ok and "shape" not in v.ok:
                self.hit("JS-SAF-03", n, v, "a limit is missing" if not (v.low or v.high) else "only one side is limited")

    # ------------------------------------------------ places
    def on_new(self, n, cn, args, env):
        self.engine.now = FlowChecks.last = env
        self.more_new(n, cn, args)
        if cn == "Function" and args and any(v.may("code") for v in args):
            self.hit("JS-COD-01", n, next(v for v in args if v.may("code")))
        elif cn in ("vm.Script", "vm.SourceTextModule") and args and args[0].may("code"):
            self.hit("JS-COD-02", n, args[0])
        elif cn == "RegExp" and args and args[0].may("regex"):
            self.hit("JS-TXT-02", n, args[0])
        elif SIZE_FN.match(cn) and args and args[0].out and args[0].ty in ("number", None) and args[0].ty != "buffer" and not args[0].high and not args[0].any:
            self.hit("JS-BIN-03", n, args[0])
        elif cn in ("WebSocket", "EventSource") and args and args[0].may("url") and self.app(args[0]) and not re.match(r"wss?://[^/]+/", begins(n.args[0])) and not browser(self.engine.u):
            self.hit("JS-NET-01", n, args[0])
        elif re.search(r"PrismaClient|Sequelize", cn):
            pass
        elif re.search(r"^\?[A-Z]\w+$|mongoose\.model\(\)$|model\(\)$", cn) and args and self.whole(args[0]) and strip(n.args[0]).k in ("Mem", "Id") and self.engine.p.goes(n) is None and args[0].t & {"web"} and re.search(r"mongoose|sequelize|typeorm|Model|Schema|model", self.engine.u.text):
            self.hit("JS-FRM-03", n, args[0])
        elif cn == "Response" and args and args[0].may("html") and self.app(args[0]) and args[0].ty == "string" and re.search(r"text/html", self.engine.u.text_of(n)):
            self.hit("JS-DOM-02", n, args[0])

    def on_tag(self, n, cn, vals):
        if cn in ("zx.$", "$") and any(v.may("cmd") for v in vals) and n.quasi.texts[0].strip().startswith(("sh ", "bash ")):
            self.hit("JS-CMD-01", n, next(v for v in vals if v.may("cmd")))
        if re.search(r"(sql|Prisma)\.raw$", cn) and any(v.may("sql") for v in vals):
            self.hit("JS-SQL-04", n, next(v for v in vals if v.may("sql")))

    def on_text(self, n, v):
        """Joined text: a place where other languages begin."""
        self.more_text(n, v)
        if not v.may("html") or n.k not in ("Tpl", "Bin"):
            return
        if n.k == "Tpl" and re.search(r"<script\b[^>]*>[^<]*$", n.texts[0], re.I | re.S) and "json" in v.ok and self.app(v):
            self.hit("JS-DOM-07", n, v)
        elif n.k == "Tpl" and self.app(v) and any(re.search(r"<(script|style)\b[^>]*>[^<]*$|<[a-z][^>]*\s(on\w+|style)\s*=\s*[\"'][^\"']*$", "".join(n.texts[:i + 1]), re.I) and self.engine.quiet(x, self.engine.now).may("html") for i, x in enumerate(n.items)):
            self.hit("JS-DOM-06", n, v)

    def on_key(self, p, k):
        pass

    def on_write(self, n, target, base, key, v, env):
        self.engine.now = env
        self.more_write(n, target, base, key)
        name = key.c if type(key.c) is str else None
        cn = self.engine.u.look.cname(target)
        if target.computed and key.out and key.ty not in ("number", "boolean") and not ({"key", "own", "in", "checked"} & key.ok) and base.from_ != "bare" and base.ty not in ("array", "buffer"):
            if not re.search(r"(Map|Set)\(\)$|process\.env$|^http\.res", self.engine.u.look.cname(target.obj)):
                deep = strip(target.obj)
                inner = deep.k == "Mem" and deep.computed or base.from_ == "picked"
                web = self.app(key)
                if checks_proto.safe(n, target.prop, target.obj, self.engine):
                    return
                if key.from_ == "keys" and v.t and not inner:
                    if web and base.t:
                        pass
                    elif self.recursive(n) :
                        self.hit("JS-PRO-02", n, key)
                elif web and (inner or v.t or True) and key.from_ != "keys":
                    self.hit("JS-PRO-01", n, key, "" if inner else "one step deep: the key __proto__ sets the prototype of this object")
                elif inner and key.t == {"caller"}:
                    self.hit("JS-PRO-03" if re.search(r"split|path|keys", self.engine.u.text[n.fn.start:n.fn.end] if n.fn else "") else "JS-PRO-01", n, key)
        if name in ("innerHTML", "outerHTML", "srcdoc") and v.may("html"):
            self.hit("JS-EXT-03" if EXTENSION.search(self.engine.u.text) else "JS-DOM-01", n, v)
        elif cn in ("location", "location.href", "document.location", "document.location.href") and v.may("url") and v.out and not re.match(r"(https?:)?/|[?#.]|\w+/|mailto:", v.txt or begins(n.right) if n.k == "Asg" else ""):
            self.hit("JS-DOM-04", n, v)
        elif name in ("href", "src", "action") and v.may("url") and v.t & {"page", "web", "answer"} and not v.t <= {"answer"} and not re.match(r"(https?:)?/|[?#.]|blob:|data:|mailto:|\w+/", v.txt or (begins(n.right) if n.k == "Asg" else "")) and not cn.startswith("location") and browser(self.engine.u):
            self.hit("JS-DOM-04", n, v)
        elif name == "cssText" and v.may("html") and self.app(v):
            self.hit("JS-DOM-10", n, v)
        if cn in ("koa.ctx.body", "koa.ctx.response.body") and v.may("html") and v.ty == "string" and self.app(v):
            self.hit("JS-DOM-02", n, v)
        if DEV_LIB.search(cn) and re.search(r"(setpoint|\.write\(\)|SetValue|\.Value$)", cn) and v.out and not (v.low and v.high) and v.ty != "boolean" and re.search(r"HMIRuntime|Tags\(", cn):
            self.hit("JS-HMI-03", n, v)

    def recursive(self, n):
        f = n.fn
        if f is None:
            return False
        me = {f.name, f.label}
        text_ = self.engine.u.text[f.start:f.end]
        for c in walk(f, "Call"):
            d = strip(c.f)
            nm = d.name if d.k == "Id" else d.prop if d.k == "Mem" and not d.computed else None
            if nm and nm in me or self.engine.p.goes(c) is f or d.k == "Mem" and d.prop == "callee":
                return not re.search(r"__proto__|hasOwn|constructor['\"]", text_)
        return False

    def on_member(self, n, base, key, env):
        self.engine.now = env
        self.more_member(n, base, key)
        if n.opt or not base.miss and base.ty not in ("undefined", "null"):
            return
        if self.engine.outside_call and base.ty not in ("undefined", "null") and base.from_ not in ("find", "picked"):
            return
        o = strip(n.obj)
        if getattr(o, "k", "") == "Id" and o.name in ("undefined",):
            return
        if n.up is not None and n.up.k == "Un" and n.up.op in ("typeof", "delete"):
            return
        if caught(n) or short(n.obj) or self.engine.u.strict or base.from_ != "picked" and self.unsure(o, n):
            return
        what = "null" if base.miss == {"null"} or base.ty == "null" else "undefined"
        nm = self.engine.u.text_of(o, 60)
        if base.from_ in ("find", "picked"):
            if o.k == "Call" and o.f.k == "Mem" and o.f.prop == "get" and o.args and re.search(re.escape(self.engine.u.text_of(o.f.obj)) + r"\.has\(\s*" + re.escape(self.engine.u.text_of(o.args[0])) + r"\s*\)", self.engine.u.text[n.fn.start if n.fn else 0:n.start]):
                return
            self.hit("JS-NUL-02", n, None, f"{nm} can be {what}", names=[nm])
        elif base.ty in ("undefined", "null") and base.c is None:
            self.hit("JS-NUL-01", n, None, f"{nm} is {what} here", names=[nm])
        elif base.miss:
            self.hit("JS-NUL-01" if base.from_ != "typed" else "JS-NUL-03", n, None, f"{nm} can be {what} here", names=[nm])

    def unsure(self, o, n):
        """Another function may have given it a value in the meantime."""
        if getattr(o, "k", "") == "Id":
            b = getattr(o, "bind", None)
            if b is None:
                return False
            if b.kind != "param":
                return any(w[0].fn is not n.fn and w[0] is not b.node for w in b.writes)
            home = b.scope.home().node                      # tested outside, used in a function inside
            return home is not n.fn and home.k == "Fn" and re.search(rf"(!|\(|&&|\|\|)\s*{re.escape(b.name)}\s*(\)|&&|\|\||[!=]==?|\?(?![.?]))|(?<![\w$.]){re.escape(b.name)}\s*\?(?![.?])", self.engine.u.text[home.start:home.end]) is not None
        if getattr(o, "k", "") != "Mem":
            return False
        t = re.escape(re.sub(r"\s+", "", self.engine.u.text_of(o)).replace("?.", "."))
        f = n.fn
        before = re.sub(r"\s+|(?<=\w)\?(?=\.)", "", self.engine.u.text[f.start if f is not None else 0:n.start])
        return not re.search(rf"(?<![\w$.]){t}(===?(null|undefined)|!==?(null|undefined)|=(null|undefined)\b|&&|\)|\?[^.])|!{t}(?![\w$.(])", before)

    def on_unpack(self, p, v, node):
        if v is None or p.k not in ("ObjP", "ArrP"):
            return
        if (v.miss or v.ty in ("undefined", "null")) and not caught(p):
            self.hit("JS-NUL-07", p, None, "the value can be missing here")

    def on_bin(self, n, a, b, env):
        self.engine.now = env
        self.more_bin(n, a, b)
        op = n.op
        if op in ("/", "%") and b.out and b.ty != "string" and b.t & {"web", "net", "user", "answer", "bus", "page"} and not (b.low and "nan" in b.ok) and "checked" not in b.ok and b.c is NO:
            if not re.search(rf"{re.escape(name1(strip(n.b)) or '~')}\s*(===?|!==?|>|<)=?\s*0|!\s*{re.escape(name1(strip(n.b)) or '~')}\b", self.engine.u.text[n.fn.start:n.end] if n.fn else ""):
                self.hit("JS-NUM-08", n, b)
        elif op in ("/", "%") and b.c in (0, -0) and type(b.c) in (int, float):
            self.hit("JS-NUM-08", n, None, "the divisor is 0")
        if op == "+":
            for x, y in ((a, b), (b, a)):
                if x.out and x.ty in ("string",) and self.app(x) and y.ty == "number" and (x.from_ == "source" or strip(n.b if x is a else n.a).k == "Num") or x.from_ == "tofixed" and y.ty == "number":
                    self.hit("JS-NUM-02", n, x if x.t else None, "" if x.t else "toFixed gives text")
                    break
        if op in ("*", "-", "/") and False:
            pass
        if op in ("===", "=="):
            for x, y, m in ((a, b, n.a), (b, a, n.b)):
                if x.out and x.t & {"web", "net"} and x.ty in ("string", None) and y.t == {"env"} and re.search(r"secret|token|key|pass|hash|sig|hmac", self.engine.u.text_of(n), re.I):
                    self.hit("JS-ACC-12", n, x)
                    break

    def on_loop(self, n, v):
        pass

    def on_return(self, f, n, v):
        pass

    def on_throw(self, n, v):
        pass

    def on_await(self, n, v, env):
        self.engine.now = env

    def on_update(self, n, v):
        if v.ty in ("undefined",) and v.c is None and n.e.k == "Id":
            self.hit("JS-NUM-17", n, None, f"{n.e.name} has no value here")
        elif v.ty == "undefined" and n.e.k == "Mem":
            self.hit("JS-NUM-17", n, None, "nothing is stored there yet")

    def on_cast(self, n, v):
        if v.out and self.app(v) and v.any and "shape" not in v.ok and not re.match(r"(any|unknown|string|number|const|Record<string, ?(unknown|any)>)\b", n.type or "") and v.t - {"file"}:
            self.hit("JS-TSC-01", n, v, f"as {n.type[:60]}")

    def on_bang(self, n, v):
        if v.miss and v.from_ in ("find", "typed"):
            self.hit("JS-TSC-03", n, None, f"{self.engine.u.text_of(n.e, 60)} can be missing")

    def on_attr(self, n, a, v):
        if a.name == "dangerouslySetInnerHTML":
            h = v.props.get("__html") if v.props else v
            x = prop(a.value, "__html") if a.value is not None else None
            if h is not None and "html" not in h.ok and (h.out or h.c is NO and x is not None and strip(x).k not in ("Str", "Tpl") and not h.t and h.ty is None and not re.search(r"saniti|purify|escape|safe|t\(|translate|i18n", self.engine.u.text_of(x), re.I)):
                self.hit("JS-DOM-03", a, h if h.t else None)
        elif a.name in ("href", "src", "action", "formAction", "xlinkHref") and v.may("url") and v.t & {"page", "web", "answer"} and v.t - {"answer"} and not re.match(r"(https?:)?/|[?#.]|mailto:|tel:", v.txt or (begins(a.value) if a.value is not None else "")):
            self.hit("JS-DOM-04", a, v)
        elif a.name == "srcDoc" and v.may("html"):
            self.hit("JS-DOM-03", a, v)


def _env():
    from flow import Env
    return FlowChecks.last or Env()


FlowChecks.last = None


def browser(u):
    """True for code that runs in a page."""
    if getattr(u, "browser", None) is None:
        t = u.text
        server = re.search(r"require\(\s*['\"](node:)?(express|http|https|fs|child_process|net|koa|fastify|electron|worker_threads|crypto|path)['\"]|from\s+['\"](node:)?(express|http|https|fs|child_process|net|koa|fastify|next/server|crypto|path)['\"]", t)
        page = re.search(r"\b(document|window|localStorage|navigator)\.\w|from\s+['\"](react|vue|@angular/core|svelte)['\"]|\$\(", t)
        u.browser = bool(u.host in ("html", "vue", "svelte") or page and not server or re.search(r"(^|/)(public|static|client|frontend|www|browser|assets|components|pages)/", u.path) and not server)
    return u.browser


def name1(n):
    if n is None:
        return ""
    if n.k == "Id":
        return n.name
    if n.k == "Mem":
        return n.prop if not n.computed else ""
    if n.k == "Call":
        return name1(strip(n.f))
    return ""


def name_of(n):
    """Names a person looks for in the line."""
    out = []
    x = n.left if n.k == "Asg" else n
    for y in walk(x, "Id"):
        if y.name not in out:
            out.append(y.name)
        if len(out) > 5:
            break
    return out
