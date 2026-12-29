"""Checks that depend on where a value comes from and what is known about it: injection, paths, numbers, sizes, null."""
import re

import japi
import jlook
from japi import QUIET
from flow import INTS, NO, NUMBERS, WRAP, is_num, says
from jmodel import dotted, show

NONE = frozenset()
# class.method -> (arguments that matter, None = all; check; what makes the value harmless)
SINKS = {}


def sink(rule, clean, calls, args=None):
    for c in calls.split():
        SINKS.setdefault(c, []).append((args, rule, frozenset(clean.split()) | {"num", "checked"}))


sink("CMD-01", "cmd", "Runtime.exec ProcessBuilder.new ProcessBuilder.command CommandLine.parse CommandLine.new", (0,))
sink("CMD-06", "", "Runtime.exec", (1, 2))
sink("CMD-06", "", "System.setProperty System.setProperties System.load0 Connection.setCatalog Connection.setSchema Preferences.put0 Security.setProperty", None)
sink("SQL-01", "sql", "Statement.executeQuery Statement.executeUpdate Statement.execute Statement.addBatch Statement.executeLargeUpdate JdbcTemplate.query JdbcTemplate.queryForObject JdbcTemplate.queryForList JdbcTemplate.queryForMap JdbcTemplate.queryForRowSet JdbcTemplate.queryForInt JdbcTemplate.queryForLong JdbcTemplate.update JdbcTemplate.execute JdbcTemplate.batchUpdate SQLiteDatabase.rawQuery SQLiteDatabase.execSQL SqlRunner.run QueryRunner.query QueryRunner.update Handle.createQuery Connection.nativeSQL DSLContext.fetch DSLContext.execute", (0,))
sink("SQL-01", "sql", "SQLiteDatabase.query SQLiteDatabase.delete SQLiteDatabase.update", (1, 2))
sink("SQL-04", "sql", "Connection.prepareStatement Connection.prepareCall", (0,))
sink("SQL-02", "sql", "EntityManager.createQuery EntityManager.createNativeQuery Session.createQuery Session.createSQLQuery Session.createNativeQuery Session.createFilter Session.createMutationQuery Restrictions.sqlRestriction JdoQuery.setFilter PersistenceManager.newQuery", None)
sink("SQL-06", "", "BasicDBObject.parse Document.parse BasicQuery.new CqlSession.execute Jedis.eval CassandraTemplate.execute QueryBuilders.queryStringQuery QueryBuilders.wrapperQuery Criteria.where0", None)
sink("INJ-01", "ldap", "DirContext.search LdapContext.search InitialDirContext.search LdapTemplate.search Context.search", None)
sink("INJ-02", "crlf", "MimeMessage.setSubject MimeMessage.addHeader MimeMessage.setHeader Message.setSubject FTPClient.sendCommand FTPClient.sendSiteCommand", None)
sink("INJ-04", "url", "DriverManager.getConnection DataSource.setUrl DataSource.setURL HikariConfig.setJdbcUrl BasicDataSource.setUrl DriverManagerDataSource.setUrl", (0,))
sink("XML-05", "xpath", "XPath.evaluate XPath.compile XPathExpression.compile XPathAPI.selectNodeList XPathAPI.eval DocumentHelper.createXPath Node.selectNodes Node.selectSingleNode", (0,))
sink("FIL-01", "path", "FileInputStream.new FileOutputStream.new FileReader.new FileWriter.new RandomAccessFile.new File.new PrintWriter.new PrintStream.new Scanner.new0 Paths.get Path.of Files.newInputStream Files.newOutputStream Files.readAllBytes Files.readString Files.write Files.writeString Files.lines Files.delete Files.deleteIfExists Files.copy Files.move Files.newBufferedReader Files.newBufferedWriter Files.createFile Files.createDirectories Files.readAllLines FileUtils.readFileToString FileUtils.writeStringToFile FileUtils.openInputStream Class.getResourceAsStream ClassLoader.getResourceAsStream ServletContext.getResourceAsStream ServletContext.getRealPath ZipFile.new JarFile.new FileSystemResource.new MultipartFile.transferTo", None)
sink("FIL-01", "path", "Path.resolve Path.resolveSibling", (0,))
sink("WEB-04", "", "URL.openStream URL.openConnection URL.getContent RestTemplate.getForObject RestTemplate.getForEntity RestTemplate.postForObject RestTemplate.exchange HttpGet.new HttpPost.new HttpPut.new WebClient.uri Jsoup.connect Socket.new Socket.connect HttpRequest.newBuilder ImageIO.read0 OkHttpClient.newCall", None)
sink("WEB-03", "redirect", "HttpServletResponse.sendRedirect RedirectView.new ModelAndView.redirect", None)
sink("WEB-11", "", "HttpServletRequest.getRequestDispatcher ServletContext.getRequestDispatcher ServletRequest.getRequestDispatcher", None)
sink("WEB-02", "crlf url", "HttpServletResponse.setHeader HttpServletResponse.addHeader HttpServletResponse.addCookie Cookie.new ServletResponse.setHeader", None)
sink("WEB-09", "", "HttpSession.setAttribute HttpSession.putValue", None)
sink("RFL-01", "", "Class.forName ClassLoader.loadClass Beans.instantiate BeanUtils.instantiateClass0", (0,))
sink("RFL-02", "", "Class.getMethod Class.getDeclaredMethod Class.getField Class.getDeclaredField PropertyUtils.getProperty PropertyUtils.setProperty", None)
sink("RFL-03", "", "URLClassLoader.new", None)
sink("RFL-05", "", "GroovyClassLoader.parseClass GroovyClassLoader.defineClass ClassLoader.defineClass Lookup.defineClass Unsafe.defineAnonymousClass JavaCompiler.run JavaCompiler.getTask StandardJavaFileManager.getJavaFileObjects", None)
sink("RFL-07", "", "BeanUtils.populate BeanUtilsBean.populate BeanUtils.setProperty PropertyUtils.copyProperties BeanUtils.copyProperties", None)
sink("NAT-02", "path", "System.load System.loadLibrary Runtime.load Runtime.loadLibrary Native.load Native.loadLibrary Native.register", None)
sink("SER-01", "", "ObjectInputStream.readObject ObjectInputStream.readUnshared SerializationUtils.deserialize ObjectMessage.getObject0", None)
sink("SER-02", "", "XMLDecoder.readObject XStream.fromXML XStream.unmarshal Kryo.readClassAndObject Kryo.readObject0 HessianInput.readObject Hessian2Input.readObject Yaml.load Yaml.loadAll Yaml.loadAs0 JsonReader.jsonToJava Castor.unmarshal Burlap.readObject FSTObjectInput.readObject", None)
sink("RMI-03", "", "Context.lookup InitialContext.lookup InitialContext.doLookup Naming.lookup Context.lookupLink JndiTemplate.lookup Registry.lookup0", None)
sink("EXP-01", "", "ScriptEngine.eval GroovyShell.evaluate GroovyShell.parse Interpreter.eval PythonInterpreter.exec PythonInterpreter.eval Context.evaluateString Compilable.compile JexlScript.execute0 WebEngine.executeScript Context.eval", None)
sink("EXP-02", "", "SpelExpressionParser.parseExpression ExpressionParser.parseExpression Ognl.getValue Ognl.setValue Ognl.parseExpression MVEL.eval MVEL.executeExpression MVEL.compileExpression ExpressionFactory.createValueExpression ELProcessor.eval ELProcessor.getValue JexlEngine.createExpression ConstraintValidatorContext.buildConstraintViolationWithTemplate StringSubstitutor.replace0", None)
sink("EXP-03", "", "Velocity.evaluate VelocityEngine.evaluate Template.new PebbleEngine.getLiteralTemplate Handlebars.compileInline TemplateEngine.process0 Mustache.compile", None)
sink("XML-03", "", "TransformerFactory.newTransformer TransformerFactory.newTemplates SchemaFactory.newSchema", (0,))
sink("LOG-04", "", "Never.never")
sink("AND-07", "", "Never.never")
for _w in ("PrintWriter", "ServletOutputStream", "JspWriter", "Writer"):
    sink("WEB-01", "html", " ".join(f"{_w}.{m}" for m in ("print", "println", "write", "append", "format", "printf")), None)
sink("WEB-10", "html", "HttpServletResponse.sendError", (1,))
WRITERS = {"PrintWriter", "ServletOutputStream", "JspWriter", "Writer", "OutputStream", "BufferedWriter"}
LOGGERS = {"Logger", "Log", "Category", "FluentLogger", "SLF4JLogger"}
LOG_METHODS = {"info", "warn", "error", "debug", "trace", "severe", "warning", "fine", "finer", "finest", "log", "fatal", "config", "w", "e", "i", "d", "v", "wtf"}
SQLISH = re.compile(r"(?i)\b(select|insert|update|delete|merge|call|exec|where|from|order by|drop|create|alter)\b")
NUMERIC_ORIGIN = ("web", "message", "network", "file", "environment", "property", "database", "keyboard", "serial", "random", "command", "archive", "intent")


GUARDS = re.compile(r"isUserInRole|hasRole|hasAuthority|hasPermission|checkPermission|isAuthenticated|getUserPrincipal|getRemoteUser|getPrincipal|SecurityContextHolder|SecurityUtils|isAllowed|isPermitted|authorize|requireRole|checkAccess|checkAuth|isAdmin|currentUser|getAttribute\(\s*\"(user|login|account|principal|auth\w*|role)|verifyToken|validateToken|AccessControl|checkRights?|hasRight|requirePermission|getSecurityLevel|checkLogin|isLoggedIn", re.I)


def one(v, tags):
    """Is this value still dangerous here?"""
    return v.taint - QUIET and not v.clean & tags


class FlowChecks:
    """Listens to the engine and reports."""

    def __init__(self, reports):
        self.reports = reports
        self.web_text = set()
        import checks_plant
        self.plant = checks_plant.flow_call

    def hit(self, eng, rule, node, note="", names=(), v=None, once=None):
        r = self.reports.get(eng.u.path)
        if r is None:
            return
        if v is not None:
            note = (note + "; " if note else "") + "from " + says(v)
        r.hit("JAVA-" + rule, getattr(node, "at", None) or node.line, eng.m, note, names, outside=v is not None, once=once)

    def __call__(self, what, eng, node, d):
        f = getattr(self, "on_" + what, None)
        if f:
            f(eng, node, d)

    # calls and new objects
    def on_new(self, eng, e, d):
        short, args = d["short"], d["args"]
        self.plant(self, eng, e, d)
        if short in ("KerberosKey", "PasswordAuthentication", "UsernamePasswordCredentials", "SecretKeySpec", "Cookie"):
            self.on_secret(eng, e, d, short)
        if d["cls"] is None:
            self.sinks(eng, e, short, "new", args, None, d["env"])
            if short in ("FileInputStream", "FileReader") and args and args[0].short in ("File", "FileDescriptor"):
                pass
        if short in ("ArrayList", "HashMap", "HashSet", "StringBuilder", "StringBuffer", "Vector", "Hashtable", "ArrayBlockingQueue", "PriorityQueue", "ByteArrayOutputStream", "BitSet", "LinkedHashMap", "ConcurrentHashMap") and args and args[0].t is not None and args[0].t.name in INTS:
            self.size(eng, e, args[0])
        if short == "BigDecimal" and args and args[0].t is not None and args[0].t.name in ("double", "float", "Double", "Float"):
            self.hit(eng, "NUM-10", e, show(e))

    # secrets that travel through several methods
    def on_secret(self, eng, e, d, k):
        """A password or key given to a login, a key or an open line, wherever it came from."""
        args, src = d["args"], jlook.body_text(eng.m) if eng.m is not None else ""
        i = {"getConnection": 2, "KerberosKey": 1, "PasswordAuthentication": 1, "UsernamePasswordCredentials": 1, "SecretKeySpec": 0, "Cookie": 1}.get(k)
        if i is None or len(args) <= i or k == "getConnection" and d["short"] not in ("DriverManager", "DataSource"):
            if k in ("println", "print", "write", "writeBytes", "writeUTF") and args and "secret" in args[0].taint and re.search(r"[sS]ocket", src) and not re.search(r"SSL|TLS|Cipher", src):
                self.hit(eng, "NET-05", e, "password sent in clear", [dotted(e.args[0]) or ""])
            return
        a, node = args[i], e.args[i]
        name = [dotted(node) or ""]
        if k == "Cookie":
            if "secret" in a.taint:
                self.hit(eng, "SEC-03", e, "secret in a cookie", name)
        elif k == "SecretKeySpec":
            if isinstance(a.const, str):
                self.hit(eng, "CRY-04", e, "key is a text in the code", name)
        elif isinstance(a.const, str) and a.const.strip() and node.k != "Lit":
            self.hit(eng, "SEC-01", e, f"{k}: the password is a text in the code", name)
        elif any("network" in t for t in a.taint):
            self.hit(eng, "NET-05", e, f"{k}: the password came in without encryption", name)
        elif any(t.startswith(("property", "file")) for t in a.taint) and not re.search(r"(?i)unseal|vault", src):
            self.hit(eng, "SEC-02", e, f"{k}: the password is kept in clear in a file", name)

    def on_key(self, eng, e, d):
        """A row chosen by a number from the request."""
        args = d["args"]
        if len(args) == 2 and any("web" in t for t in args[1].taint):
            src = jlook.body_text(eng.m) if eng.m is not None else ""
            if re.search(r"(?i)\"[^\"]*\b(select|update|delete)\b[^\"]*\bwhere\s+\w*(id|no|number|nr|key)\s*=\s*[?:]", src) and not GUARDS.search(src) and not re.search(r"(?i)\"[^\"]*passw", src):
                self.hit(eng, "SQL-05", e, show(e), [dotted(e.args[1]) or ""])

    def on_call(self, eng, e, d):
        if d["name"] in ("getConnection", "println", "print", "write", "writeBytes", "writeUTF"):
            self.on_secret(eng, e, d, d["name"])
        self.plant(self, eng, e, d)
        if d["name"] in ("setInt", "setString", "setLong", "setObject", "setParameter") and d["short"] in ("PreparedStatement", "CallableStatement", "Query", "TypedQuery"):
            self.on_key(eng, e, d)
        if d["method"] is not None and d["method"].body is not None:
            return
        self.sinks(eng, e, d["short"], d["name"], d["args"], d["recv"], d["env"])

    def on_result(self, eng, e, d):
        pass

    def sinks(self, eng, e, short, name, args, recv, env):
        args = [eng.deep(a, env) for a in args]
        rows, k = None, short
        for _ in range(6):
            rows = SINKS.get(f"{k}.{name}")
            if rows or k not in japi.LIKE:
                break
            k = japi.LIKE[k]
        nodes = e.args
        if short == "URL" and name in ("openStream", "openConnection", "getContent") and recv is not None:
            if one(recv, NONE | {"checked"}) and "url" not in recv.clean:
                self.hit(eng, "WEB-04", e, show(e), [dotted(e.target) or ""], recv)
            return
        for where, rule, tags in rows or ():
            for i, a in enumerate(args):
                if where is not None and i not in where and not (rule == "CMD-01" and name in ("new", "command")):
                    continue
                if rule in ("SER-01", "SER-02", "XML-03") and recv is not None and not a.taint:
                    continue
                if not one(a, tags):
                    continue
                self.report(eng, e, rule, short, name, i, a, nodes[i] if i < len(nodes) else e, args)
                break
            else:
                if rule in ("SER-01", "SER-02") and recv is not None and one(recv, tags):
                    if not self.filtered(eng, e, short):
                        self.hit(eng, rule, e, show(e), [dotted(e.target) or ""], recv)
        if short in LOGGERS and name in LOG_METHODS and name not in ("trace", "debug", "finest", "finer", "v", "d"):
            for i, a in enumerate(args):
                if one(a, frozenset(["crlf", "num", "checked", "url"])) and any(w in x for x in a.taint for w in ("web", "message", "network", "intent")):
                    self.hit(eng, "INJ-03", e, show(e), (), a)
                    break
        if short in ("String", "PrintStream", "PrintWriter", "Formatter", "Console", "Locale") and name in ("format", "printf", "formatted"):
            i = 1 if args and args[0].short == "Locale" else 0
            v = recv if name == "formatted" else args[i] if len(args) > i else None
            if v is not None and one(v, frozenset(["num", "checked"])):
                self.hit(eng, "TXT-04", e, show(e), (), v)
        if short == "MessageFormat" and args and one(args[0], frozenset(["num", "checked"])):
            self.hit(eng, "TXT-04", e, show(e), (), args[0])
        if (short == "Pattern" and name in ("compile", "matches") or short == "String" and name in ("matches", "replaceAll", "replaceFirst", "split")) and args and one(args[0], frozenset(["regex", "num", "checked"])):
            self.hit(eng, "TXT-07", e, show(e), (), args[0])
        if short in ("Thread", "TimeUnit", "Object") and name in ("sleep", "wait") and args and args[0].taint and not args[0].hi:
            self.hit(eng, "QLT-15", e, show(e), (), args[0])
        if short == "Statement" and name in ("executeBatch",):
            pass
        if name in ("parseInt", "parseLong", "parseDouble", "parseFloat", "parseShort", "parseByte", "valueOf", "decode") and short in ("Integer", "Long", "Double", "Float", "Short", "Byte") and args and args[0].short == "String" and args[0].taint - QUIET and "checked" not in args[0].clean:
            if not self.caught(eng, e, ("NumberFormatException", "IllegalArgumentException", "RuntimeException", "Exception", "Throwable")):
                self.hit(eng, "NUM-19", e, show(e), (), args[0])
        if recv is not None and short in ("Properties",) and name in ("store", "setProperty") and False:
            pass
        if short == "Method" and name == "invoke" and recv is not None and one(recv, NONE | {"checked"}) and not re.search(r"get(Declared)?Method\s*\(", jlook.body_text(eng.m) if eng.m else ""):
            self.hit(eng, "RFL-02", e, show(e), (), recv)

    @staticmethod
    def filtered(eng, e, short):
        """Is there an ObjectInputFilter, a subclass that checks the class, or a safe constructor near by?"""
        src = jlook.body_text(eng.m) if eng.m else ""
        return bool(re.search(r"setObjectInputFilter|ObjectInputFilter|ValidatingObjectInputStream|LookAheadObjectInputStream|SafeConstructor|allowTypes|setupDefaultSecurity|setRegistrationRequired\(true\)|addPermission|\.accept\(", src))

    @staticmethod
    def caught(eng, e, names):
        """Is this call inside a try that catches one of these?"""
        if eng.m is None or eng.m.body is None:
            return False
        spans = getattr(eng.m, "tries", None)
        if spans is None:
            spans = eng.m.tries = [(n.body.line, n.body.end, {t.short for c in n.catches for t in c.types}) for n in eng.m.body.walk() if n.k == "Try"]
        return any(a <= e.line <= b and got & set(names) for a, b, got in spans)

    def report(self, eng, e, rule, short, name, i, a, node, args):
        names = [n for n in (dotted(node),) if n]
        source = a.taint
        if rule == "SQL-01" and short == "JdbcTemplate" and i:
            return
        if rule == "SQL-02" and i:
            return
        if rule == "CMD-06" and not any(w in x for x in source for w in ("web", "message", "network", "file", "keyboard", "database", "command", "property", "environment", "intent")):
            return
        if rule == "CMD-01":
            if name in ("new", "command") and (len(args) > 1 or a.short.endswith("[]") or a.short in ("List", "ArrayList", "LinkedList")):
                first = args[0]
                items = getattr(node, "items", None) or (getattr(node, "init", None) and getattr(node.init, "items", None))
                if len(args) > 1 and i and not (isinstance(first.const, str) and re.search(r"(^|/|\\)(sh|bash|cmd|cmd\.exe|powershell|ksh|zsh)$", str(first.const))):
                    rule = "CMD-02"
            elif name == "exec" and node.k in ("NewArray", "ArrayInit"):
                items = node.init.items if node.k == "NewArray" and node.init is not None else getattr(node, "items", [])
                vals = [getattr(x, "v", None) for x in items]
                shell = vals and vals[0] is not None and isinstance(vals[0].const, str) and re.search(r"(^|/|\\)(sh|bash|cmd|cmd\.exe|powershell|ksh)$", vals[0].const)
                if not shell and vals and vals[0] is not None and not vals[0].taint:
                    rule = "CMD-02"
        if rule in ("FIL-01",):
            if a.short.endswith("Stream") or a.short in ("FileDescriptor", "InputStream", "Reader", "OutputStream", "byte[]", "Charset", "OpenOption", "List", "ServletOutputStream", "Writer", "BufferedReader", "Object[]") or i > 1 or name in ("write", "writeString", "writeStringToFile") and i:
                return
            if short in ("PrintWriter", "PrintStream") and a.short not in ("String", "File"):
                return
            if short in ("FileInputStream", "FileOutputStream", "FileReader", "FileWriter", "RandomAccessFile", "PrintWriter", "Files", "ZipFile", "Scanner") and a.short in ("File", "Path") and "reported" in a.clean:
                return
            if any("archive" in x for x in source):
                rule = "FIL-02"
            if all(re.match(r"(environment|property)", x) for x in source):
                self.hit(eng, rule, e, show(e), names, a, once=(eng.c.full, "set folder"))
                return
        if rule == "WEB-01":
            if not self.is_web(eng, e, short):
                return
        if rule == "WEB-02" and short == "Cookie" and i == 0 and False:
            return
        if rule == "WEB-02" and name == "addCookie" and (a.short != "Cookie" or True) and not a.taint:
            return
        if rule == "WEB-09" and (i == 0 and len(args) > 1 and False):
            return
        if rule == "INJ-01" and i > 2 and a.short.endswith("[]"):
            return
        if rule == "XML-05" and a.short in ("InputSource", "Document", "Node"):
            return
        if rule == "EXP-01" and i and short in ("ScriptEngine", "Context", "GroovyShell") and a.short not in ("String", "Reader"):
            return
        if rule == "RMI-03" and "prefix" in a.clean:
            return
        self.hit(eng, rule, e, show(e), names, a)

    def is_web(self, eng, e, short):
        """Does this writer belong to an answer of a web server?"""
        t = e.target
        src = "\n".join(eng.u.lines[max(0, (eng.m.line if eng.m else 1) - 1):(eng.m.end if eng.m else 1)])
        if short in ("ServletOutputStream", "JspWriter"):
            return self.html(src)
        d = dotted(t)
        if t is not None and t.k == "Call" and t.name in ("getWriter", "getOutputStream", "append", "getResponseBody"):
            return self.html(src)
        if d:
            m = re.search(rf"\b{re.escape(d.split('.')[-1])}\s*=\s*[^;]*?(getWriter|getOutputStream|getResponseBody)\s*\(", src)
            if m:
                return self.html(src) and "getOutputStream" != m[1] or "HttpServletResponse" in src
        if d and re.search(rf"(PrintWriter|Writer|JspWriter)\s+{re.escape(d)}\s*[,)]", src):
            return any(p.type.short in ("PrintWriter", "Writer", "JspWriter") for p in (eng.m.params if eng.m else ())) and "servlet" in eng.u.source
        return False

    @staticmethod
    def html(src):
        m = re.search(r'setContentType\s*\(\s*"([^"]*)', src)
        return not m or "html" in m[1] or "xml" in m[1] and "xhtml" in m[1]

    # numbers
    def origin(self, v):
        """Outside enough to be any number?"""
        return bool(v.taint)

    def on_binary(self, eng, e, d):
        a, b, op = d["left"], d["right"], e.op
        if op in ("/", "%"):
            if b.const is not NO and not isinstance(b.const, (str, bool)) and b.const == 0 and b.const is not None:
                self.hit(eng, "NUM-05", e, show(e) + ": the divisor is 0 here", [dotted(e.right) or ""])
            elif b.taint and not b.nz and b.t is not None and b.t.name in NUMBERS and "checked" not in b.clean:
                self.hit(eng, "NUM-05", e, show(e), [dotted(e.right) or ""], b)
            return
        if op not in ("+", "-", "*") or a.short == "String" or b.short == "String" or isinstance(a.const, str) and a.short != "char" or isinstance(b.const, str) and b.short != "char":
            return
        t = {WRAP.get(x.short, x.short) for x in (a, b)}
        if not t <= set(INTS) or not t:
            return
        size = "long" if "long" in t else "int"
        consts = [x.const for x in (a, b)]
        if all(isinstance(x, int) and not isinstance(x, bool) for x in consts):
            r = {"+": consts[0] + consts[1], "-": consts[0] - consts[1], "*": consts[0] * consts[1]}[op]
            top = 1 << INTS[size]
            if not -top <= r < top:
                self.hit(eng, "NUM-01" if r > 0 else "NUM-02", e, f"{show(e)}: the result {r} does not fit into {size}", [dotted(e.left) or "", dotted(e.right) or ""])
            elif self.narrow(eng, e, r, t):
                pass
            return
        for v, other, side in ((a, b, "l"), (b, a, "r")):
            if not v.taint or v.t is None or v.t.name not in INTS or "checked" in v.clean:
                continue
            if op == "*":
                if other.const in (0, 1):
                    continue
                if not v.hi or not v.lo:
                    if v.hi and v.lo is False and isinstance(other.const, int):
                        self.hit(eng, "NUM-02", e, show(e), [dotted(e.left) or ""], v)
                    elif not v.hi:
                        self.hit(eng, "NUM-01" if v.lo or not self.negative(eng, e) else "NUM-01", e, show(e), [dotted(e.left) or ""], v)
                    return
            elif op == "+" and (not v.hi if not (isinstance(other.const, int) and other.const < 0) else not v.lo):
                self.hit(eng, "NUM-01" if not (isinstance(other.const, int) and other.const < 0) else "NUM-02", e, show(e), [dotted(e.left) or ""], v)
                return
            elif op == "-" and side == "l" and not v.lo and not (isinstance(other.const, int) and other.const < 0):
                self.hit(eng, "NUM-02", e, show(e), [dotted(e.left) or ""], v)
                return

    @staticmethod
    def negative(eng, e):
        return False

    def narrow(self, eng, e, r, t):
        return False

    def on_step(self, eng, e, d):
        v = d["value"]
        if v.t is None or v.t.name not in INTS or v.t.name == "char":
            return
        up = e.op == "++"
        top = 1 << INTS[v.t.name]
        if isinstance(v.const, int) and not isinstance(v.const, bool):
            if up and v.const == top - 1 or not up and v.const == -top:
                self.hit(eng, "NUM-01" if up else "NUM-02", e, f"{show(e)}: the value is at the end of its range", [dotted(e.e) or ""])
        elif v.taint and "checked" not in v.clean and (up and not v.hi or not up and not v.lo):
            self.hit(eng, "NUM-01" if up else "NUM-02", e, show(e), [dotted(e.e) or ""], v)

    def on_cast(self, eng, e, d):
        v, t = d["value"], e.type
        if t.dims or t.name not in INTS or v.t is None or v.t.name not in NUMBERS:
            return
        have = 64 if v.t.name in ("float", "double", "Float", "Double") else INTS.get(v.t.name, 0)
        if have <= INTS[t.name] or t.name == "char" and v.t.name in ("int", "byte"):
            return
        if isinstance(v.const, (int, float)) and not isinstance(v.const, bool):
            top = 1 << INTS[t.name]
            if e.e.k == "Lit" and isinstance(v.const, int) and 0 <= v.const < 2 * top:
                return                               # (byte) 0xFF and the like: the bits are meant
            if v.const != v.const or not -top <= v.const < top:
                rule = ("NUM-01" if v.const > 0 else "NUM-02") if e.e.k == "Binary" and e.e.op in "+-*" else "NUM-04"
                self.hit(eng, rule, e, f"{show(e)}: {v.const} does not fit into {t.name}", [dotted(e.e) or ""])
        elif v.taint and not (v.hi and v.lo) and "checked" not in v.clean and v.own != "count":
            if v.own == "sqrt" or e.e.k == "Binary" and v.t.name == "int":
                return
            self.hit(eng, "NUM-04", e, show(e), [dotted(e.e) or ""], v)

    # sizes and places
    def size(self, eng, e, v):
        if v.taint - QUIET and not v.hi and "checked" not in v.clean:
            self.hit(eng, "COL-08", e, show(e), (), v)
        elif "random" in v.taint and not v.hi or isinstance(v.const, int) and v.const > 100_000_000:
            self.hit(eng, "COL-08", e, show(e) + (f": {v.const} elements" if v.const is not NO else ": a random size"))

    def on_size(self, eng, e, d):
        for v in d["sizes"]:
            self.size(eng, e, v)

    def on_index(self, eng, e, d):
        a, i = d["array"], d["index"]
        n = d["env"].heap.get((a.obj, "len")) if a.obj else None
        if isinstance(i.const, int) and not isinstance(i.const, bool):
            if i.const < 0 or n is not None and isinstance(n.const, int) and i.const >= n.const:
                self.hit(eng, "COL-01", e, f"{show(e)}: the index is {i.const}" + (f" and the array has {n.const}" if n is not None and n.const is not NO else ""), [dotted(e.i) or ""])
        elif i.taint and isinstance(i.own, tuple) and i.own[0] == "upto" and n is not None and isinstance(n.const, int) and not isinstance(n.const, bool) and i.own[1] > n.const > 0:
            self.hit(eng, "COL-01", e, f"{show(e)}: the index goes up to {i.own[1] - 1} and the array has {n.const}", [dotted(e.i) or ""], i)
        elif i.taint and not (i.lo and i.hi) and "checked" not in i.clean and i.own != "count":
            self.hit(eng, "COL-01", e, show(e) + (": no lower limit" if i.hi else ": no upper limit" if i.lo else ""), [dotted(e.i) or ""], i)

    def on_loop(self, eng, s, d):
        c = getattr(s, "cond", None)
        if c is None:
            return
        for n in c.walk(into_classes=False):
            if n.k == "Binary" and n.op in ("<", "<=", ">", ">=", "!="):
                for x in (n.left, n.right):
                    v = eng.quiet(x, d["env"])
                    if x.k in ("Name", "Field") and isinstance(v.const, int) and v.const >= 1_000_000_000:
                        self.hit(eng, "QLT-14", s, f"{show(c)}: up to {v.const} rounds", [dotted(x) or ""])
                        return
                    if x.k in ("Name", "Field") and v.taint and is_num(v) and not v.hi and "checked" not in v.clean and v.own not in ("size", "length", "count") and not any(k.k == "Unary" and k.op in ("++", "--") and dotted(k.e) == dotted(x) for k in s.walk(into_classes=False)):
                        self.hit(eng, "QLT-14", s, show(c), [dotted(x) or ""], v)
                        return

    # null
    def on_deref(self, eng, node, d):
        v, x = d["value"], d["target"]
        if x is None or x.k in ("This", "Super"):
            return
        if v.null == "yes":
            self.hit(eng, "NUL-01", node, f"{show(x)} is null here", [dotted(x) or ""])
        elif v.null == "maybe":
            name = show(x)
            if x.k == "Call":
                self.hit(eng, "NUL-02", node, f"{name} can be null", (), once=("call", eng.c.full, name))
            elif v.why and v.taint or v.why and x.k == "Name":
                self.hit(eng, "NUL-02", node, f"{name} can be null, set at line {v.why}", [dotted(x) or ""])

    def on_store(self, eng, node, d):
        v, t = d["value"], d["type"]
        if t is not None and not t.dims and t.name in ("int", "long", "double", "boolean", "short", "byte", "float", "char") and v.null == "yes" and False:
            self.hit(eng, "NUL-08", node)
