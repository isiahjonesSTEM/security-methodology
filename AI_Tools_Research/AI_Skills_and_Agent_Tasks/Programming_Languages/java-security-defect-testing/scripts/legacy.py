"""Old functions, packages and libraries: what is deprecated, gone, or without security fixes."""
import datetime as dt
import re

import deps
from jlook import annos, calls, link, news, nodes, short
from jmodel import dotted, show

# class.method (or class.<new>) -> (from which Java version it is gone or deprecated, replacement)
CALLS = {"Thread.stop": "throws since 20; interrupt()", "Thread.countStackFrames": "removed in 14", "Thread.destroy": "removed in 11", "Runtime.runFinalizersOnExit": "removed in 11", "System.runFinalizersOnExit": "removed in 11", "System.runFinalization": "deprecated for removal", "Runtime.runFinalization": "deprecated for removal",
         "Class.newInstance": "deprecated since 9; getDeclaredConstructor().newInstance()", "Date.parse": "DateTimeFormatter", "Date.UTC": "java.time", "Date.toLocaleString": "DateTimeFormatter", "Date.toGMTString": "Instant", "Date.setHours": "java.time", "Date.setMinutes": "java.time", "Date.setMonth": "java.time", "Date.setYear": "java.time", "Date.setDate": "java.time", "Date.setSeconds": "java.time", "Date.getYear": "java.time",
         "Date.getMonth": "java.time", "Date.getDay": "java.time", "Date.getHours": "java.time", "Date.getMinutes": "java.time", "Date.getSeconds": "java.time", "Date.getTimezoneOffset": "java.time", "DataInputStream.readLine": "BufferedReader.readLine with a character set", "ObjectInputStream.readLine": "BufferedReader.readLine", "Character.isSpace": "Character.isWhitespace",
         "Character.isJavaLetter": "isJavaIdentifierStart", "Character.isJavaLetterOrDigit": "isJavaIdentifierPart", "System.setSecurityManager": "throws since 24", "System.getSecurityManager": "always null since 24", "AccessController.checkPermission": "no use since 24", "BigDecimal.setScaleInt": "", "URLDecoder.decode1": "decode(text, StandardCharsets.UTF_8)", "URLEncoder.encode1": "encode(text, StandardCharsets.UTF_8)",
         "ThreadGroup.stop": "removed in 21", "ThreadGroup.suspend": "removed in 21", "ThreadGroup.resume": "removed in 21", "Component.show": "setVisible(true)", "JComponent.disable": "setEnabled(false)", "Component.hide": "setVisible(false)", "Component.enable": "setEnabled(true)", "Subject.doAs": "Subject.callAs from 18 on", "Subject.getSubject": "throws since 24 without the Security Manager; Subject.current()", "Signature.setParameter1": "", "Runtime.getLocalizedInputStream": "removed",
         "HttpSession.getValue": "getAttribute", "HttpSession.putValue": "setAttribute", "HttpServletRequest.isRequestedSessionIdFromUrl": "isRequestedSessionIdFromURL", "HttpServletResponse.encodeUrl": "encodeURL", "HttpServletResponse.setStatus2": "sendError", "ServletContext.getServlet": "removed in Servlet 6", "SQLiteDatabase.setLockingEnabled": "no effect", "ResultSet.getUnicodeStream": "getCharacterStream", "PreparedStatement.setUnicodeStream": "setCharacterStream"}
CALLS = {k: v for k, v in CALLS.items() if v}
NEW = {"Integer": "Integer.valueOf", "Long": "Long.valueOf", "Double": "Double.valueOf", "Float": "Float.valueOf", "Short": "Short.valueOf", "Byte": "Byte.valueOf", "Boolean": "Boolean.valueOf", "Character": "Character.valueOf", "StringBufferInputStream": "StringReader", "LineNumberInputStream": "LineNumberReader", "Observable": "PropertyChangeSupport or events", "Compiler": "removed in 21"}
OLD_CLASSES = {"Vector": "ArrayList", "Hashtable": "HashMap or ConcurrentHashMap", "Stack": "ArrayDeque", "StringTokenizer": "String.split", "Dictionary": "Map", "Enumeration": "Iterator"}
# package -> (gone from this Java version on, what to use)
PACKAGES = {"javax.xml.bind": (11, "jakarta.xml.bind as a library"), "javax.activation": (11, "jakarta.activation as a library"), "javax.xml.ws": (11, "jakarta.xml.ws as a library"), "javax.jws": (11, "jakarta.jws as a library"), "javax.xml.soap": (11, "jakarta.xml.soap as a library"), "org.omg": (11, "another protocol; CORBA is gone"), "javax.rmi.CORBA": (11, "another protocol; CORBA is gone"),
            "javax.activity": (11, "none"), "javax.transaction": (11, "jakarta.transaction as a library"), "javax.annotation.Generated": (11, "javax.annotation.processing.Generated"), "javax.annotation.PostConstruct": (11, "jakarta.annotation as a library"), "javax.annotation.PreDestroy": (11, "jakarta.annotation as a library"), "javax.annotation.Resource": (11, "jakarta.annotation as a library"),
            "sun.misc.BASE64Encoder": (9, "java.util.Base64"), "sun.misc.BASE64Decoder": (9, "java.util.Base64"), "sun.misc.Unsafe": (0, "VarHandle or java.lang.foreign; memory access is being removed"), "sun.misc": (9, "a public class"), "sun.": (9, "a public class; the package is closed since 16"), "com.sun.image.codec.jpeg": (7, "javax.imageio"), "com.sun.net.ssl": (11, "javax.net.ssl"), "com.sun.org.apache": (9, "the library itself"),
            "jdk.nashorn": (15, "another script engine"), "javafx": (11, "OpenJFX as a library"), "java.security.acl": (14, "java.security.Policy no longer helps either"), "java.rmi.activation": (17, "none"), "javax.security.cert": (0, "java.security.cert"), "java.applet": (26, "a program with its own Java, or a web page"), "com.sun.java.browser": (11, "none"), "netscape.javascript": (0, "a web page")}


def run(r, u, project):
    link(u)
    for full, static, star, line in u.imports:
        p = next((k for k in PACKAGES if full == k or full.startswith(k if k.endswith(".") else k + ".")), None)
        if p and not (p.startswith("sun.misc") and full == "sun.misc.Unsafe" and p != "sun.misc.Unsafe"):
            gone, use = PACKAGES[p]
            if p == "java.applet":
                r.hit("JAVA-OLD-02", line, None, "java.applet; removed in Java 26")
            else:
                r.hit("JAVA-OLD-04", line, None, f"{full}" + (f", gone from Java {gone} on" if gone else ", deprecated for removal") + f"; {use}")
        if re.match(r"javax\.(ejb\.(EntityBean|SessionBean|EJBHome|EJBLocalHome|EntityContext)|xml\.rpc|rmi\.PortableRemoteObject)|org\.springframework\.remoting\.(httpinvoker|rmi|caucho|jaxws)|org\.apache\.struts\.action", full):
            r.hit("JAVA-OLD-10", line, None, f"{full}; " + ("Struts 1 ended in 2013" if "struts" in full else "removed in Spring 6; REST or messaging" if "spring" in full else "JPA" if "Entity" in full else "a session bean without home interface" if "ejb" in full else "JAX-WS or REST"))
    for c in u.all_types:
        s = {x.short for x in c.supers()}
        if s & {"Applet", "JApplet"} and "javacard" not in " ".join(i[0] for i in u.imports):
            r.hit("JAVA-OLD-02", c.line, None, f"{c.name} is an applet")
        if s & {"Observer"} and "java.util" in " ".join(i[0] for i in u.imports):
            r.hit("JAVA-OLD-01", c.line, None, "Observer, deprecated since 9; PropertyChangeListener or events")
        for f in c.fields:
            t = f.type.short
            if t in OLD_CLASSES:
                r.hit("JAVA-OLD-03", f.line, None, f"{t}; {OLD_CLASSES[t]}", [f.name], once=(c.full, "old class"))
            raw(r, f.type, f.line, None, c, f.name, u)
        for m in c.methods:
            if m.body is None:
                continue
            for e in calls(m):
                k = short(e)
                key = f"{k}.{e.name}"
                if e.name in ("encode", "decode") and k in ("URLEncoder", "URLDecoder") and len(e.args) == 1:
                    key += "1"
                if key in CALLS and not (k in ("Component", "JComponent") and e.args):
                    r.hit("JAVA-OLD-01", getattr(e, "at", None) or e.line, m, f"{k}.{e.name}(): {CALLS[key]}", [dotted(e.target) or ""] if e.target is not None else [])
                elif e.name == "getBytes" and len(e.args) == 4 and k == "String":
                    r.hit("JAVA-OLD-01", e.line, m, "getBytes(int, int, byte[], int) drops half of each character; getBytes(StandardCharsets.UTF_8)")
                elif k in ("Locale",) and e.name == "<init>":
                    pass
            for e in news(m):
                t = e.type.short
                if t in NEW and e.type.name in (t, "java.lang." + t, "java.util." + t, "java.io." + t):
                    r.hit("JAVA-OLD-01", e.line, m, f"new {t}(): deprecated for removal; {NEW[t]}", once=(c.full, "new", t))
                elif t == "Date" and len(e.args) >= 3 or t == "Date" and len(e.args) == 1 and e.args[0].k == "Lit" and e.args[0].type == "String":
                    r.hit("JAVA-OLD-01", e.line, m, f"{show(e)}: java.time")
                elif t in OLD_CLASSES:
                    r.hit("JAVA-OLD-03", e.line, m, f"{t}; {OLD_CLASSES[t]}", once=(c.full, "old class"))
            for l in nodes(m, "Local"):
                for v in l.vars:
                    raw(r, v.type, v.line, m, c, v.name, u)
            for n in nodes(m, "Name", "Field"):
                if n.name.startswith("ROUND_") and "BigDecimal" in (dotted(n) or ""):
                    r.hit("JAVA-OLD-01", n.line, m, f"{dotted(n)}: RoundingMode")
        for x in [c] + c.methods + c.fields:
            a = annos(x).get("SuppressWarnings")
            if a is not None and re.search(r'"(unchecked|rawtypes|deprecation|removal)"', "\n".join(u.lines[a.line - 1:a.line + 1])):
                word = re.findall(r'"(unchecked|rawtypes|deprecation|removal)"', "\n".join(u.lines[a.line - 1:a.line + 1]))
                r.hit("JAVA-OLD-09", a.line, x if hasattr(x, "params") else None, f"warnings switched off: {', '.join(word)}", once=(c.full, "off"))


GENERIC = {"List", "ArrayList", "Map", "HashMap", "Set", "HashSet", "Collection", "Iterator", "Comparable", "Comparator", "LinkedList", "TreeMap", "Vector", "Hashtable", "Enumeration", "Queue", "Class", "Iterable", "LinkedHashMap", "TreeSet", "Callable", "Future", "Optional"}


def raw(r, t, line, m, c, name, u):
    if t.short in GENERIC and not t.args and not t.dims and t.short != "Class" and not re.search(rf"\b{t.short}\s*<", u.lines[line - 1]):
        r.hit("JAVA-OLD-09", line, m, f"{t.short} without type arguments", [name], once=(c.full, "raw"))


def libraries(root, facts, today=None):
    """Findings for libraries: [(rule, file, line, what it is, why)]"""
    day = (today or dt.date.today()).isoformat()
    dates = (facts or {}).get("dates") or {k: v for k, v in deps.load_dates().items() if isinstance(v, dict)}
    libs = (facts or {}).get("libraries")
    libs = libs if libs is not None else deps.find(root)
    out = []
    for x in libs:
        shown = f"{x['name']} {x['version']}"
        inside = "inside" in x["how"] and x["name"].rsplit(":", 1)[-1] not in x["file"].rsplit("/", 1)[-1]
        for why in deps.attention(x, dates, day):
            rule = "JAR-01" if inside and (" known: " in why or "not maintained" in why) else "OLD-06" if " known: " in why else "OLD-07" if "not maintained" in why else "OLD-08"
            if x.get("scope") == "test" and rule not in ("OLD-06", "JAR-01"):
                continue
            out.append((rule, x["file"], x["line"], shown, why + ("; " + x["how"].replace("stated ", "").replace("name of the file ", "") if rule == "JAR-01" else "")))
    return out
