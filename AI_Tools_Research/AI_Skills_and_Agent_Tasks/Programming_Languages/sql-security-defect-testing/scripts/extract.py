"""Finds SQL inside of other files: programs, scripts, reports, HMI and ETL projects, settings.

A statement keeps a hole, \\x01expression\\x02, where the program puts a value into its text. What the program binds stays a normal parameter."""
import html
import json
import re

LANG = {".py": "python", ".pyw": "python", ".ipynb": "notebook", ".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js", ".jsx": "js", ".java": "java", ".kt": "java", ".scala": "java", ".groovy": "java", ".cs": "cs", ".vb": "vb", ".vbs": "vb", ".bas": "vb", ".cls": "vb", ".frm": "vb", ".php": "php", ".go": "go", ".rb": "ruby",
        ".pl": "perl", ".pm": "perl", ".c": "c", ".h": "c", ".cpp": "c", ".cc": "c", ".cxx": "c", ".hpp": "c", ".pc": "embedded", ".sqc": "embedded", ".ec": "embedded", ".pco": "embedded", ".pas": "pascal", ".ps1": "ps", ".psm1": "ps", ".sh": "sh", ".bash": "sh", ".bat": "bat", ".cmd": "bat", ".r": "r", ".rs": "c", ".swift": "java", ".lua": "lua"}
MARKUP = {".rdl": "report", ".rdlc": "report", ".rpt": "report", ".rds": "report", ".odc": "report", ".dqy": "report", ".iqy": "report", ".dtsx": "etl", ".ktr": "etl", ".kjb": "etl", ".xml": "tool", ".config": "settings", ".udl": "report", ".dsn": "report", ".ini": "settings", ".conf": "settings", ".cnf": "settings", ".ora": "settings", ".yml": "settings",
          ".yaml": "settings", ".json": "tool", ".properties": "settings", ".env": "settings", ".toml": "settings", ".cfg": "settings", ".xaml": "tool", ".proj": "tool", ".csproj": "tool", ".pom": "tool", ".txt": "text", ".gradle": "tool", ".ctl": "settings", ".reg": "settings", ".mcr": "tool", ".fmb": "report"}
SQL_FILES = (".sql", ".ddl", ".dml", ".tsql", ".pls", ".plsql", ".pks", ".pkb", ".pck", ".prc", ".fnc", ".trg", ".vw", ".tab", ".psql", ".pgsql", ".mysql", ".cql", ".hql", ".sqlite", ".kql", ".ksql", ".bteq", ".btq", ".db2", ".fdb.sql", ".proc", ".sp", ".udf", ".dump")
LOOKS = re.compile(r"^\s*\(?\s*(?:SELECT\b[\s\S]*?\b(?:FROM|INTO)\b|SELECT\s+(?:TOP|DISTINCT|COUNT|\*|@@|\w+\s*\()|INSERT\s+(?:IGNORE\s+|OR\s+\w+\s+)?INTO\b|UPDATE\s+[\w.\"\[\]`\x01#@$]+[\s\S]*?\bSET\b|DELETE\s+(?:TOP\s*\(\d+\)\s*)?FROM\b|EXEC(?:UTE)?\s+[\w.\[\]@(]+|MERGE\s+(?:INTO\s+)?\w|REPLACE\s+INTO\b|CREATE\s+(?:TABLE|OR|PROC|VIEW|INDEX|UNIQUE|USER|LOGIN|DATABASE|TRIGGER|FUNCTION|TEMP|EXTERNAL|ROLE|EVENT)|ALTER\s+(?:TABLE|USER|LOGIN|DATABASE|ROLE|SYSTEM|SESSION|PROC)|"
                   r"DROP\s+(?:TABLE|INDEX|VIEW|PROC|USER|DATABASE|TRIGGER)|TRUNCATE\s+TABLE|GRANT\s+\w+|CALL\s+\w+|WITH\s+\w+\s*(?:\([^)]*\)\s*)?AS\s*\(|COPY\s+\w+|LOAD\s+DATA\b|BULK\s+INSERT\b|DECLARE\s+@|SET\s+(?:TRANSACTION|SESSION|GLOBAL|IDENTITY_INSERT|sql_mode)|BACKUP\s+(?:DATABASE|LOG)|PRAGMA\s+\w+|ATTACH\s+DATABASE|BEGIN\s+TRAN|NOTIFY\s+\w+|TRANSFORM\s+\w+)", re.I)
STYLE = {   # quotes, comment starts, block comment, escape with backslash
    "python": (("'''", '"""', "'", '"'), ("#",), None, True), "js": (("'", '"', "`"), ("//",), ("/*", "*/"), True), "java": (('"""', '"'), ("//",), ("/*", "*/"), True), "cs": (('"""', '"'), ("//",), ("/*", "*/"), True), "vb": (('"',), ("'",), None, False), "php": (("'", '"'), ("//", "#"), ("/*", "*/"), True),
    "go": (("`", '"'), ("//",), ("/*", "*/"), True), "ruby": (("'", '"'), ("#",), None, True), "perl": (("'", '"'), ("#",), None, True), "c": (('"',), ("//",), ("/*", "*/"), True), "pascal": (("'",), ("//",), ("{", "}"), False), "ps": (('@"', "@'", '"', "'"), ("#",), ("<#", "#>"), False), "sh": (('"', "'"), ("#",), None, True),
    "bat": (('"',), ("REM ", "rem ", "::"), None, False), "r": (("'", '"'), ("#",), None, True), "lua": (("[[", "'", '"'), ("--",), None, True), "embedded": (('"',), ("//",), ("/*", "*/"), True)}
JOIN = {"python": "+", "js": "+", "java": "+", "cs": "+", "vb": "&+", "php": ".", "go": "+", "ruby": "+", "perl": ".", "c": "+", "pascal": "+", "ps": "+", "sh": "", "bat": "", "r": ",", "lua": "..", "embedded": "+"}


def pieces(source, lang):
    """[(kind, value, line, start, end)] with kind code or str. Comments are left out."""
    quotes, line_marks, block, esc = STYLE[lang]
    out, i, n, line, code, at, code_line = [], 0, len(source), 1, [], 0, 1

    def flush(end):
        nonlocal code
        if code:
            out.append(("code", "".join(code), code_line, at, end))
        code = []
    while i < n:
        c = source[i]
        if block and source.startswith(block[0], i) and not (lang == "pascal" and False):
            j = source.find(block[1], i + len(block[0]))
            j = n if j < 0 else j + len(block[1])
            code.append(" ")
            line += source.count("\n", i, j)
            i = j
            continue
        mark = next((m for m in line_marks if source.startswith(m, i) and not (lang == "vb" and False) and not (m == "#" and lang in ("sh", "ps", "php", "perl", "ruby", "python", "r") and i and source[i - 1] in "$&{") and not (lang == "bat" and i and source[i - 1] not in "\n@ ")), None)
        if mark:
            j = source.find("\n", i)
            i = n if j < 0 else j
            continue
        q = next((q for q in quotes if source.startswith(q, i)), None)
        if q:
            pre = re.search(r"([A-Za-z@$]{0,3})$", source[max(0, i - 3):i])[1] if lang in ("python", "cs", "java") else ""
            pre = pre if re.fullmatch(r"(?i)[rbuf]{0,2}|\$|@|\$@|@\$", pre) else ""
            raw = "@" in pre or "r" in pre.lower() and lang == "python" or q in ("`", '"""') and lang in ("go", "cs") or q in ("'",) and lang in ("ps", "sh")
            close = {'@"': '"@', "@'": "'@", "[[": "]]"}.get(q, q)
            j = i + len(q)
            while j < n:
                if source[j] == "\\" and esc and not raw:
                    j += 2
                    continue
                if source[j] == "`" and lang == "ps" and q == '"':
                    j += 2
                    continue
                if source.startswith(close, j):
                    if source.startswith(close, j + len(close)) and len(close) == 1 and (lang in ("vb", "pascal", "ps", "bat") or "@" in pre):
                        j += 2
                        continue
                    break
                if source[j] == "\n" and len(q) == 1 and q != "`" and lang not in ("php", "ruby", "perl", "sh", "r", "ps") and "@" not in pre:
                    break
                j += 1
            if pre and code:
                code[-1:] = [code[-1][:-len(pre)]] if len(code[-1]) >= len(pre) else []
                for _ in range(len(pre) - 1 if not code or len(pre) > 1 and code[-1:] else 0):
                    pass
            flush(i)
            body = source[i + len(q):j]
            if len(close) == 1 and (lang in ("vb", "pascal", "ps", "bat") or "@" in pre):
                body = body.replace(close * 2, close)
            out.append(("str", (body, pre.lower() + q, raw), line, i, j + len(close)))
            line += source.count("\n", i, j + len(close))
            i = j + len(close)
            at, code_line = i, line
            continue
        if not code:
            at, code_line = i, line
        code.append(c)
        line += c == "\n"
        i += 1
    flush(n)
    return out


def holes(value, lang):
    """The text of one literal, with what the language itself puts in marked as a hole."""
    body, q, raw = value
    if not raw and lang not in ("vb", "pascal", "bat"):
        body = re.sub(r"\\(?:\r?\n)", "", body)
        body = body.replace("\\n", " ").replace("\\r", " ").replace("\\t", " ").replace('\\"', '"').replace("\\'", "'") if lang != "ps" else body.replace("`n", " ")
    f = lambda m: "\x01" + (next((g for g in m.groups() if g), "") or m[0]).strip() + "\x02"
    if lang == "python" and "f" in q.rstrip("'\""):
        return re.sub(r"\{\{|\}\}", lambda m: "\x03" if m[0] == "{{" else "\x04", body) and re.sub(r"\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}", f, body)
    if lang == "cs" and "$" in q:
        return re.sub(r"(?<!\{)\{([^{}]+)\}", f, body)
    if lang == "js" and "`" in q:
        return re.sub(r"\$\{((?:[^{}]|\{[^{}]*\})*)\}", f, body)
    if lang == "java" and '"' in q:
        return re.sub(r"\$\{([^{}]*)\}|(?<![\w$])\$([A-Za-z_]\w*)", f, body)
    if lang == "ruby" and '"' in q:
        return re.sub(r"#\{([^{}]*)\}", f, body)
    if lang in ("php", "perl") and '"' in q:
        return re.sub(r"\{(\$[^{}]+)\}|(\$\w+(?:\[[^\]]*\]|->\w+)?)", f, body)
    if lang == "ps" and '"' in q:
        return re.sub(r"\$\(([^()]*(?:\([^()]*\)[^()]*)*)\)|(\$(?!true|false|null)\w+(?:\.\w+)*)", f, body)
    if lang == "sh" and '"' in q:
        return re.sub(r"\$\{(\w+)[^}]*\}|(\$\w+)|\$\(([^()]*)\)", f, body)
    if lang == "bat":
        return re.sub(r"%(~?\w+)%?", f, body)
    return body


def statements(source, lang):
    """[(text, line, end_line, call, how)]: every SQL text with its holes. how: joined, format or whole."""
    if lang == "notebook":
        try:
            cells = json.loads(source)["cells"]
        except (ValueError, KeyError, TypeError):
            return []
        out = []
        for c in cells:
            if c.get("cell_type") == "code":
                body = "".join(c.get("source", []))
                k = source.find(json.dumps(body.split("\n")[0])[1:-1]) if body else -1
                first = source.count("\n", 0, k) if k >= 0 else 0
                if body.lstrip().startswith("%%sql"):
                    out.append((body.split("\n", 1)[-1], first + 2, first + 2 + body.count("\n"), "%%sql", "whole"))
                else:
                    out += [(t, n + first, e + first, c2, h) for t, n, e, c2, h in statements(body, "python")]
        return out
    if lang == "embedded":
        out = []
        for m in re.finditer(r"EXEC\s+SQL\s+([\s\S]*?)(?:;|END-EXEC)", source, re.I):
            if not re.match(r"(?i)(BEGIN|END)\s+DECLARE|INCLUDE|WHENEVER|CONNECT|DECLARE\s+\w+\s+CURSOR\s+FOR\s+\w+\s*$", m[1]):
                line = source.count("\n", 0, m.start()) + 1
                out.append((m[1], line, line + m[0].count("\n"), "EXEC SQL", "whole"))
        return out + statements(source, "c")
    p, out, i = pieces(source, lang), [], 0
    glue = JOIN[lang]
    while i < len(p):
        if p[i][0] != "str":
            i += 1
            continue
        text, line, last, how, k = holes(p[i][1], lang), p[i][2], p[i][2] + p[i][1][0].count("\n"), "whole", i
        call = p[i - 1][1][-160:] if i and p[i - 1][0] == "code" else ""
        while k + 1 < len(p):
            c = p[k + 1]
            nxt = p[k + 2] if k + 2 < len(p) else None
            if c[0] == "str":           # two literals side by side
                gap = ""
                nxt, step = c, 1
            else:
                gap, step = c[1], 2
            if gap.strip() == "" and nxt is not None and (lang in ("python", "c", "embedded") and step == 2 or step == 1 and lang in ("python", "c", "embedded")) and gap.count("\n") < 4:
                pass
            elif nxt is not None and glue and (m := re.fullmatch(r"\s*(?:_\s*)?" + ("(?:%s)" % "|".join(re.escape(g) for g in ([glue] if glue in ("..", ".") else glue))) + r"([\s\S]*?)" + ("(?:%s)" % "|".join(re.escape(g) for g in ([glue] if glue in ("..", ".") else glue))) + r"\s*(?:_\s*)?", gap)) and balanced(m[1]) and not re.search(r"[;{}]|\n\s*\w+\s*=", m[1]):
                text += "\x01" + m[1].strip(" _\r\n\t") + "\x02"
                how = "joined"
            elif nxt is not None and glue and re.fullmatch(r"\s*(?:_\s*)?(?:" + "|".join(re.escape(g) for g in ([glue] if glue in ("..", ".") else glue)) + r")\s*(?:_\s*)?", gap):
                pass
            elif glue and lang != "r" and (m := re.match(r"\s*(?:_\s*)?(?:" + "|".join(re.escape(g) for g in ([glue] if glue in ("..", ".") else glue)) + r")\s*(?:_\s*\n\s*)?([^;,\n]*)", gap)) and m[1].strip(" )_\r"):
                e = m[1].strip()
                while e.count(")") > e.count("("):
                    e = e[:e.rindex(")")].strip()
                text += "\x01" + e + "\x02" if e else ""
                how = "joined" if e else how
                break
            else:
                if lang == "python" and re.match(r"\s*\.\s*format\s*\(", gap) and "{" in text:
                    args = re.match(r"\s*\.\s*format\s*\(([^)]*)", gap)[1]
                    text, how = re.sub(r"\{([^{}]*)\}", lambda m: "\x01" + (m[1] or args.strip() or "value") + "\x02", text), "format"
                elif lang in ("python", "ruby") and (m := re.match(r"\s*%\s*([(\[]?[^;\n]*)", gap)) and re.search(r"%[-\d.]*[sdfr]", text):
                    text, how = re.sub(r"%[-\d.]*[sr]", "\x01" + m[1].strip(" ()") + "\x02", text), "format"
                break
            text += "\n" * max(0, nxt[2] - last) + holes(nxt[1], lang)
            last = nxt[2] + nxt[1][0].count("\n")
            k += step
        after = p[k + 1][1][:120] if k + 1 < len(p) and p[k + 1][0] == "code" else ""
        if lang in ("java", "cs", "c", "php", "go") and re.search(r"(?i)(?:String\s*\.\s*format|sprintf|swprintf|format!|Sprintf|fmt\.|AppendFormat)\s*\([^()]*$", call) and re.search(r"%[-\d.]*l?[sdfv]|\{\d+\}", text):
            args = re.match(r"\s*,\s*([^;]*)", after)
            text, how = re.sub(r"%[-\d.]*[sv]|\{\d+\}", "\x01" + (args[1].strip(" );") if args else "value") + "\x02", text), "format"
        if "\x01" in text and how == "whole":
            how = "joined"
        if LOOKS.match(text) and len(text) > 11:
            out.append((text, line, last, call.strip()[-120:], how))
        i = k + 1
    return out


def balanced(s):
    return s.count("(") == s.count(")") and s.count("[") == s.count("]")


def markup(source, ext):
    """SQL in reports, ETL packages, HMI exports and settings."""
    out = []
    if ext == ".json":
        try:
            json.loads(source)
        except ValueError:
            return out
        for m in re.finditer(r'"(?:[^"\\]|\\.)*"', source):
            try:
                v = json.loads(m[0])
            except ValueError:
                continue
            if LOOKS.match(v):
                v = re.sub(r"\{([\w .:/]+)\}", lambda h: "\x01" + h[1] + "\x02", v)         # Ignition and others: {parameter} is put in as text, :parameter is bound
                n = source.count("\n", 0, m.start()) + 1
                out.append((v.replace("\n", " "), n, n, "", "joined" if "\x01" in v else "whole"))
        return out
    if ext in (".rdl", ".rdlc", ".dtsx", ".xml", ".ktr", ".kjb", ".xaml", ".config", ".odc", ".rds"):
        for m in re.finditer(r"<!\[CDATA\[([\s\S]*?)\]\]>|>(?!\s*<)([^<]+)<|[\w:]+=\"([^\"<>]{12,})\"", source):
            k = m.lastindex
            v = html.unescape(m[k])
            line = source.count("\n", 0, m.start(k)) + 1
            if v.lstrip().startswith("="):          # an expression of the report joins the text
                for t, a, b, c, h in statements(v, "vb"):
                    out.append((t, line + a - 1, line + b - 1, "report expression", h))
            elif LOOKS.match(v):
                v = re.sub(r"\$\{([\w.]+)\}|@\{([^}]+)\}|\{(\w+)\}", lambda h: "\x01" + (h[1] or h[2] or h[3]) + "\x02", v)
                out.append((v, line, line + v.count("\n"), "", "joined" if "\x01" in v else "whole"))
        return out
    if ext in (".yml", ".yaml", ".ini", ".properties", ".toml", ".cfg", ".conf"):
        for n, row in enumerate(source.splitlines(), 1):
            m = re.match(r"\s*[-\w.\" ]+\s*[:=]\s*[\"']?(.*?)[\"']?\s*$", row)
            if m and LOOKS.match(m[1]):
                v = re.sub(r"\$\{([\w.]+)\}|\{\{?([\w. ]+)\}?\}|%\((\w+)\)s", lambda h: "\x01" + (h[1] or h[2] or h[3]).strip() + "\x02", m[1])
                out.append((v, n, n, "", "joined" if "\x01" in v else "whole"))
    return out


def template(source):
    """dbt, Jinja, sqlcmd and Flyway variables in an SQL file become holes."""
    source = re.sub(r"\{\{\s*(?:ref|source)\s*\(([^)]*)\)\s*\}\}", lambda m: re.sub(r"[^\w.]", "", m[1].split(",")[-1]), source)
    source = re.sub(r"\{%[\s\S]*?%\}|\{#[\s\S]*?#\}", lambda m: "\n" * m[0].count("\n"), source)
    source = re.sub(r"\{\{\s*([^{}]*?)\s*\}\}", lambda m: "\x01" + m[1] + "\x02", source)
    return re.sub(r"\$\((\w+)\)|\$\{([\w.:]+)\}", lambda m: "\x01" + (m[1] or m[2]) + "\x02", source)
