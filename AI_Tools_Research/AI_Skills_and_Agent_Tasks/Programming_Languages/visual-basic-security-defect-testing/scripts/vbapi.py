"""What the functions of the language, Windows, Office, HMI products and .NET give back: type, range, whether it comes from outside, and whether it can be Nothing or Null."""
import re

from vbflow import ARGS, BASE, CELL, ENV_, FILE, HAND, NET_, NO, RECORDS, REG, TAG, WEB, Val, base_type
from vbmodel import dotted

KEEP = {"trim", "ltrim", "rtrim", "ucase", "lcase", "left", "right", "mid", "strreverse", "tolower", "toupper", "substring", "tostring", "trimstart", "trimend", "format", "cstr", "string", "space", "leftb", "rightb", "midb", "split", "join",
        "array", "filter", "strconv", "tolowerinvariant", "toupperinvariant", "padleft", "padright", "concat", "remove", "insert", "nz", "iif", "choose", "switch", "if", "cvar", "tochararray", "unescape", "value", "text", "cells", "item", "getstring",
        "urldecode", "htmldecode", "frombase64string", "ascii", "copy", "clone", "asc0", "tolist", "toarray"}
NUMBER = {"len": ("long", 0, None), "lenb": ("long", 0, None), "instr": ("long", 0, None), "instrrev": ("long", 0, None), "indexof": ("integer", -1, None), "asc": ("integer", None, None), "ascb": ("integer", 0, 255), "ascw": ("integer", None, None), "ubound": ("long", None, None),
          "lbound": ("long", None, None), "rnd": ("single", 0, 1), "timer": ("single", 0, 86400), "year": ("integer", 100, 9999), "month": ("integer", 1, 12), "day": ("integer", 1, 31), "hour": ("integer", 0, 23), "minute": ("integer", 0, 59),
          "second": ("integer", 0, 59), "weekday": ("integer", 1, 7), "freefile": ("integer", 1, 511), "lof": ("long", 0, None), "loc": ("long", 0, None), "filelen": ("long", 0, None), "strcomp": ("integer", -1, 1), "sgn": ("integer", -1, 1),
          "vartype": ("integer", 0, 8209), "rgb": ("long", 0, 16777215), "doevents": ("integer", 0, None), "datediff": ("long", None, None), "datepart": ("integer", 0, None), "erl": ("long", 0, None), "gettickcount": ("long", None, None),
          "tickcount": ("integer", None, None), "varptr": ("longptr", None, None), "strptr": ("longptr", None, None), "objptr": ("longptr", None, None), "msgbox": ("integer", 1, 7), "sqr": ("double", 0, None), "seek": ("long", 1, None)}
CAST = {"cint": "integer", "clng": "long", "cdbl": "double", "csng": "single", "cbyte": "byte", "ccur": "currency", "cbool": "boolean", "cdate": "date", "cvdate": "date", "cdec": "decimal", "clngptr": "longptr", "clnglng": "longlong", "cshort": "short", "cuint": "uinteger",
        "culng": "ulong", "cushort": "ushort", "csbyte": "sbyte", "toint32": "integer", "toint16": "short", "todouble": "double", "tosingle": "single", "todecimal": "decimal", "tobyte": "byte", "toboolean": "boolean", "todatetime": "date", "toint64": "long",
        "touint16": "uint16", "val": "double"}
CELLS = {"range", "cells", "activecell", "selection", "offset", "worksheetfunction", "usedrange", "columns", "rows", "resize", "currentregion", "end", "evaluate", "listobjects", "databodyrange", "entirerow", "entirecolumn", "listrows", "listcolumns"}
BOOL = {"isnull", "isempty", "isnumeric", "isdate", "isarray", "isobject", "iserror", "ismissing", "isnothing", "isdbnull", "contains", "startswith", "endswith", "exists", "fileexists", "folderexists", "driveexists", "eof", "bof", "isnullorempty", "isnullorwhitespace",
        "tryparse", "read", "movenext", "test", "ismatch", "equals", "hasrows"}
HTTP = {"responsetext", "responsebody", "responsexml", "responsestream", "downloadstring", "downloaddata", "uploadstring", "uploaddata", "getresponsestream", "getstringasync", "readasstringasync"}
READERS = {"readline", "readtoend", "readall", "readalltext", "readalllines", "readallbytes", "readlines", "readtext", "readtoendasync", "readlineasync", "readexisting"}


def call(eng, e, low, tv, args, env):
    """A Val when this is known, else None."""
    a = args[0] if args else None
    taint = frozenset().union(*[x.taint for x in args]) if args else frozenset()
    target = getattr(e, "target", None)
    td = dotted(target).lower() if target is not None else ""
    t = tv.t if tv is not None else ""
    if tv is None:
        td = ""
    elif td in ("vba", "strings", "vba.strings", "vba.conversion", "vba.interaction", "vba.information", "conversion", "interaction", "microsoft.visualbasic", "vba.math", "vba.datetime", "vba.filesystem"):
        tv, t = None, ""
    # making objects
    if low == "createobject" and a is not None:
        return Val(base_type(a.const) if isinstance(a.const, str) else "object", nul="no", taint=a.taint)
    if low == "getobject":
        s = a.const if a is not None and isinstance(a.const, str) else args[1].const if len(args) > 1 and isinstance(args[1].const, str) else a.pat if a is not None and a.pat else ""
        return Val("wmi" if str(s).lower().startswith("winmgmts") else "adsi" if re.match(r"(?i)(ldap|winnt|iis):", str(s)) else base_type(s) if s and "\0" not in s and ":" not in s else "object", nul="no", taint=taint)
    if low == "createinstance" and td.endswith("activator"):
        return Val("object", nul="maybe", taint=taint)
    # conversions and checks
    if tv is None or td.endswith("convert"):
        if low in CAST and a is not None:
            v = eng.convert(a.but(null=False), CAST[low])
            v.t = CAST[low]
            v.flags = v.flags - {"numeric"}
            return v
        if low in ("fix", "int", "round", "abs") and a is not None:
            v = Val(a.t if low == "abs" or a.t in ("integer", "long", "byte") else "double", taint=a.taint, null=a.null)
            if a.lo is not None and a.hi is not None:
                v.lo, v.hi = (0 if a.lo <= 0 <= a.hi else min(abs(a.lo), abs(a.hi)), max(abs(a.lo), abs(a.hi))) if low == "abs" else (a.lo, a.hi)
            elif low == "abs":
                v.lo = 0
            return v
    if low in ("parse", "parseexact") and target is not None and td.rsplit(".", 1)[-1] in ("integer", "int32", "double", "long", "single", "decimal", "short", "byte", "int64", "int16", "date", "datetime", "boolean", "uinteger", "uint16", "ushort", "timespan", "guid"):
        return Val({"datetime": "date", "int32": "integer"}.get(td.rsplit(".", 1)[-1], td.rsplit(".", 1)[-1]), taint=taint)
    if low in BOOL and (tv is None or low not in ("read", "movenext", "test")):
        if low == "tryparse" and len(e.args) > 1:
            x = e.args[-1]
            k = dotted(x).lower()
            if k:
                old = env.vars.get(k)
                env.vars[k] = Val(old.t if old else "", taint=taint, flags=frozenset({"tried"}))
        return Val("boolean", taint=taint)
    if low in NUMBER and (tv is None or td.endswith(("environment", "strings"))):
        n = NUMBER[low]
        return Val(n[0], lo=n[1], hi=n[2])
    if low in ("chr", "chrw", "chrb"):
        return Val("string", const=chr(a.const) if a is not None and isinstance(a.const, int) and not isinstance(a.const, bool) and 0 < a.const < 0x110000 else NO, pat=chr(a.const) if a is not None and isinstance(a.const, int) and 0 < a.const < 0x110000 else None, nul="no")
    if low in ("vbcrlf", "vbnewline", "vbcr", "vblf", "vbtab", "newline", "vbnullstring", "vbnullchar"):
        s = {"vbcrlf": "\r\n", "vbnewline": "\r\n", "newline": "\r\n", "vbcr": "\r", "vblf": "\n", "vbtab": "\t"}.get(low, "")
        return Val("string", const=s, pat=s)
    if low in ("vbtrue", "vbfalse"):
        return Val("boolean", const=low == "vbtrue")
    if low == "vbnull":
        return Val("long", const=1)
    if low in ("now", "date", "time", "datevalue", "timevalue", "dateserial", "timeserial", "dateadd", "today", "utcnow"):
        return Val("date", taint=taint, flags=frozenset({"clock"}) if low in ("now", "date", "time", "today", "utcnow") else frozenset())
    if low in ("oct", "hex", "str", "typename", "monthname", "weekdayname", "formatnumber", "formatdatetime", "formatcurrency", "formatpercent", "chr$"):
        return Val("string", taint=taint, null=False, nul="no", pat=a.pat if a is not None and low == "str" and a.pat else None)
    if low == "nz" and a is not None:
        return a.but(null=False, const=NO)
    # cleaning
    if low == "replace" and (len(args) >= 3 or tv is not None and len(args) >= 2):
        s, old, new = (args[0], args[1], args[2]) if tv is None or len(args) >= 3 and "regex" not in td else (tv, args[0], args[1])
        flags = set(s.flags)
        if old.const == "'" and new.const == "''":
            flags.add("sql")
        if old.const == "<" and new.const in ("&lt;", ""):
            flags.add("html")
        if isinstance(old.const, str) and old.const in ("..", "\\", "..\\", "/") and new.const in ("", "_"):
            flags.add("path")
        if isinstance(old.const, str) and old.const == '"' and new.const in ("", '""'):
            flags.add("arg")
        return Val("string", taint=s.taint, flags=frozenset(flags), pat=s.pat if s.const is NO else None, null=s.null, nul="no")
    if low in ("htmlencode", "htmlattributeencode", "encodeforhtml", "escapehtml", "htmlspecialchars"):
        return Val("string", taint=taint, flags=frozenset({"html"}))
    if low in ("urlencode", "encodeurl", "urlpathencode", "encodeuricomponent", "escapedatastring", "escape"):
        return Val("string", taint=taint, flags=frozenset({"html", "url", "path", "arg"}))
    if low in ("getfilename", "getfilenamewithoutextension", "getbasename"):
        return Val("string", taint=taint, flags=frozenset({"path"}), nul="no")
    if low in ("computehash", "gethashcode", "hash"):
        return Val("", nul="no")
    if low in ("ucase", "lcase", "trim", "ltrim", "rtrim", "tolower", "toupper") and (a is not None or tv is not None):
        s = a if tv is None else tv
        c = s.const
        if isinstance(c, str):
            c = {"ucase": c.upper(), "toupper": c.upper(), "lcase": c.lower(), "tolower": c.lower()}.get(low, c.strip())
            return Val("string", const=c, pat=c)
        return Val("string", taint=s.taint if not s.number else frozenset(), pat=s.pat, flags=s.flags & {"sql", "html", "path", "arg", "url"}, null=s.null)
    # from outside
    if low == "inputbox":
        return Val("string", taint=frozenset({HAND}), nul="no") if tv is None or td != "application" else Val("", taint=frozenset({HAND}))
    if low in ("command", "getcommandlineargs", "commandlineargs", "arguments") and (tv is None and not (low == "arguments" and eng.u.net) or td in ("wscript", "environment", "my.application", "system.environment")):
        return Val("string" if low == "command" else "wsharguments", taint=frozenset({ARGS}), nul="no")
    if t == "wsharguments" or td.startswith("wscript.arguments"):
        return Val("long", lo=0) if low in ("count", "length") else Val("string", taint=frozenset({ARGS}))
    if low in ("environ", "getenvironmentvariable", "expandenvironmentstrings") or t == "wshenvironment":
        return Val("string", taint=frozenset({ENV_}), nul="maybe" if eng.u.net else None, flags=frozenset({"env"}), pat=None)
    if low in ("regread", "getsetting", "getallsettings", "getvalue") and (tv is None or low != "getvalue" or "registry" in t + td or "key" in td):
        return Val("", taint=frozenset({REG}), nul="maybe" if low == "getvalue" else None)
    if td in ("request", "httpcontext.current.request", "context.request", "me.request", "page.request") or low == "request" and tv is None and (eng.u.dialect == "vbs" or eng.u.net):
        if low in ("totalbytes", "contentlength"):
            return Val("long", taint=frozenset({WEB}), lo=0)
        if low == "servervariables" and args and isinstance(args[0].const, str) and not re.search(r"(?i)http_|query|path_info|url|auth", args[0].const):
            return Val("string")
        if low in ("isauthenticated", "issecureconnection", "ispostback", "physicalapplicationpath", "applicationpath", "physicalpath", "islocal", "httpmethod"):
            return Val("")
        return Val("request" if low == "request" and not args else "", taint=frozenset({WEB}), nul="maybe" if eng.u.net else None)
    if td.startswith(("request.", "httpcontext.current.request.")) and low in ("item", "count", "keys", "get", "getvalues", "value"):
        return Val("", taint=frozenset({WEB}))
    if t == "request" and low in ("querystring", "form", "cookies", "item", "servervariables", "params"):
        return Val("", taint=frozenset({WEB}))
    if td in ("session", "application") and eng.u.dialect == "vbs" or low in ("session",) and tv is None:
        return Val("", null=False)
    if low in HTTP:
        return Val("string" if "text" in low or "string" in low else "", taint=frozenset({NET_}))
    if low in READERS or low == "read" and t in ("textstream", "streamreader", "stream", "adodb.stream"):
        return Val("string", taint=frozenset({NET_ if "network" in t or "serial" in td + t or "comm" in td or low == "readexisting" else FILE}), nul="maybe" if low == "readline" and eng.u.net else None)
    if low == "input" and tv is not None and re.search(r"comm|serial", t + td):
        return Val("", taint=frozenset({NET_}))
    if low in ("input", "input$", "inputb") and tv is None and args:
        return Val("string", taint=frozenset({FILE}))
    if low == "getdata" and tv is not None and e.k == "Call" and e.args:
        k = dotted(e.args[0]).lower()
        if k and not re.search(r"clip|dataobj", td + t):
            env.vars[k] = Val("", taint=frozenset({NET_}))
        elif k == "" or re.search(r"clip|dataobj", td + t):
            return Val("", taint=frozenset({HAND}))
        return Val()
    if low == "receive" and tv is not None and e.k == "Call" and e.args:
        k = dotted(e.args[0]).lower()
        if k:
            env.vars[k] = Val(env.vars[k].t if k in env.vars else "", taint=frozenset({NET_}), arr="ok")
        return Val("integer", lo=0, taint=frozenset({NET_}))
    if low in ("getdata", "gettext") and re.search(r"clip|dataobj", td + t):
        return Val("string", taint=frozenset({HAND}))
    if t in RECORDS and low in ("fields", "item", "getvalue", "getstring", "value") or t in RECORDS and getattr(e, "bang", False):
        return Val("dbfield" if low != "getstring" else "string", taint=frozenset({BASE}), null=low != "getstring")
    if t == "dbfield":
        if low in ("value", "tostring"):
            return Val("" if low == "value" else "string", taint=tv.taint, null=low == "value")
        if low in ("name", "type", "definedsize", "actualsize"):
            return Val("string" if low == "name" else "long")
    if low == "executescalar":
        return Val("", taint=frozenset({BASE}), nul="maybe", null=True)
    if low in ("dlookup", "dmax", "dmin", "dsum", "davg", "dfirst"):
        return Val("", taint=frozenset({BASE}), null=True)
    if low in ("dcount",):
        return Val("long", lo=0)
    if t == "vb.textbox" and low in ("text", "value", "formattedtext", "seltext", "textrtf") or t == "vb.combobox" and low in ("text", "value"):
        return Val("string", taint=frozenset({HAND}), flags=frozenset({"typed"}))
    if t == "vb.number" and low == "value":
        return Val("decimal")
    if low in ("text", "value", "formattedtext") and target is not None and tv is not None and not t and re.match(r"(?i)(me\.)?(txt|tb|cbo?|cmb|edt)[A-Z_]?\w+$|(?i:.*textbox\d*)$", dotted(target)):
        return Val("string", taint=frozenset({HAND}), flags=frozenset({"typed"}))
    # Office
    if low in CELLS and (tv is None and eng.u.dialect in ("vba", "vb6") or tv is not None and (t in ("range", "worksheet", "application", "workbook", "") and low in ("range", "cells", "activecell", "selection", "offset", "usedrange", "resize", "currentregion", "end", "databodyrange", "entirerow") and eng.u.dialect in ("vba", "vb6", "vbs"))):
        if low == "end" and not args:
            return None
        return Val("range", nul="no", taint=frozenset({CELL}))
    if t == "range" and low in ("value", "value2", "text", "formula", "formular1c1", "comment"):
        return Val("", taint=frozenset({CELL}))
    if t == "range" and low in ("row", "column", "count", "countlarge"):
        return Val("long", lo=0 if low.startswith("count") else 1, flags=frozenset({"rows"}))
    if low in ("find", "findnext", "findprevious", "intersect") and (t == "range" or td.endswith("cells") or low == "intersect"):
        return Val("range", nul="maybe", taint=frozenset({CELL}))
    if low in ("activesheet", "activeworkbook", "thisworkbook", "worksheets", "sheets", "activedocument", "workbooks", "activepresentation") and tv is None:
        return Val("worksheet" if low in ("activesheet", "worksheets", "sheets") else "workbook", nul="no")
    if low in ("worksheets", "sheets", "activesheet") and tv is not None:
        return Val("worksheet", nul="no")
    if low == "open" and td.endswith("workbooks") or low == "add" and td.endswith("workbooks"):
        return Val("workbook", nul="no")
    # HMI and controllers: where the value of a tag comes from
    if low in ("smarttags", "hmiruntime", "tags", "tag") and (tv is None or "hmiruntime" in td or low == "tags"):
        return Val("tag" if args or low == "smarttags" else "tags", nul="no", taint=frozenset({TAG}))
    if low in ("opcserver", "opcgroup", "opcitem"):
        return Val(low, taint=frozenset({TAG}))
    # maybe nothing there
    if low in ("selectsinglenode", "getelementbyid", "firstordefault", "singleordefault", "lastordefault", "elementatordefault", "opensubkey", "queryselector", "getelementsbyname0", "findcontrol", "getcustomattribute", "getparent"):
        return Val({"opensubkey": "registrykey"}.get(low, ""), nul="maybe", taint=tv.taint if tv is not None else frozenset())
    if low == "dir" and tv is None:
        return Val("string", flags=frozenset({"listed"}))
    if low in ("getopenfilename", "getsaveasfilename"):
        return Val("", taint=frozenset({HAND}), flags=frozenset({"dialog"}))
    if low == "shell" and tv is None:
        return Val("double")
    # what keeps the outside in it
    if low in KEEP and not (low in ("left", "right", "string") and tv is not None and not args):       # Application.Left is a place on the screen
        s = taint | (tv.taint if tv is not None else frozenset())
        only = [x for x in args + ([tv] if tv is not None else []) if x.taint]
        flags = frozenset.intersection(*[x.flags for x in only]) if only else frozenset()
        first = a if tv is None else tv
        text = low in ("left", "right", "mid", "substring", "format", "cstr", "string", "space", "tostring", "strconv", "strreverse", "remove", "insert", "concat")
        if low == "split" or low in ("array", "filter"):
            return Val("", taint=s, arr="ok", flags=flags & {"sql", "html"})
        if low in ("iif", "if") and len(args) == 3:
            from vbflow import join
            return join(args[1], args[2])
        if low == "cstr" and a is not None:
            return Val("string", const=str(a.const) if a.const is not NO and isinstance(a.const, (str, int)) else NO, pat=a.pat, taint=a.taint if not a.number else frozenset(), flags=flags, nul="no")
        return Val("string" if text else first.t if first is not None and first.t == "string" else "", taint=s if first is None or not first.number or low in ("cells", "item", "value") else frozenset(), flags=flags & {"sql", "html", "path", "arg", "url"},
                   null=first.null if first is not None else False)
    return None
