"""Checks that depend on where a value comes from and what is known about it: injection, paths, numbers, sizes, null."""
import re

import checks_plant
import csapi
from csapi import HARD, QUIET
from cslook import body_text, broken_off, caught, in_catch, in_connection
from csmodel import dotted, show
from flow import INTS, NO, NUMBERS, RANGE, UNSIGNED, is_num, says

# class.method -> (arguments that matter, None = all; check; what makes the value harmless)
SINKS, SETS = {}, {}


def sink(rule, clean, calls, args=None):
    for c in calls.split():
        SINKS.setdefault(c, []).append((args, rule, frozenset(clean.split()) | {"num", "checked", "enum"}))


def setting(rule, clean, names):
    for c in names.split():
        SETS.setdefault(c, []).append((rule, frozenset(clean.split()) | {"num", "checked", "enum"}))


sink("CMD-04", "", "Process.Start ProcessStartInfo.new", (0,))
sink("CMD-02", "cmd", "Process.Start ProcessStartInfo.new", (1,))
setting("CMD-04", "", "ProcessStartInfo.FileName")
setting("CMD-02", "cmd", "ProcessStartInfo.Arguments")
sink("SQL-01", "sql", "DbCommand.new DbDataAdapter.new SqlDataSource.new SqlHelper.ExecuteNonQuery SqlHelper.ExecuteReader SqlHelper.ExecuteScalar SqlHelper.ExecuteDataset Database.GetSqlStringCommand Database.ExecuteNonQuery DataContext.ExecuteQuery DataContext.ExecuteCommand", None)
sink("SQL-01", "sql", " ".join(f"DbConnection.{m}" for m in ("Query", "QueryAsync", "QueryFirst", "QueryFirstOrDefault", "QuerySingle", "QuerySingleOrDefault", "QueryMultiple", "Execute", "ExecuteAsync", "ExecuteScalar", "ExecuteScalarAsync", "ExecuteReader", "QueryFirstAsync", "QueryFirstOrDefaultAsync", "QuerySingleAsync", "QuerySingleOrDefaultAsync")), (0,))
sink("SQL-01", "sql", " ".join(f"IDbConnection.{m}" for m in ("Query", "QueryAsync", "QueryFirst", "QueryFirstOrDefault", "QuerySingle", "QuerySingleOrDefault", "QueryMultiple", "Execute", "ExecuteAsync", "ExecuteScalar", "ExecuteScalarAsync", "ExecuteReader", "QueryFirstAsync", "QueryFirstOrDefaultAsync")), (0,))
setting("SQL-01", "sql", "DbCommand.CommandText IDbCommand.CommandText SqlDataSource.SelectCommand SqlDataSource.UpdateCommand SqlDataSource.DeleteCommand SqlDataSource.InsertCommand SqlDataSource.FilterExpression")
SQL_RAW = {"FromSqlRaw", "ExecuteSqlRaw", "ExecuteSqlRawAsync", "SqlQueryRaw", "FromSql", "ExecuteSqlCommand", "ExecuteSqlCommandAsync", "SqlQuery", "CreateSQLQuery", "CreateQuery", "ExecuteStoreCommand", "ExecuteStoreQuery"}
sink("SQL-06", "", "BsonDocument.Parse BsonSerializer.Deserialize0 MongoCollection.Find IMongoCollection.Find0 JsonFilterDefinition.new BsonJavaScript.new QueryApi.QueryAsync QueryApi.QueryRawAsync InfluxDBClient.Query InfluxDBClient.QueryAsync Container.GetItemQueryIterator QueryDefinition.new IDatabase.ScriptEvaluate", (0,))
sink("INJ-01", "ldap", "DirectorySearcher.new DirectoryEntry.new SearchRequest.new", (0, 1))
setting("INJ-01", "ldap", "DirectorySearcher.Filter DirectoryEntry.Path SearchRequest.Filter SearchRequest.DistinguishedName")
setting("INJ-02", "crlf", "MailMessage.Subject")
sink("INJ-02", "crlf url", "HttpCookie.new", (1,))
sink("INJ-02", "crlf url", "HttpResponse.AddHeader HttpResponse.AppendHeader FtpWebRequest.x", None)
sink("INJ-04", "", " ".join(f"{c}.new" for c in ("SqlConnection", "OleDbConnection", "OdbcConnection", "OracleConnection", "MySqlConnection", "NpgsqlConnection", "SqliteConnection", "SQLiteConnection", "DbConnection")), (0,))
setting("INJ-04", "", "DbConnection.ConnectionString IDbConnection.ConnectionString")
sink("INJ-06", "", "Razor.Parse Engine.Razor.RunCompile IRazorEngineService.RunCompile RazorEngineService.RunCompile RazorLightEngine.CompileRenderStringAsync Template.Parse Handlebars.Compile Mustache.x Nustache.x Smart.Format", (0,))
sink("INJ-07", "", "DataTable.Compute DataTable.Select DataView.new0 Expression.new0 DynamicExpressionParser.ParseLambda Interpreter.Eval JintEngine.Execute Engine.Evaluate XLWorkbook.Evaluate", (0,))
setting("INJ-07", "", "DataView.RowFilter BindingSource.Filter DataColumn.Expression")
sink("XML-04", "xpath", "XmlNode.SelectNodes XmlNode.SelectSingleNode XPathNavigator.Evaluate XPathNavigator.Select XPathNavigator.SelectSingleNode XPathNavigator.Compile XPathExpression.Compile XNode.XPathSelectElement XNode.XPathSelectElements XDocument.XPathSelectElement XDocument.XPathSelectElements XElement.XPathSelectElement XElement.XPathEvaluate", (0,))
FILES = "ReadAllText ReadAllBytes ReadAllLines ReadLines Open OpenRead OpenWrite OpenText Create CreateText AppendAllText AppendText WriteAllText WriteAllBytes WriteAllLines Delete Copy Move ReadAllTextAsync ReadAllBytesAsync WriteAllTextAsync WriteAllBytesAsync Replace SetAttributes"
sink("FIL-01", "path", " ".join(f"File.{m}" for m in FILES.split()) + " FileStream.new StreamReader.new StreamWriter.new FileInfo.new0 Directory.GetFiles Directory.CreateDirectory Directory.Delete Directory.Move Directory.GetDirectories Directory.EnumerateFiles DirectoryInfo.new0 Controller.PhysicalFile ControllerBase.PhysicalFile ControllerBase.File0 "
     "HttpResponse.WriteFile HttpResponse.TransmitFile HttpResponse.SendFileAsync XmlDocument.Save XDocument.Save Bitmap.new Image.FromFile Assembly.x PhysicalFileResult.new FilePathResult.new HttpServerUtility.MapPath Results.File ZipFile.OpenRead ZipFile.ExtractToDirectory ZipFile.CreateFromDirectory HttpPostedFile.SaveAs HttpPostedFileBase.SaveAs", None)
sink("WEB-03", "", "WebRequest.Create WebRequest.CreateHttp HttpClient.GetAsync HttpClient.GetStringAsync HttpClient.GetByteArrayAsync HttpClient.GetStreamAsync HttpClient.PostAsync HttpClient.PutAsync HttpClient.DeleteAsync HttpClient.GetFromJsonAsync WebClient.DownloadString WebClient.DownloadData WebClient.DownloadFile WebClient.OpenRead WebClient.UploadString WebClient.DownloadStringTaskAsync TcpClient.new TcpClient.Connect TcpClient.ConnectAsync HttpRequestMessage.new0 RestClient.new", (0, 1))
sink("WEB-02", "redirect", "HttpResponse.Redirect HttpResponse.RedirectPermanent Controller.Redirect ControllerBase.Redirect Controller.RedirectPermanent ControllerBase.RedirectPermanent RedirectResult.new Results.Redirect TypedResults.Redirect NavigationManager.NavigateTo", (0,))
setting("WEB-02", "redirect", "HttpResponse.RedirectLocation")
sink("WEB-01", "html", "HtmlHelper.Raw IHtmlHelper.Raw HtmlString.new MvcHtmlString.new MvcHtmlString.Create MarkupString.new HttpResponse.Write HtmlTextWriter.Write ScriptManager.RegisterStartupScript ClientScriptManager.RegisterStartupScript", None)
setting("WEB-01", "html", "HttpResponse.StatusDescription Label.Text Literal.Text HtmlGenericControl.InnerHtml HtmlContainerControl.InnerHtml HyperLink.Text LinkButton.Text TableCell.Text LiteralControl.Text")
sink("RFL-01", "", "Type.GetType Assembly.GetType Activator.CreateInstance Type.GetMethod Type.GetProperty Type.GetField Type.InvokeMember AppDomain.CreateInstanceAndUnwrap", (0, 1))
sink("RFL-02", "", "CSharpScript.EvaluateAsync CSharpScript.RunAsync CSharpScript.Create CSharpSyntaxTree.ParseText CSharpCodeProvider.CompileAssemblyFromSource CodeDomProvider.CompileAssemblyFromSource VBCodeProvider.CompileAssemblyFromSource PowerShell.AddScript PowerShell.x ScriptEngine.Execute ScriptEngine.CreateScriptSourceFromString Runspace.CreatePipeline Interpreter.x", None)
sink("RFL-04", "", "Assembly.Load Assembly.LoadFrom Assembly.LoadFile Assembly.UnsafeLoadFrom Assembly.LoadWithPartialName AssemblyLoadContext.LoadFromAssemblyPath AssemblyLoadContext.LoadFromStream AppDomain.Load AppDomain.ExecuteAssembly", (0,))
sink("NAT-02", "", "NativeLibrary.Load NativeLibrary.TryLoad", (0,))
FORMATTERS = "BinaryFormatter SoapFormatter NetDataContractSerializer LosFormatter ObjectStateFormatter IFormatter"
for _c in FORMATTERS.split():
    sink("SER-01", "", f"{_c}.Deserialize {_c}.UnsafeDeserialize {_c}.ReadObject {_c}.DeserializeMethodResponse", (0,))
sink("SER-05", "", "XmlSerializer.new DataContractSerializer.new DataContractJsonSerializer.new", (0,))
sink("SER-06", "", "DataSet.ReadXml DataTable.ReadXml DataSet.ReadXmlSchema DataTable.ReadXmlSchema", (0,))
sink("SER-08", "", "ResourceReader.new ResXResourceReader.new XamlReader.Load XamlReader.Parse XamlServices.Load XamlServices.Parse ActivityXamlServices.Load ResourceSet.new", (0,))
sink("XML-03", "", "XslCompiledTransform.Load XslTransform.Load", (0,))
sink("XML-06", "xml html", "XmlDocument.LoadXml XDocument.Parse XElement.Parse XmlWriter.WriteRaw XmlDocumentFragment.InnerXml", (0,))
setting("XML-06", "xml html", "XmlElement.InnerXml XmlNode.InnerXml XmlDocument.InnerXml XmlDocumentFragment.InnerXml")
sink("GUI-09", "", "WebView2.Navigate0 CoreWebView2.ExecuteScriptAsync WebView2.ExecuteScriptAsync WebBrowser.InvokeScript HtmlDocument.InvokeScript", None)
sink("FRM-07", "", "IJSRuntime.InvokeAsync0 IJSRuntime.InvokeVoidAsync0", (0,))
SQLISH = re.compile(r"(?i)\b(select|insert|update|delete|merge|call|exec|where|from|order by|drop|create|alter)\b")
LOGGERS = {"ILogger", "Logger", "ILog", "Log", "EventLog", "Trace", "TraceSource", "LogManager", "NLog"}
LOG_METHODS = {"Info", "Warn", "Error", "Fatal", "Information", "Warning", "Write", "WriteLine", "LogInformation", "LogWarning", "LogError", "LogCritical", "Log", "LogTrace", "LogDebug", "Debug", "Trace", "Verbose", "Critical", "TraceEvent", "WriteEntry", "TraceInformation", "TraceWarning", "TraceError", "InfoFormat", "WarnFormat", "ErrorFormat"}
SHELL = re.compile(r"(?i)(^|[\\/])(cmd|cmd\.exe|powershell|powershell\.exe|pwsh|sh|bash|wscript|cscript|mshta)$")
GUARDS = re.compile(r"(?i)User\.|IsInRole|HasClaim|FindFirst|GetUserId|AuthorizeAsync|CurrentUser|OwnerId|UserId|TenantId|Principal|HasPermission|CheckAccess|IsAllowed|Session\[\s*\"(user|login|account)")
CATCH_NUM = ("FormatException", "OverflowException", "Exception", "SystemException", "ArgumentException")


def one(v, tags):
    """Is this value still dangerous here?"""
    return v.taint - QUIET and not v.clean & tags


def hard(v):
    return any(w in x for x in v.taint for w in HARD)


class FlowChecks:
    """Listens to the engine and reports."""

    def __init__(self, reports):
        self.reports = reports

    def hit(self, eng, rule, node, note="", names=(), v=None, once=None):
        r = self.reports.get(eng.u.path)
        if r is None:
            return
        if v is not None:
            note = (note + "; " if note else "") + "from " + says(v)
        r.hit("CS-" + rule, getattr(node, "at", None) or node.line, eng.m, note, names, outside=v is not None, once=once)

    def __call__(self, what, eng, node, d):
        f = getattr(self, "on_" + what, None)
        if f:
            f(eng, node, d)

    # calls and new objects
    def on_new(self, eng, e, d):
        short, args = d["short"], d["args"]
        checks_plant.flow_call(self, eng, e, dict(d, name="new", recv=None, method=None))
        if d["cls"] is None:
            self.sinks(eng, e, short, "new", args, None, d["env"])
            if short in ("NetworkCredential", "PasswordAuthenticationMethod", "SqlCredential", "ConnectionOptions"):
                self.secret(eng, e, args[1] if len(args) > 1 else None, e.args[1] if len(e.args) > 1 else None, short)
            if (short.endswith("Connection") or short.endswith("ConnectionStringBuilder")) and args and isinstance(args[0].const, str) and in_connection(args[0].const) and e.args and e.args[0].k != "Lit":
                self.hit(eng, "SEC-01", e, "a fixed password in the connection text")
            if short in ("Regex",) and args and one(args[0], frozenset(["regex"])):
                self.hit(eng, "TXT-07", e, show(e), (), args[0])
        if short in ("List", "Dictionary", "HashSet", "StringBuilder", "MemoryStream", "Queue", "Stack", "ArrayList", "Hashtable", "BlockingCollection", "BitArray") and args and args[0].t is not None and args[0].t.name in INTS:
            self.size(eng, e, args[0])
        if short in ("DateTime", "DateOnly") and len(args) >= 3 and any(a.taint and "checked" not in a.clean and not (a.lo and a.hi) for a in args[:3]) and not caught(e, "ArgumentOutOfRangeException", "ArgumentException", "Exception"):
            self.hit(eng, "TIM-09", e, show(e), (), next(a for a in args[:3] if a.taint))
        if short in ("Timer", "PeriodicTimer") and args and args[0].t is not None and args[0].t.name in INTS and args[0].taint and not args[0].lo:
            self.hit(eng, "QLT-12", e, f"{show(e)}: the time between two runs comes from outside without a lower limit", (), args[0]) if False else None

    def secret(self, eng, e, a, node, what):
        """A password given to a login, wherever it came from."""
        if a is None:
            return
        if isinstance(a.const, str) and a.const.strip() and node.k != "Lit":
            self.hit(eng, "SEC-01", e, f"{what}: the password is a text in the code", [dotted(node) or ""])
        elif any(t.startswith(("setting", "file")) for t in a.taint) and not re.search(r"(?i)unprotect|decrypt|vault|secret(client|manager)", body_text(eng.m) if eng.m else ""):
            self.hit(eng, "SEC-02", e, f"{what}: the password is kept in clear in a file or setting", [dotted(node) or ""])
        elif any(t.startswith("network") for t in a.taint):
            self.hit(eng, "SEC-03", e, f"{what}: the password came over the network without encryption", [dotted(node) or ""])

    def on_call(self, eng, e, d):
        checks_plant.flow_call(self, eng, e, d)
        self.library_like(eng, e, d)
        if d["method"] is not None and d["method"].body is not None:
            return
        self.sinks(eng, e, d["short"], d["name"], d["args"], d["recv"], d["env"], d["static"])

    def library_like(self, eng, e, d):
        """Calls that are found by their name, because the class can have many names."""
        name, args = d["name"], d["args"]
        if name in SQL_RAW and args and (d["method"] is None or d["method"].body is None):
            i = 0 if args[0].short == "string" or args[0].taint else 1 if len(args) > 1 else 0
            v = args[i]
            node = e.args[i]
            safe = name in ("FromSql", "ExecuteSqlCommand", "ExecuteSqlCommandAsync", "SqlQuery") and node.k == "Interp" and name == "FromSql"
            if one(v, frozenset(["sql", "num", "checked", "enum"])) and not safe:
                self.hit(eng, "SQL-02", e, show(e), [dotted(node) or ""], v)
            elif self.joined(node, v) and not safe:
                self.hit(eng, "SQL-03", e, show(e), [dotted(node) or ""])
        if name in ("Where", "OrderBy", "Select", "Any") and args and args[0].short == "string" and one(args[0], frozenset(["num", "checked", "enum"])):
            self.hit(eng, "INJ-07", e, f"{show(e)}: dynamic LINQ", (), args[0])
        if name in ("ReleaseComObject",):
            return

    @staticmethod
    def joined(node, v):
        """SQL made by joining, where a value that is no constant goes in."""
        if isinstance(v.own, tuple) and v.own[0] == "concat" and v.const is NO:
            e = v.own[1]
            texts = " ".join(str(x.value) for x in e.walk() if x.k == "Lit" and x.type == "string")
            return bool(SQLISH.search(texts)) and any(joinable(x) for x in loose(e))
        return False

    def sinks(self, eng, e, short, name, args, recv, env, static=False):
        args = [eng.deep(a, env) for a in args]
        short = short.rsplit(".", 1)[-1]
        rows, k = None, short
        for _ in range(6):
            rows = SINKS.get(f"{k}.{name}")
            if rows or k not in csapi.LIKE:
                break
            k = csapi.LIKE[k]
        nodes = e.args
        done = False
        for where, rule, tags in rows or ():
            for i, a in enumerate(args):
                if where is not None and i not in where or not one(a, tags):
                    continue
                self.report(eng, e, rule, short, name, i, a, nodes[i] if i < len(nodes) else e, args)
                done = True
                break
        if rows and not done and rows[0][1] == "SQL-01" and args and self.joined(nodes[0], args[0]):
            self.hit(eng, "SQL-03", e, show(e), [dotted(nodes[0]) or ""])
        if name in ("ExtractToFile",) and args and any("archive" in x for x in args[0].taint) and not args[0].clean & {"path"}:
            self.hit(eng, "FIL-02", e, show(e), [dotted(nodes[0]) or ""], args[0])
        up = csapi.LIKE.get(short, short)
        if (short in LOGGERS or up in LOGGERS or short.endswith(("Logger", "Log")) or re.search(r"(?i)\blog(ger)?$", dotted(getattr(e, "target", None)) or "") or re.match(r"(?i)_?log(ger)?$", (dotted(getattr(e, "target", None)) or "").split(".")[-1])) and name in LOG_METHODS:
            for a in args:
                if a.short in ("string", "object", "", "StringValues", "StringBuilder") and one(a, frozenset(["crlf", "num", "checked", "url", "enum"])) and not all(re.match(r"(setting|registry|command line|plant|serial)", x) for x in a.taint):
                    self.hit(eng, "INJ-03", e, show(e), (), a, once=None if any(w in x for x in a.taint for w in ("web", "message", "network")) else ("log", eng.c.full if eng.c else ""))
                    break
        if short == "string" and name == "Format" or name == "AppendFormat" and short == "StringBuilder" or name in ("Write", "WriteLine") and len(args) > 1 and args[0].short == "string" and short in ("Console", "TextWriter", "StreamWriter", "StringWriter", "Trace", "Debug"):
            i = 1 if len(args) > 1 and args[0].short in ("CultureInfo", "IFormatProvider", "NumberFormatInfo") else 0
            if len(args) > i and one(args[i], frozenset(["num", "checked"])) and args[i].short in ("string", ""):
                self.hit(eng, "TXT-04", e, show(e), (), args[i])
        if short == "Regex" and static and name in ("IsMatch", "Match", "Matches", "Replace", "Split") and len(args) > 1 and one(args[1], frozenset(["regex", "num", "checked"])):
            self.hit(eng, "TXT-07", e, show(e), (), args[1])
        if name == "Parse" and short in NUMBERS | {"DateTime", "Guid", "TimeSpan", "bool", "Enum", "IPAddress"} or short == "Convert" and re.match(r"To(U?Int\d\d|S?Byte|Double|Single|Decimal|DateTime|Boolean)$", name):
            a = args[0] if args and short != "Enum" else args[1] if len(args) > 1 else None
            if a is not None and a.short in ("string", "object", "StringValues", "") and a.taint - QUIET and not a.clean & {"checked", "num"} and not caught(e, *CATCH_NUM) and not any(t.startswith("database") for t in a.taint):
                self.hit(eng, "NUM-17", e, show(e), (), a)
        if name in ("Sleep", "Delay") and args and args[0].taint and not args[0].hi and args[0].t is not None and args[0].t.name in INTS and args[0].taint - QUIET and not all(re.match(r"(setting|registry|command)", x) for x in args[0].taint):
            self.hit(eng, "ASY-05", e, f"{show(e)}: the waiting time comes from outside without a limit", (), args[0])
        if name in ("Substring", "Remove") and recv is not None and recv.taint and hard(recv) and not self.length_known(eng, e):
            self.hit(eng, "TXT-11", e, show(e), [dotted(getattr(e, "target", None)) or ""], recv)
        if short == "Math" and name == "Abs" and args and args[0].taint and not args[0].lo and args[0].t is not None and args[0].t.name in ("int", "long", "short", "sbyte") or short == "Math" and name == "Abs" and e.args[0].k == "Call" and e.args[0].name == "GetHashCode":
            self.hit(eng, "NUM-10", e, show(e), (), args[0] if args[0].taint else None)
        if short in ("BitConverter", "BinaryPrimitives") and name.startswith(("To", "Read")) and args and hard(args[0]) and not self.length_known(eng, e) and not re.search(rf"\b{re.escape(dotted(e.args[0]) or '?')}\s*=\s*new byte\[\d+\]", body_text(eng.m) if eng.m else ""):     # a buffer of its own with a fixed length
            self.hit(eng, "PAR-01", e, show(e), [dotted(e.args[0]) or ""], args[0])
        if short in ("Unsafe", "MemoryMarshal", "Marshal") and name in ("Add", "AddByteOffset", "CreateSpan", "CreateReadOnlySpan", "Copy", "WriteByte", "WriteInt32", "WriteInt16", "WriteInt64", "ReadByte", "ReadInt32", "Slice") and any(is_num(a) and a.taint and not a.hi for a in args):
            self.hit(eng, "UNS-02", e, show(e), (), next(a for a in args if a.taint and not a.hi))
        if name in ("GetString", "Slice", "AsSpan", "AsMemory", "Copy", "BlockCopy", "ConstrainedCopy", "Substring", "ToArray", "GetRange", "Read", "ReadExactly") and len(args) > 1 and args[-1].t is not None and args[-1].t.name in INTS and hard(args[-1]) and not args[-1].hi and "checked" not in args[-1].clean and args[-1].own not in ("count", "length", "Count", "Length") and e.args[-1].k != "Lit":
            self.hit(eng, "PAR-02", e, f"{show(e)}: the length stands in the message itself", [dotted(e.args[-1]) or ""], args[-1])
        if short == "BitConverter" and name.startswith("To") and args and hard(args[0]) and not re.search(r"IsLittleEndian|Reverse\(|NetworkToHostOrder|HostToNetworkOrder|BinaryPrimitives", body_text(eng.m) if eng.m else ""):
            self.hit(eng, "PAR-04", e, show(e), (), args[0], once=("order", eng.c.full if eng.c else ""))
        if name in ("ReadBytes", "ReadExactly", "GetByteCount0", "Rent", "Create0", "SetLength", "EnsureCapacity") and args and args[0].t is not None and args[0].t.name in INTS:
            self.size(eng, e, args[0])
        if name == "SetEnvironmentVariable" and len(args) > 1 and isinstance(args[0].const, str) and re.match(r"(?i)(PATH|LD_\w+|PSModulePath|DOTNET_STARTUP_HOOKS|DOTNET_ADDITIONAL_DEPS|CORECLR_PROFILER\w*|COR_PROFILER\w*|COMSPEC)$", args[0].const) and args[1].taint - QUIET and not all(re.match(r"(setting|registry)", x) for x in args[1].taint):
            self.hit(eng, "CMD-04", e, f"{show(e)}: it decides where programs and libraries are found", (), args[1])

    @staticmethod
    def length_known(eng, e):
        """Is the length looked at before this place, in this method?"""
        src = body_text(eng.m) if eng.m else ""
        part = "\n".join(src.split("\n")[:max(0, e.line - (eng.m.line if eng.m else 1)) + 1])
        return bool(re.search(r"\.(Length|Count|Remaining\w*|Available|IsEmpty)\b|\bIsMatch\(|ReadExactly|\.StartsWith\(|\.IndexOf\(|\bTry[A-Z]\w+\(", part)) or caught(e, "ArgumentException", "ArgumentOutOfRangeException", "Exception", "IndexOutOfRangeException")

    def report(self, eng, e, rule, short, name, i, a, node, args):
        names = [n for n in (dotted(node),) if n]
        source, src = a.taint, body_text(eng.m) if eng.m else ""
        if rule == "SQL-01":
            if name == "new" and i and short != "SqlDataSource" and a.short != "string":
                return
            if a.short not in ("string", "", "StringBuilder") and name != "new":
                return
            if self.only_name(a):
                rule = "SQL-04"
        if rule in ("CMD-02", "CMD-04"):
            first = args[0] if args else a
            if rule == "CMD-04" and len(args) == 1 and name == "Start" and a.short in ("ProcessStartInfo", "SecureString"):
                return
            if rule == "CMD-02" and isinstance(first.const, str) and SHELL.search(first.const):
                rule = "CMD-01"
            if all(re.match(r"(setting|registry)", x) for x in source):
                return
        if rule == "FIL-01":
            if a.short not in ("string", "", "PathString", "FileInfo", "Uri") or name in ("AppendAllText", "WriteAllText", "WriteAllBytes", "WriteAllLines", "WriteAllTextAsync", "WriteAllBytesAsync") and i:
                return
            if any("archive" in x for x in source):
                rule = "FIL-02"
            elif short in ("HttpPostedFile", "HttpPostedFileBase"):
                rule = "FIL-09"
            elif all(re.match(r"(environment|setting|registry|command line|operator)", x) for x in source):
                if any(re.match(r"(environment|command line)", x) for x in source):
                    self.hit(eng, rule, e, show(e), names, a, once=(eng.c.full, "set folder"))
                return
            if "canon" in a.clean and "prefix" in a.clean:
                rule = "FIL-08"
        if rule == "WEB-03":
            if a.short not in ("string", "Uri", "", "IPAddress", "HttpRequestMessage") or i and short != "TcpClient" and name not in ("Connect", "ConnectAsync"):
                return
            if not hard(a) or a.clean & {"prefix", "redirect"} and "url" not in a.clean and False:
                return
            if a.clean & {"redirect"} or self.fixed_host(node, a):
                return
        if rule == "WEB-01" and short in ("HttpResponse", "HtmlTextWriter"):
            if all(re.match(r"(setting|registry|command line)", x) for x in source) or re.search(r"ContentType\s*=\s*\"(application/json|text/plain|text/csv)", src):
                return
        if rule in ("RFL-01",) and i and name not in ("InvokeMember", "CreateInstanceAndUnwrap", "CreateInstance"):
            return
        if rule == "RFL-01" and a.short not in ("string", ""):
            return
        if rule == "SER-01" and self.checked(src):
            return
        if rule in ("SER-06", "SER-08", "XML-03") and all(re.match(r"(file|setting|environment|command)", x) for x in source) and a.short == "string" and not hard(a):
            return
        if rule == "XML-06":
            if not (isinstance(a.own, tuple) and a.own[0] == "concat"):
                return
        if rule == "INJ-04" and all(re.match(r"(setting|registry|command)", x) for x in source):
            return
        if rule == "INJ-07" and short == "DataTable" and name == "Select" and a.short != "string":
            return
        if rule == "WEB-02" and self.fixed_host(node, a):
            return
        self.hit(eng, rule, e, show(e), names, a)

    @staticmethod
    def only_name(a):
        """Is the value from outside only the name of a table, column or order in the text?"""
        if not (isinstance(a.own, tuple) and a.own[0] == "concat"):
            return False
        parts = loose(a.own[1], every=True)
        for x, y in zip(parts, parts[1:]):
            if x.k == "Lit" and isinstance(x.value, str) and y.k != "Lit" and getattr(y, "v", None) is not None and y.v.taint:
                return bool(re.search(r"(?i)(order\s+by|group\s+by|from|into|update|table|join|asc|desc|,)\s*\[?\s*$", x.value)) and not re.search(r"(?i)where[^;]*=\s*'?$", x.value)
        return False

    @staticmethod
    def fixed_host(node, a):
        """https://host/ is fixed, and only what comes after it is from outside."""
        x = a.own[1] if isinstance(a.own, tuple) and a.own[0] == "concat" else node
        first = (loose(x, every=True) or [x])[0]
        return first.k == "Lit" and isinstance(first.value, str) and bool(re.match(r"(?i)\w+://[^/{]+/|/[^/\\]|~/", first.value)) or first.k != "Lit" and getattr(first, "v", None) is not None and not first.v.taint and x.k in ("Binary", "Interp")

    @staticmethod
    def checked(src):
        return bool(re.search(r"\.Binder\s*=|Binder\s*=\s*new", src))

    # properties
    def on_put(self, eng, node, d):
        checks_plant.flow_put(self, eng, node, d)
        if d.get("project"):
            return
        short, v, k, rows = d["short"].rsplit(".", 1)[-1], eng.deep(d["value"], d["env"]), None, None
        k = short
        for _ in range(6):
            rows = SETS.get(f"{k}.{d['name']}")
            if rows or k not in csapi.LIKE:
                break
            k = csapi.LIKE[k]
        right = d.get("right")
        names = [dotted(right) or ""]
        if d["name"] == "Item" and re.search(r"(?i)header", show(getattr(node, "left", None))) and one(v, frozenset(["crlf", "url", "num", "checked"])) and hard(v):
            self.hit(eng, "INJ-02", node, show(node), names, v)
        for rule, tags in rows or ():
            if one(v, tags):
                if rule == "SQL-01" and self.only_name(v):
                    rule = "SQL-04"
                if rule == "CMD-02":
                    f = d["env"].heap.get((d["recv"].obj, ".FileName")) if d["recv"].obj else None
                    if f is not None and isinstance(f.const, str) and SHELL.search(f.const) or SHELL.search(self.file_name(eng)):
                        rule = "CMD-01"
                if rule in ("CMD-02", "CMD-04", "INJ-04") and all(re.match(r"(setting|registry)", x) for x in v.taint):
                    continue
                if rule == "WEB-01" and ("System.Windows.Forms" in eng.u.source or all(re.match(r"(setting|registry|command line)", x) for x in v.taint) or not re.search(r"System\.Web\b", eng.u.source)):
                    continue
                self.hit(eng, rule, node, show(node), names, v)
            elif rule == "SQL-01" and right is not None and self.joined(right, v):
                self.hit(eng, "SQL-03", node, show(node), names)
        if d["name"] in ("Password", "Pwd") and right is not None and not d.get("project"):
            self.secret(eng, node, v, right, f"{short}.{d['name']}")
        if d["name"] == "Capacity":
            self.size(eng, node, v)

    @staticmethod
    def file_name(eng):
        m = re.search(r"FileName\s*=\s*@?\"([^\"]*)\"", body_text(eng.m) if eng.m else "")
        return m[1] if m else ""

    # numbers
    def on_binary(self, eng, e, d):
        a, b, op = d["left"], d["right"], e.op
        if op in ("/", "%"):
            if b.const is not NO and not isinstance(b.const, (str, bool)) and b.const == 0 and b.const is not None:
                self.hit(eng, "NUM-05", e, show(e) + ": the divisor is 0 here", [dotted(e.right) or ""])
            elif b.taint and not b.nz and b.t is not None and b.t.name in NUMBERS and "checked" not in b.clean:
                self.hit(eng, "NUM-05", e, show(e), [dotted(e.right) or ""], b)
            return
        if op in ("<", "<=", ">", ">=") and eng.own:
            for v, w, o in ((a, b, op), (b, a, {"<": ">", "<=": ">=", ">": "<", ">=": "<="}[op])):
                if v.const is NO and v.t is not None and v.t.name in RANGE and not v.t.dims and not v.t.opt and v.t.name != "char" and isinstance(w.const, int) and not isinstance(w.const, bool):
                    lo, hi = RANGE[v.t.name]
                    k = w.const
                    fixed = True if o == "<" and k > hi or o == "<=" and k >= hi or o == ">" and k < lo or o == ">=" and k <= lo else False if o == "<" and k <= lo or o == "<=" and k < lo or o == ">" and k >= hi or o == ">=" and k > hi else None
                    if fixed is not None and v.t.name in ("byte", "sbyte", "short", "ushort", "uint", "ulong", "int", "long"):
                        self.hit(eng, "QLT-09", e, f"{show(e)} is always {str(fixed).lower()} for {v.t.name}", [dotted(e.left) or ""])
                    return
            return
        if op not in ("+", "-", "*") or "string" in (a.short, b.short) or isinstance(a.const, str) and a.short != "char" or isinstance(b.const, str) and b.short != "char" or eng.safe or self.in_checked(e):
            return
        t = {x.short for x in (a, b)}
        if not t <= INTS or not t:
            return
        size = "long" if t & {"long", "nint"} else "ulong" if "ulong" in t else "uint" if t <= {"uint", "ushort", "byte", "char"} and "uint" in t else "long" if "uint" in t and not (a.const is not NO or b.const is not NO) else "uint" if "uint" in t else "int"
        lo_, hi_ = RANGE[size]
        consts = [x.const for x in (a, b)]
        if all(isinstance(x, int) and not isinstance(x, bool) for x in consts):
            r = {"+": consts[0] + consts[1], "-": consts[0] - consts[1], "*": consts[0] * consts[1]}[op]
            if not lo_ <= r <= hi_ and not (e.left.k == "Lit" and e.right.k == "Lit"):
                self.hit(eng, "NUM-01" if r > 0 else "NUM-02", e, f"{show(e)}: the result {r} does not fit into {size}", [dotted(e.left) or "", dotted(e.right) or ""])
            return
        for v, other, side in ((a, b, "l"), (b, a, "r")):
            if not v.taint or v.t is None or v.t.name not in INTS or "checked" in v.clean or v.own in ("length", "count", "Count", "Length"):
                continue
            small = v.t.name in ("byte", "sbyte", "short", "ushort", "char") and size in ("int", "long", "uint")
            if op == "*":
                if other.const in (0, 1) or small and isinstance(other.const, int) and abs(other.const) < 32768 or small and other.short in ("byte", "sbyte", "short", "char"):
                    continue
                if v.hi and not v.lo and v.t.name not in UNSIGNED and isinstance(other.const, int):
                    self.hit(eng, "NUM-02", e, show(e), [dotted(e.left) or ""], v)
                elif not v.hi:
                    self.hit(eng, "NUM-01", e, show(e), [dotted(e.left) or ""], v)
                return
            if small:
                if op == "-" and size in ("uint", "ulong") and side == "l" and not v.lo:
                    self.hit(eng, "NUM-02", e, show(e), [dotted(e.left) or ""], v)
                continue
            neg = isinstance(other.const, int) and other.const < 0
            if op == "+" and (not v.hi if not neg else not v.lo):
                self.hit(eng, "NUM-01" if not neg else "NUM-02", e, show(e), [dotted(e.left) or ""], v)
                return
            if op == "-" and side == "l" and not v.lo and not neg:
                self.hit(eng, "NUM-02", e, show(e), [dotted(e.left) or ""], v)
                return

    @staticmethod
    def in_checked(e):
        """Inside of a checked block, where C# throws by itself?"""
        x = getattr(e, "up", None)
        while x is not None:
            if getattr(x, "mode", None) in ("checked", "unchecked") and x.k in ("Checked", "Block"):
                return x.mode == "checked"
            x = getattr(x, "up", None)
        return False

    def on_step(self, eng, e, d):
        v = d["value"]
        if v.t is None or v.t.name not in INTS or v.t.name == "char" or eng.safe or self.in_checked(e):
            return
        up = e.op == "++"
        lo, hi = RANGE[v.t.name]
        if isinstance(v.const, int) and not isinstance(v.const, bool):
            if up and v.const == hi or not up and v.const == lo:
                self.hit(eng, "NUM-01" if up else "NUM-02", e, f"{show(e)}: the value is at the end of its range", [dotted(e.e) or ""])
        elif v.taint and "checked" not in v.clean and (up and not v.hi or not up and not v.lo):
            self.hit(eng, "NUM-01" if up else "NUM-02", e, show(e), [dotted(e.e) or ""], v)

    def on_cast(self, eng, e, d):
        v, t = d["value"], e.type
        if t.dims or v.t is None or v.t.dims:
            return
        c = eng.p.look(t.name, eng.u)
        if c is not None and c.kind == "enum" and v.t.name in INTS and v.taint - QUIET and not v.clean & {"checked"} and v.const is NO:
            src = body_text(eng.m) if eng.m else ""
            if not re.search(r"Enum\.(IsDefined|TryParse)|switch\s*\(", src):
                self.hit(eng, "CLS-08", e, show(e), [dotted(e.e) or ""], v)
            return
        if t.name == "float" and v.t.name == "double" and v.taint - QUIET and not (v.hi and v.lo) and "checked" not in v.clean:
            self.hit(eng, "NUM-04", e, f"{show(e)}: a large value becomes infinite", [dotted(e.e) or ""], v)
            return
        if t.name not in INTS or v.t.name not in NUMBERS or eng.safe or self.in_checked(e):
            return
        lo, hi = RANGE[t.name]
        if v.t.name in INTS and RANGE[v.t.name][0] >= lo and RANGE[v.t.name][1] <= hi:
            return
        if isinstance(v.const, (int, float)) and not isinstance(v.const, bool):
            if e.e.k == "Lit" and isinstance(v.const, int) and 0 <= v.const <= 2 * hi + 1:
                return                               # (sbyte) 0xFF and the like: the bits are meant
            if v.const != v.const or not lo <= v.const <= hi:
                rule = ("NUM-01" if v.const > 0 else "NUM-02") if e.e.k == "Binary" and e.e.op in "+-*" else "NUM-04"
                self.hit(eng, rule, e, f"{show(e)}: {v.const} does not fit into {t.name}", [dotted(e.e) or ""])
        elif isinstance(v.own, tuple) and v.own[0] == "wide" and hi < 2**31 - 1:
            if v.own[1]:
                self.hit(eng, v.own[1], e, f"{show(e)}: the result does not fit into {t.name} again", [dotted(e.e) or ""], v)
        elif v.taint and not (v.hi and v.lo) and "checked" not in v.clean and v.own not in ("count", "length"):
            if v.own in ("Sqrt",) or e.e.k == "Binary" and (e.e.op in (">>", ">>>", "&", "^", "|") or v.t.name == "int" and e.e.op in "+-*"):
                return
            if v.t.name in ("double", "float", "decimal") or RANGE[v.t.name][1] > hi:
                self.hit(eng, "NUM-04", e, show(e), [dotted(e.e) or ""], v)
            elif t.name in UNSIGNED or v.t.name in UNSIGNED:
                self.hit(eng, "NUM-16", e, show(e), [dotted(e.e) or ""], v)

    # sizes and places
    def size(self, eng, e, v):
        if v.taint - {"secret"} and not v.hi and not v.clean & {"checked"} and v.t is not None and v.t.name in NUMBERS and v.t.name not in ("byte", "sbyte", "ushort", "short"):
            self.hit(eng, "UNS-03" if e.k == "StackAlloc" else "COL-08", e, show(e), (), v)
        elif isinstance(v.const, int) and not isinstance(v.const, bool) and v.const > (1_000_000 if e.k == "StackAlloc" else 500_000_000):
            self.hit(eng, "UNS-03" if e.k == "StackAlloc" else "COL-08", e, f"{show(e)}: {v.const} elements")

    def on_size(self, eng, e, d):
        for v in d["sizes"]:
            self.size(eng, e, v)

    def on_index(self, eng, e, d):
        a, i = d["array"], d["index"]
        if a.t is not None and csapi.LIKE.get(a.t.short, a.t.short) == "Dictionary" and not a.t.dims:
            return
        n = d["env"].heap.get((a.obj, "len")) if a.obj else None
        if a.taint and a.short == "string" and i.const is not NO and hard(a) and not self.length_known(eng, e):
            self.hit(eng, "TXT-11", e, show(e), [dotted(e.a) or ""], a)
            return
        if isinstance(i.const, int) and not isinstance(i.const, bool):
            if e.i.k != "Lit" and getattr(e.a, "field", None) is not None:
                return                                       # the array of a field may have been replaced
            if i.const < 0 and (a.t is None or a.t.dims or a.short in ("string", "List")) or n is not None and isinstance(n.const, int) and i.const >= n.const:
                self.hit(eng, "COL-01", e, f"{show(e)}: the index is {i.const}" + (f" and the array has {n.const}" if n is not None and n.const is not NO else ""), [dotted(e.i) or ""])
            elif a.short == "byte[]" and hard(a) and i.const >= 0 and not self.length_known(eng, e):
                self.hit(eng, "PAR-01", e, show(e), [dotted(e.a) or ""], a, once=(eng.m.scope if eng.m else "", dotted(e.a)))
        elif i.taint and isinstance(i.own, tuple) and i.own[0] == "upto" and n is not None and isinstance(n.const, int) and not isinstance(n.const, bool) and i.own[1] > n.const > 0:
            self.hit(eng, "COL-01", e, f"{show(e)}: the index goes up to {i.own[1] - 1} and the array has {n.const}", [dotted(e.i) or ""], i)
        elif i.taint and i.t is not None and i.t.name in INTS and not ((i.lo or i.t.name in UNSIGNED) and i.hi) and "checked" not in i.clean and i.own not in ("count", "length", "Length", "Count") and not (i.t.name == "byte" and n is not None and isinstance(n.const, int) and n.const >= 256):
            self.hit(eng, "COL-01", e, show(e) + (": no lower limit" if i.hi else ": no upper limit" if i.lo or i.t.name in UNSIGNED else ""), [dotted(e.i) or ""], i)

    def on_loop(self, eng, s, d):
        c = getattr(s, "cond", None)
        if c is None:
            return
        for n in c.walk(into_classes=False):
            if n.k == "Binary" and n.op in ("<", "<=", ">", ">=", "!="):
                for x in (n.left, n.right):
                    v = eng.quiet(x, d["env"])
                    if x.k in ("Name", "Field") and v.taint and is_num(v) and not v.hi and "checked" not in v.clean and v.own not in ("Length", "length", "Count", "count") and v.t is not None and v.t.name in NUMBERS - {"byte", "sbyte"} and v.taint - QUIET and not all(re.match(r"(setting|registry|command)", k) for k in v.taint) \
                            and not any(k.k == "Unary" and k.op in ("++", "--") and dotted(k.e) == dotted(x) for k in s.walk(into_classes=False)):
                        self.hit(eng, "PAR-05", s, show(c), [dotted(x) or ""], v)
                        return

    # null
    def on_deref(self, eng, node, d):
        v, x = d["value"], d["target"]
        if x is None or x.k in ("This", "Super") or broken_off(x) and not getattr(x, "paren", False):
            return
        goes = getattr(x, "goes", None) if x.k == "Call" else None
        if goes is not None and goes.ret is not None and goes.ret.short in ("Task", "ValueTask"):
            return                                           # the task itself is there; its result comes after await
        if v.null == "yes":
            if v.t is not None and v.t.name in NUMBERS | {"bool", "DateTime"} and node.k == "Call":
                return
            if node.k == "Call" and v.t is not None and eng.p.look(v.t.name, eng.u) is None and v.t.name not in ("string", "object") and csapi.LIKE.get(v.t.short) is None and v.own == "param" or node.k == "Field" and node.name.startswith(("Is", "Has")) and v.t is not None and eng.p.look(v.t.name, eng.u) is None:
                return                                       # maybe a struct, or an extension function that takes null
            self.hit(eng, "NUL-01", node, f"{show(x)} is null here", [dotted(x) or ""])
        elif v.null == "as":
            self.hit(eng, "NUL-06", node, f"{show(x)} is null when the type is another one", [dotted(x) or ""])
        elif v.null == "maybe":
            y = x
            while y.k == "Await":
                y = y.e
            name = show(y)
            if any(getattr(n, "maybe", False) for n in y.walk() if n.k in ("Call", "Field", "Index")):
                self.hit(eng, "NUL-10", node, f"{name} can be null", ())
            elif y.k == "Call" and y.name.endswith(("OrDefault", "OrDefaultAsync")) or y.k == "Call" and y.name in ("Find", "FindAsync"):
                self.hit(eng, "NUL-08", node, f"{name} can be null", ())
            elif y.k in ("Call", "Index") or y.k == "Field" and getattr(y, "field", None) is None:
                self.hit(eng, "NUL-02", node, f"{name} can be null", (), once=("call", eng.c.full if eng.c else "", name))
            elif v.why and (v.taint or x.k == "Name"):
                rule = "NUL-08" if self.made_by(eng, x, ("OrDefault", "OrDefaultAsync", "Find", "FindAsync")) else "NUL-02"
                self.hit(eng, rule, node, f"{name} can be null, set at line {v.why}", [dotted(x) or ""])

    @staticmethod
    def made_by(eng, x, names):
        m = re.search(rf"\b{re.escape(dotted(x) or '?')}\s*=\s*[^;]*?\.(\w+)(<[^<>]*>)?\([^;]*;", body_text(eng.m) if eng.m else "")
        return bool(m and re.search(rf"\.\w*({'|'.join(names)})\(", m[0]))

    def on_get(self, eng, node, d):
        v = d["recv"]
        if node.name == "Value" and v.t is not None and (v.t.opt and v.t.name in NUMBERS | {"bool", "DateTime", "Guid", "TimeSpan", "char", "DateTimeOffset"} or v.t.short == "Nullable") and v.null != "no" and not getattr(node, "maybe", False):
            src = body_text(eng.m) if eng.m else ""
            name = dotted(node.target)
            if v.null in ("yes", "maybe") or name and v.own in ("param", "field") and not re.search(rf"\b{re.escape(name)}\s*(\.HasValue|!=\s*null|==\s*null|is\b)|IsValid", src):
                self.hit(eng, "NUL-07", node, show(node), [name or ""], once=("value", eng.c.full if eng.c else ""))
        checks_plant.flow_get(self, eng, node, d)

    def on_store(self, eng, node, d):
        v, t = d["value"], d["type"]
        if t is None or t.dims:
            return
        if t.name in ("long", "double", "decimal") and node.k == "Local" or t.name in ("long", "double", "decimal") and node.k == "Assign" and node.op == "=":
            x = d["var"].init if d["var"] is not None else node.right
            while x is not None and getattr(x, "paren", False) and x.k == "Checked":
                x = x.e
            if x is not None and x.k == "Binary" and not self.in_checked(x) and not eng.safe:
                have = eng.quiet(x, d["env"])
                l, r = eng.quiet(x.left, d["env"]), eng.quiet(x.right, d["env"])
                if have.t is not None and have.t.name == "int" and l.short in INTS and r.short in INTS:
                    if x.op == "/" and t.name != "long" and have.const is NO and not (isinstance(l.const, int) and isinstance(r.const, int)):
                        self.hit(eng, "NUM-06", node, show(x), [d["name"]])
                    elif x.op == "/" and t.name != "long" and isinstance(l.const, int) and isinstance(r.const, int) and r.const and l.const % r.const:
                        self.hit(eng, "NUM-06", node, show(x), [d["name"]])
                    elif x.op == "*" and have.const is NO and not (have.lo and have.hi) and not l.taint and not r.taint and l.const not in (0, 1) and r.const not in (0, 1) and l.short in ("int", "uint") and r.short in ("int", "uint") and not (isinstance(l.const, int) and abs(l.const) < 100 or isinstance(r.const, int) and abs(r.const) < 100):
                        self.hit(eng, "NUM-03", node, show(x), [d["name"]])
        if t.name == "float" and v.t is not None and v.t.name == "float" and node.k == "Local" and d["var"] is not None and d["var"].init is not None:
            have = eng.quiet(d["var"].init, d["env"])
            if have.t is not None and have.t.name in ("int", "long", "uint", "ulong") and have.const is NO and not have.hi and d["var"].init.k in ("Name", "Field", "Call"):
                self.hit(eng, "NUM-12", node, f"{d['name']} = {show(d['var'].init)}", [d["name"]])

    def on_interp(self, eng, e, d):
        pass


def joinable(x):
    v = getattr(x, "v", None)
    return x.k != "Lit" and (v is None or v.const is NO and not is_num(v) and v.short not in ("Guid", "DateTime", "bool"))


def loose(e, every=False):
    """The parts that were joined into a text."""
    if e.k == "Binary" and e.op == "+":
        return loose(e.left, every) + loose(e.right, every)
    if e.k == "Interp":
        return [p for p in e.parts if every or p.k != "Lit"]
    return [e] if every or e.k != "Lit" else []


__all__ = ["FlowChecks", "in_catch"]
