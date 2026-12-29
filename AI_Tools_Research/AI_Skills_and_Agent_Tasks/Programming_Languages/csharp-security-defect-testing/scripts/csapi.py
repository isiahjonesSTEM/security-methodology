"""What the scanner knows about the libraries: what a method gives back, where outside data enters, and what makes it harmless."""


def table(text, many=False):
    """Rows of 'result: Class.Method Class.Method' as {Class.Method: result}."""
    out = {}
    for row in text.strip().split("\n"):
        key, _, names = row.partition(": ")
        for n in names.split():
            if many:
                out.setdefault(n, set()).add(key.strip())
            else:
                out[n] = key.strip()
    return out


# class.method or class.property -> type of the result
RETURNS = table("""
string: string.Trim string.TrimStart string.TrimEnd string.ToLower string.ToUpper string.ToLowerInvariant string.ToUpperInvariant string.Substring string.Replace string.Insert string.Remove string.PadLeft string.PadRight string.Concat string.Join string.Format string.Normalize string.Copy string.Intern string.Create object.ToString StringBuilder.ToString Encoding.GetString Convert.ToString Convert.ToBase64String Convert.ToHexString BitConverter.ToString StreamReader.ReadLine StreamReader.ReadToEnd TextReader.ReadLine TextReader.ReadToEnd Console.ReadLine File.ReadAllText Path.Combine Path.Join Path.GetFullPath Path.GetFileName Path.GetFileNameWithoutExtension Path.GetExtension Path.GetDirectoryName Path.GetTempPath Path.GetTempFileName Path.GetRandomFileName Path.ChangeExtension Environment.GetEnvironmentVariable Environment.ExpandEnvironmentVariables Environment.MachineName Environment.UserName Environment.CurrentDirectory Environment.CommandLine Environment.NewLine HttpUtility.HtmlEncode HttpUtility.UrlEncode HttpUtility.UrlDecode HttpUtility.HtmlDecode HttpUtility.JavaScriptStringEncode WebUtility.HtmlEncode WebUtility.UrlEncode WebUtility.HtmlDecode WebUtility.UrlDecode HtmlEncoder.Encode UrlEncoder.Encode JavaScriptEncoder.Encode Uri.EscapeDataString Uri.UnescapeDataString Uri.ToString Uri.Host Uri.LocalPath Uri.AbsolutePath Uri.AbsoluteUri Uri.Query Regex.Replace Regex.Escape Match.Value Group.Value Capture.Value BinaryReader.ReadString SqlDataReader.GetString DbDataReader.GetString IDataReader.GetString IDataRecord.GetString DataReader.GetString WebClient.DownloadString HttpClient.GetStringAsync HttpContent.ReadAsStringAsync SerialPort.ReadLine SerialPort.ReadExisting SerialPort.ReadTo HttpCookie.Value HttpCookie.Name Exception.Message Exception.StackTrace Type.FullName Type.Name Assembly.FullName Assembly.Location ZipArchiveEntry.FullName ZipArchiveEntry.Name FileInfo.FullName FileInfo.Name DirectoryInfo.FullName HttpPostedFile.FileName HttpPostedFileBase.FileName IFormFile.FileName JsonSerializer.Serialize JsonConvert.SerializeObject JsonElement.GetString Guid.ToString XmlNode.InnerText XmlNode.InnerXml XmlNode.OuterXml XmlReader.ReadElementContentAsString XmlReader.Value XElement.Value XAttribute.Value CryptoConfig.MapNameToOID TextBox.Text Label.Text ProtectedData.x NetworkCredential.Password NetworkCredential.UserName HttpRequest.UserAgent HttpRequest.RawUrl HttpRequest.UrlReferrer HttpRequest.ContentType HttpRequest.Path HttpRequest.PathInfo HttpRequest.PhysicalPath HttpRequest.UserHostName HttpRequest.UserHostAddress QueryString.Value ConfigurationManager.x Dns.GetHostName Process.StandardOutput.x DirectoryEntry.Path Marshal.PtrToStringAnsi Marshal.PtrToStringUni Marshal.PtrToStringAuto Marshal.PtrToStringBSTR ResourceManager.GetString
string[]: string.Split File.ReadAllLines Directory.GetFiles Directory.GetDirectories Directory.GetFileSystemEntries Regex.Split Environment.GetCommandLineArgs Enum.GetNames SerialPort.GetPortNames NameValueCollection.GetValues
int: string.Length string.IndexOf string.LastIndexOf string.IndexOfAny string.Compare string.CompareOrdinal string.CompareTo object.GetHashCode int.Parse int.CompareTo Convert.ToInt32 Array.Length Array.IndexOf Array.GetLength List.Count List.IndexOf List.FindIndex ICollection.Count Dictionary.Count Enumerable.Count Random.Next RandomNumberGenerator.GetInt32 Stream.Read Stream.ReadByte NetworkStream.Read Socket.Receive Socket.ReceiveFrom Socket.Send SerialPort.Read SerialPort.ReadByte SerialPort.BytesToRead StreamReader.Read BinaryReader.ReadInt32 BinaryReader.Read BinaryReader.Read7BitEncodedInt BitConverter.ToInt32 BinaryPrimitives.ReadInt32BigEndian BinaryPrimitives.ReadInt32LittleEndian SqlCommand.ExecuteNonQuery DbCommand.ExecuteNonQuery IDbCommand.ExecuteNonQuery SqlDataReader.GetInt32 DbDataReader.GetInt32 IDataReader.GetInt32 Math.Abs Math.Sign Math.DivRem TimeSpan.Hours TimeSpan.Minutes TimeSpan.Seconds TimeSpan.Days DateTime.Hour DateTime.Minute DateTime.Day DateTime.Month DateTime.Year Process.Id Process.ExitCode Environment.TickCount Environment.ProcessorCount Interlocked.Increment Interlocked.Decrement Interlocked.Exchange Interlocked.CompareExchange StringBuilder.Length StringBuilder.Capacity Encoding.GetByteCount Encoding.GetBytes0 Marshal.GetLastWin32Error Marshal.SizeOf Marshal.ReadInt32 IPAddress.HostToNetworkOrder IPAddress.NetworkToHostOrder JsonElement.GetInt32 JsonElement.GetArrayLength char.GetNumericValue0 Nullable.Value0 WaitHandle.WaitAny HttpRequest.ContentLength HttpRequest.TotalBytes HttpStatusCode.x Span.Length Memory.Length Thread.ManagedThreadId
long: long.Parse Convert.ToInt64 Stream.Length Stream.Position Stream.Seek FileInfo.Length FileStream.Length FileStream.Position BinaryReader.ReadInt64 BitConverter.ToInt64 DateTime.Ticks TimeSpan.Ticks Stopwatch.ElapsedMilliseconds Stopwatch.ElapsedTicks Stopwatch.GetTimestamp Environment.TickCount64 GC.GetTotalMemory Process.WorkingSet64 ZipArchiveEntry.Length ZipArchiveEntry.CompressedLength DateTimeOffset.ToUnixTimeSeconds DateTimeOffset.ToUnixTimeMilliseconds Interlocked.Read SqlDataReader.GetInt64 DbDataReader.GetInt64 IDataReader.GetInt64 JsonElement.GetInt64 Array.LongLength Math.BigMul HttpContent.ContentLength DateTime.ToFileTime DateTime.ToBinary Random.NextInt64
short: short.Parse Convert.ToInt16 BinaryReader.ReadInt16 BitConverter.ToInt16 SqlDataReader.GetInt16 DbDataReader.GetInt16 IDataReader.GetInt16 BinaryPrimitives.ReadInt16BigEndian BinaryPrimitives.ReadInt16LittleEndian
ushort: ushort.Parse Convert.ToUInt16 BinaryReader.ReadUInt16 BitConverter.ToUInt16 BinaryPrimitives.ReadUInt16BigEndian BinaryPrimitives.ReadUInt16LittleEndian
uint: uint.Parse Convert.ToUInt32 BinaryReader.ReadUInt32 BitConverter.ToUInt32 BinaryPrimitives.ReadUInt32BigEndian BinaryPrimitives.ReadUInt32LittleEndian
ulong: ulong.Parse Convert.ToUInt64 BinaryReader.ReadUInt64 BitConverter.ToUInt64
byte: byte.Parse Convert.ToByte BinaryReader.ReadByte SqlDataReader.GetByte DbDataReader.GetByte IDataReader.GetByte Buffer.GetByte Marshal.ReadByte
sbyte: sbyte.Parse Convert.ToSByte BinaryReader.ReadSByte
double: double.Parse Convert.ToDouble Math.Sqrt Math.Pow Math.Sin Math.Cos Math.Exp Math.Log Math.Log10 Math.Floor Math.Ceiling Math.Round Math.Truncate Random.NextDouble BinaryReader.ReadDouble BitConverter.ToDouble SqlDataReader.GetDouble DbDataReader.GetDouble IDataReader.GetDouble TimeSpan.TotalSeconds TimeSpan.TotalMilliseconds TimeSpan.TotalMinutes TimeSpan.TotalHours TimeSpan.TotalDays JsonElement.GetDouble DateTime.ToOADate
float: float.Parse Convert.ToSingle BinaryReader.ReadSingle BitConverter.ToSingle SqlDataReader.GetFloat DbDataReader.GetFloat IDataReader.GetFloat
decimal: decimal.Parse Convert.ToDecimal BinaryReader.ReadDecimal SqlDataReader.GetDecimal DbDataReader.GetDecimal IDataReader.GetDecimal decimal.Round decimal.Truncate decimal.Divide
char: char.Parse Convert.ToChar BinaryReader.ReadChar char.ToUpper char.ToLower char.ToUpperInvariant char.ToLowerInvariant
byte[]: Encoding.GetBytes Convert.FromBase64String Convert.FromHexString BitConverter.GetBytes File.ReadAllBytes MemoryStream.ToArray MemoryStream.GetBuffer BinaryReader.ReadBytes HashAlgorithm.ComputeHash HashAlgorithm.HashData ICryptoTransform.TransformFinalBlock Rfc2898DeriveBytes.GetBytes PasswordDeriveBytes.GetBytes RSA.Encrypt RSA.Decrypt RSA.SignData ProtectedData.Protect ProtectedData.Unprotect UdpClient.Receive WebClient.DownloadData HttpClient.GetByteArrayAsync HttpContent.ReadAsByteArrayAsync RandomNumberGenerator.GetBytes SymmetricAlgorithm.Key SymmetricAlgorithm.IV Guid.ToByteArray IPAddress.GetAddressBytes HttpRequest.BinaryRead X509Certificate2.RawData X509Certificate.GetRawCertData
char[]: string.ToCharArray BinaryReader.ReadChars
bool: string.Equals string.Contains string.StartsWith string.EndsWith string.IsNullOrEmpty string.IsNullOrWhiteSpace object.Equals object.ReferenceEquals bool.Parse Convert.ToBoolean File.Exists Directory.Exists Path.IsPathRooted Path.HasExtension Regex.IsMatch Match.Success Group.Success List.Contains List.Remove List.Exists List.Any HashSet.Add HashSet.Contains Dictionary.ContainsKey Dictionary.ContainsValue Dictionary.TryGetValue Dictionary.TryAdd Dictionary.Remove Enumerable.Any Enumerable.All Enumerable.Contains Enumerable.SequenceEqual IEnumerator.MoveNext SqlDataReader.Read DbDataReader.Read IDataReader.Read SqlDataReader.HasRows SqlDataReader.IsDBNull DbDataReader.IsDBNull IDataReader.IsDBNull char.IsDigit char.IsLetter char.IsLetterOrDigit char.IsWhiteSpace char.IsUpper char.IsLower int.TryParse long.TryParse double.TryParse decimal.TryParse float.TryParse byte.TryParse short.TryParse ushort.TryParse uint.TryParse ulong.TryParse bool.TryParse DateTime.TryParse DateTime.TryParseExact Guid.TryParse Enum.TryParse Enum.IsDefined Uri.TryCreate Uri.IsWellFormedUriString IPAddress.TryParse Thread.Join WaitHandle.WaitOne Monitor.TryEnter Task.IsCompleted Task.IsFaulted Task.Wait0 Nullable.HasValue double.IsNaN double.IsInfinity double.IsFinite float.IsNaN float.IsInfinity float.IsFinite Socket.Connected Socket.Poll TcpClient.Connected SerialPort.IsOpen StreamReader.EndOfStream IPrincipal.IsInRole ClaimsPrincipal.IsInRole IIdentity.IsAuthenticated CryptographicOperations.FixedTimeEquals RSA.VerifyData Membership.ValidateUser UrlHelper.IsLocalUrl IUrlHelper.IsLocalUrl BitConverter.IsLittleEndian HttpRequest.IsAuthenticated HttpRequest.IsSecureConnection HttpRequest.IsHttps HttpRequest.HasFormContentType Process.HasExited Process.WaitForExit Process.Start0
object: SqlCommand.ExecuteScalar DbCommand.ExecuteScalar IDbCommand.ExecuteScalar Activator.CreateInstance SqlDataReader.GetValue DbDataReader.GetValue IDataReader.GetValue SqlDataReader.Item DbDataReader.Item IDataReader.Item IDataRecord.Item DataRow.Item RegistryKey.GetValue Registry.GetValue BinaryFormatter.Deserialize IFormatter.Deserialize SoapFormatter.Deserialize XmlSerializer.Deserialize LosFormatter.Deserialize ObjectStateFormatter.Deserialize NetDataContractSerializer.Deserialize NetDataContractSerializer.ReadObject DataContractSerializer.ReadObject DataContractJsonSerializer.ReadObject MethodInfo.Invoke MethodBase.Invoke PropertyInfo.GetValue FieldInfo.GetValue Convert.ChangeType Enum.Parse Hashtable.Item ArrayList.Item Session.Item HttpSessionState.Item HttpSessionStateBase.Item Cache.Item Marshal.PtrToStructure
DateTime: DateTime.Now DateTime.UtcNow DateTime.Today DateTime.Parse DateTime.ParseExact DateTime.AddDays DateTime.AddHours DateTime.AddMinutes DateTime.AddSeconds DateTime.AddMilliseconds DateTime.AddMonths DateTime.AddYears DateTime.ToLocalTime DateTime.ToUniversalTime DateTime.Date DateTime.SpecifyKind File.GetLastWriteTime File.GetLastWriteTimeUtc File.GetCreationTime SqlDataReader.GetDateTime DbDataReader.GetDateTime IDataReader.GetDateTime Convert.ToDateTime DateTimeOffset.DateTime DateTimeOffset.UtcDateTime DateTimeOffset.LocalDateTime DateTime.FromBinary DateTime.FromFileTime DateTime.FromOADate
TimeSpan: TimeSpan.FromSeconds TimeSpan.FromMilliseconds TimeSpan.FromMinutes TimeSpan.FromHours TimeSpan.FromDays TimeSpan.Parse TimeSpan.Zero TimeSpan.Subtract TimeSpan.Add DateTime.Subtract DateTime.TimeOfDay Stopwatch.Elapsed
DateTimeOffset: DateTimeOffset.Now DateTimeOffset.UtcNow DateTimeOffset.Parse DateTimeOffset.FromUnixTimeSeconds DateTimeOffset.FromUnixTimeMilliseconds
StringBuilder: StringBuilder.Append StringBuilder.AppendLine StringBuilder.AppendFormat StringBuilder.Insert StringBuilder.Replace StringBuilder.Remove StringBuilder.Clear StringBuilder.AppendJoin
Stream: File.Open0 WebRequest.GetRequestStream WebResponse.GetResponseStream HttpWebResponse.GetResponseStream HttpClient.GetStreamAsync HttpContent.ReadAsStreamAsync Assembly.GetManifestResourceStream ZipArchiveEntry.Open HttpRequest.InputStream HttpRequest.Body HttpPostedFile.InputStream IFormFile.OpenReadStream HttpResponse.OutputStream HttpResponse.Body HttpListenerRequest.InputStream HttpListenerResponse.OutputStream WebClient.OpenRead
FileStream: File.Open File.OpenRead File.OpenWrite File.Create FileInfo.Open FileInfo.OpenRead FileInfo.OpenWrite FileInfo.Create
StreamReader: File.OpenText FileInfo.OpenText Process.StandardOutput Process.StandardError
StreamWriter: File.CreateText File.AppendText Process.StandardInput
NetworkStream: TcpClient.GetStream
TcpClient: TcpListener.AcceptTcpClient TcpListener.AcceptTcpClientAsync
Socket: Socket.Accept TcpListener.AcceptSocket TcpClient.Client
Process: Process.Start Process.GetCurrentProcess Process.GetProcessById
Type: Type.GetType object.GetType Assembly.GetType Type.BaseType
Assembly: Assembly.Load Assembly.LoadFrom Assembly.LoadFile Assembly.GetExecutingAssembly Assembly.GetCallingAssembly Assembly.GetEntryAssembly Assembly.UnsafeLoadFrom Assembly.LoadWithPartialName Type.Assembly AssemblyLoadContext.LoadFromAssemblyPath AssemblyLoadContext.LoadFromStream
MethodInfo: Type.GetMethod
SqlDataReader: SqlCommand.ExecuteReader DbCommand.ExecuteReader IDbCommand.ExecuteReader SqlCommand.ExecuteReaderAsync
SqlCommand: SqlConnection.CreateCommand IDbConnection.CreateCommand DbConnection.CreateCommand
Match: Regex.Match Match.NextMatch
Task: Task.Run Task.Delay Task.WhenAll Task.CompletedTask Task.FromCanceled Task.ContinueWith Task.FromException TaskFactory.StartNew
Task<string>: File.ReadAllTextAsync StreamReader.ReadToEndAsync StreamReader.ReadLineAsync
Task<byte[]>: File.ReadAllBytesAsync
Encoding: Encoding.UTF8 Encoding.ASCII Encoding.Unicode Encoding.Default Encoding.GetEncoding Encoding.UTF7 Encoding.BigEndianUnicode Encoding.Latin1
RegistryKey: RegistryKey.OpenSubKey RegistryKey.CreateSubKey Registry.LocalMachine Registry.CurrentUser Registry.ClassesRoot Registry.Users RegistryKey.OpenBaseKey
XmlDocument: XmlNode.OwnerDocument
XmlReader: XmlReader.Create
XDocument: XDocument.Load XDocument.Parse
XElement: XElement.Load XElement.Parse
Guid: Guid.NewGuid Guid.Parse
FileInfo[]: DirectoryInfo.GetFiles
DirectoryInfo: Directory.CreateDirectory Directory.GetParent DirectoryInfo.Parent
IPAddress: IPAddress.Parse IPAddress.Any IPAddress.Loopback
X509Store: X509Store.x
Aes: Aes.Create
SHA256: SHA256.Create
MD5: MD5.Create
SHA1: SHA1.Create
RSA: RSA.Create
DES: DES.Create
HashAlgorithm: HashAlgorithm.Create
SymmetricAlgorithm: SymmetricAlgorithm.Create
RandomNumberGenerator: RandomNumberGenerator.Create
HttpRequest: HttpContext.Request HttpContextBase.Request Page.Request Controller.Request ControllerBase.Request
HttpResponse: HttpContext.Response HttpContextBase.Response Page.Response Controller.Response ControllerBase.Response
HttpListenerContext: HttpListener.GetContext HttpListener.GetContextAsync
HttpListenerRequest: HttpListenerContext.Request
HttpListenerResponse: HttpListenerContext.Response
WebRequest: WebRequest.Create
HttpWebRequest: WebRequest.CreateHttp
WebResponse: WebRequest.GetResponse HttpWebRequest.GetResponse
HttpResponseMessage: HttpClient.GetAsync HttpClient.PostAsync HttpClient.SendAsync HttpClient.PutAsync HttpClient.DeleteAsync
HttpContent: HttpResponseMessage.Content HttpRequestMessage.Content
ZipArchive: ZipFile.OpenRead ZipFile.Open
List<ZipArchiveEntry>: ZipArchive.Entries
List<ProcessModule>: Process.Modules
JsonDocument: JsonDocument.Parse
NameValueCollection: HttpRequest.Form0 HttpRequest.QueryString0 HttpRequest.Headers0 HttpUtility.ParseQueryString
HttpCookie: HttpCookieCollection.Item HttpCookieCollection.Get
""")

LIKE = {}
for _up, _names in {
    "List": "IList IReadOnlyList ArrayList Collection ObservableCollection ImmutableList ImmutableArray LinkedList BindingList SynchronizedCollection BlockingCollection ConcurrentBag SortedSet HashSet ISet IReadOnlyCollection Queue Stack ConcurrentQueue ConcurrentStack StringCollection ReadOnlyCollection FrozenSet Array",
    "Dictionary": "IDictionary IReadOnlyDictionary ConcurrentDictionary SortedDictionary SortedList Hashtable ImmutableDictionary OrderedDictionary StringDictionary ListDictionary HybridDictionary FrozenDictionary ReadOnlyDictionary",
    "ICollection": "List Dictionary", "Enumerable": "ICollection IEnumerable IOrderedEnumerable IQueryable", "object": "Enumerable Stream string Exception DbConnection DbCommand DbDataReader HashAlgorithm",
    "Stream": "FileStream MemoryStream BufferedStream NetworkStream SslStream NegotiateStream CryptoStream GZipStream DeflateStream BrotliStream ZLibStream PipeStream UnmanagedMemoryStream",
    "PipeStream": "NamedPipeServerStream NamedPipeClientStream AnonymousPipeServerStream AnonymousPipeClientStream", "TextReader": "StreamReader StringReader", "TextWriter": "StreamWriter StringWriter HtmlTextWriter IndentedTextWriter",
    "DbConnection": "SqlConnection OleDbConnection OdbcConnection OracleConnection MySqlConnection NpgsqlConnection SqliteConnection SQLiteConnection SqlCeConnection FbConnection DB2Connection",
    "DbCommand": "SqlCommand OleDbCommand OdbcCommand OracleCommand MySqlCommand NpgsqlCommand SqliteCommand SQLiteCommand SqlCeCommand FbCommand DB2Command", "SqlCommand": "IDbCommand0",
    "DbDataReader": "SqlDataReader OleDbDataReader OdbcDataReader OracleDataReader MySqlDataReader NpgsqlDataReader SqliteDataReader SQLiteDataReader", "DbDataAdapter": "SqlDataAdapter OleDbDataAdapter OdbcDataAdapter OracleDataAdapter MySqlDataAdapter NpgsqlDataAdapter SQLiteDataAdapter",
    "HashAlgorithm": "MD5 SHA1 SHA256 SHA384 SHA512 MD5CryptoServiceProvider SHA1CryptoServiceProvider SHA1Managed SHA256Managed SHA512Managed SHA256CryptoServiceProvider HMAC HMACSHA256 HMACSHA1 HMACMD5 HMACSHA512 KeyedHashAlgorithm RIPEMD160 RIPEMD160Managed SHA256Cng SHA3_256",
    "SymmetricAlgorithm": "Aes AesManaged AesCryptoServiceProvider AesCng Rijndael RijndaelManaged DES DESCryptoServiceProvider TripleDES TripleDESCryptoServiceProvider RC2 RC2CryptoServiceProvider",
    "RSA": "RSACryptoServiceProvider RSACng RSAOpenSsl", "RandomNumberGenerator": "RNGCryptoServiceProvider", "HttpRequest": "HttpRequestBase HttpRequestWrapper", "HttpResponse": "HttpResponseBase HttpResponseWrapper", "HttpContext": "HttpContextBase HttpContextWrapper",
    "WebRequest": "HttpWebRequest FtpWebRequest", "WebResponse": "HttpWebResponse FtpWebResponse", "Session": "HttpSessionState HttpSessionStateBase ISession", "XmlNode": "XmlDocument XmlElement XmlAttribute XmlText", "XmlReader": "XmlTextReader XmlNodeReader XmlValidatingReader",
    "WaitHandle": "EventWaitHandle ManualResetEvent AutoResetEvent Mutex Semaphore", "Capture": "Group", "Group": "Match", "ClaimsPrincipal": "GenericPrincipal WindowsPrincipal", "IPrincipal": "ClaimsPrincipal", "ILogger": "Logger ILog Log0", "Encoding": "UTF8Encoding ASCIIEncoding UnicodeEncoding UTF7Encoding UTF32Encoding",
    "FileSystemInfo": "FileInfo DirectoryInfo", "BinaryFormatter": "SoapFormatter0", "MethodBase": "MethodInfo ConstructorInfo", "Exception": "SystemException ApplicationException IOException SqlException ArgumentException InvalidOperationException",
}.items():
    for _n in _names.split():
        LIKE[_n] = _up

# Where outside data enters: class.method or class.property -> kind
SOURCES = table("""
web request: HttpRequest.Item HttpRequest.QueryString HttpRequest.Form HttpRequest.Query HttpRequest.Params HttpRequest.Headers HttpRequest.Cookies HttpRequest.Files HttpRequest.InputStream HttpRequest.Body HttpRequest.Url HttpRequest.RawUrl HttpRequest.Path HttpRequest.PathInfo HttpRequest.UserAgent HttpRequest.UrlReferrer HttpRequest.ServerVariables HttpRequest.RouteValues HttpRequest.ReadFormAsync HttpRequest.ReadFromJsonAsync HttpRequest.BinaryRead HttpRequest.GetBufferlessInputStream HttpRequest.ContentLength HttpRequest.TotalBytes HttpRequest.ContentType HttpRequest.UserHostName HttpRequest.UserLanguages HttpRequest.Unvalidated HttpRequest.GetDisplayUrl HttpRequest.GetEncodedUrl HttpRequest.Host HttpPostedFile.FileName HttpPostedFileBase.FileName IFormFile.FileName IFormFile.ContentType IFormFile.OpenReadStream HttpPostedFile.InputStream FileUpload.FileName FileUpload.PostedFile HttpListenerRequest.QueryString HttpListenerRequest.Url HttpListenerRequest.InputStream HttpListenerRequest.Headers HttpListenerRequest.RawUrl HttpListenerRequest.Cookies HttpListenerRequest.UserAgent RouteData.Values HttpRequestMessage.RequestUri HttpRequestMessage.Content HttpContext.GetRouteValue TextBox.Text0 HiddenField.Value
network: NetworkStream.Read0 TcpClient.GetStream Socket.Receive0 UdpClient.Receive UdpClient.ReceiveAsync WebClient.DownloadString WebClient.DownloadData WebClient.OpenRead WebClient.UploadString WebClient.DownloadStringTaskAsync HttpClient.GetStringAsync HttpClient.GetByteArrayAsync HttpClient.GetStreamAsync HttpClient.GetFromJsonAsync HttpContent.ReadAsStringAsync HttpContent.ReadAsByteArrayAsync HttpContent.ReadAsStreamAsync HttpContent.ReadFromJsonAsync HttpContent.ReadAsAsync WebResponse.GetResponseStream PipeStream.Read0 MqttApplicationMessage.Payload MqttApplicationMessage.PayloadSegment MqttApplicationMessage.Topic MqttApplicationMessage.ConvertPayloadToString MqttMsgPublishEventArgs.Message MqttMsgPublishEventArgs.Topic ServiceBusReceivedMessage.Body BasicDeliverEventArgs.Body ConsumeResult.Message EventData.Body EventData.EventBody ClientWebSocket.ReceiveAsync0
serial line: SerialPort.ReadLine SerialPort.ReadExisting SerialPort.ReadByte SerialPort.ReadTo SerialPort.ReadChar
plant value: S7Client.DBRead0 Plc.Read Plc.ReadBytes Plc.ReadClass ModbusMaster.ReadHoldingRegisters ModbusMaster.ReadInputRegisters IModbusMaster.ReadHoldingRegisters IModbusMaster.ReadInputRegisters IModbusMaster.ReadCoils IModbusMaster.ReadInputs ModbusClient.ReadHoldingRegisters ModbusClient.ReadInputRegisters ModbusIpMaster.ReadHoldingRegisters ModbusIpMaster.ReadInputRegisters ModbusSerialMaster.ReadHoldingRegisters TcAdsClient.ReadAny TcAdsClient.ReadSymbol AdsClient.ReadAny AdsClient.ReadValue Session.ReadValue ISession.ReadValue Session.Read Tag.GetFloat32 Tag.GetInt32 Tag.GetInt16 DataValue.Value OpcClient.ReadNode
environment: Environment.GetEnvironmentVariable Environment.GetEnvironmentVariables Environment.ExpandEnvironmentVariables
command line: Environment.GetCommandLineArgs
setting: ConfigurationManager.AppSettings ConfigurationSettings.AppSettings WebConfigurationManager.AppSettings IConfiguration.Item IConfiguration.GetValue IConfigurationSection.Value IConfigurationRoot.Item
registry: RegistryKey.GetValue Registry.GetValue
file: File.ReadAllText File.ReadAllLines File.ReadAllBytes File.ReadLines File.ReadAllTextAsync File.ReadAllBytesAsync File.ReadAllLinesAsync File.OpenText File.OpenRead FileInfo.OpenText FileInfo.OpenRead
keyboard: Console.ReadLine Console.ReadKey Console.In
database: DbDataReader.GetString DbDataReader.GetInt32 DbDataReader.GetInt64 DbDataReader.GetInt16 DbDataReader.GetByte DbDataReader.GetDouble DbDataReader.GetFloat DbDataReader.GetDecimal DbDataReader.GetValue DbDataReader.GetFieldValue DbDataReader.Item IDataReader.GetString IDataReader.GetInt32 IDataReader.GetValue IDataReader.Item IDataRecord.Item IDataRecord.GetString DataRow.Item DbCommand.ExecuteScalar DbCommand.ExecuteScalarAsync IDbCommand.ExecuteScalar
archive: ZipArchiveEntry.FullName ZipArchiveEntry.Name ZipArchiveEntry.Length ZipEntry.Name ZipEntry.FileName ZipEntry.Size TarEntry.Name TarArchiveEntry.Name IArchiveEntry.Key IEntry.Key
operator input: TextBox.Text MaskedTextBox.Text RichTextBox.Text ComboBox.Text TextBoxBase.Text PasswordBox.Password0
clipboard: Clipboard.GetText Clipboard.GetData Clipboard.GetDataObject
random: Random.Next Random.NextInt64 Random.NextBytes0 RandomNumberGenerator.GetInt32
secret: NetworkCredential.Password PasswordBox.Password ProtectedData.Unprotect0
""")
QUIET = frozenset(["random", "secret"])                    # marks that do not mean "from outside"
HARD = ("web", "network", "message", "serial", "archive", "clipboard", "plant")   # from someone who may be hostile
NEW_SOURCES = {"FileStream": "file", "StreamReader": None, "XmlTextReader": None, "FileInfo": None}
WRAPS = {"StreamReader", "BinaryReader", "BufferedStream", "MemoryStream", "CryptoStream", "GZipStream", "DeflateStream", "BrotliStream", "ZLibStream", "SslStream", "StringReader", "XmlTextReader", "ZipArchive", "ZipInputStream", "JsonTextReader", "Uri", "UriBuilder", "FileInfo", "DirectoryInfo", "string", "List", "HashSet", "Queue", "Stack", "Guid", "DateTime", "TimeSpan",
         "IPEndPoint", "MailAddress", "HttpCookie", "Regex", "SqlParameter", "ProcessStartInfo", "HttpRequestMessage", "StringContent", "Span", "ReadOnlySpan", "Memory", "ReadOnlyMemory", "ArraySegment", "BigInteger", "Version", "decimal", "Bson", "MarkupString", "HtmlString", "MvcHtmlString", "JavaScriptResult", "X509Certificate2", "FormattedLogValues", "Lazy", "KeyValuePair",
         "Tuple", "ValueTuple", "StringSegment", "XElement", "XAttribute", "XText", "PathString"}
WEB_ANNOTATIONS = {"FromQuery", "FromRoute", "FromBody", "FromForm", "FromHeader", "FromUri", "QueryString", "RouteData", "Bind", "AsParameters", "BindProperty", "SupplyParameterFromQuery", "SupplyParameterFromForm", "FromServices0"}
WEB_METHODS = {"HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch", "HttpHead", "HttpOptions", "AcceptVerbs", "Route", "WebMethod", "OperationContract", "WebGet", "WebInvoke", "ActionName", "JSInvokable", "FunctionName", "Function", "ServiceBusTrigger", "ScriptMethod"}
WEB_CLASSES = ("Controller", "ControllerBase", "ApiController", "AsyncController", "Hub", "PageModel", "ODataController", "WebSocketBehavior", "PersistentConnection")
NOT_WEB_TYPES = {"CancellationToken", "HttpContext", "ILogger", "HttpRequest", "HttpResponse", "ClaimsPrincipal", "IServiceProvider", "DbContext", "EventArgs", "FormCollection0", "HubCallerContext", "ServerCallContext", "IServerStreamWriter"}
MESSAGE_METHODS = {"OnMessage", "MessageReceived", "OnMessageReceived", "HandleMessage", "OnReceive", "OnReceived", "DataReceived", "OnDataReceived", "ApplicationMessageReceived", "HandleApplicationMessageReceivedAsync", "OnPacketReceived", "ProcessMessage", "Consume"}
MESSAGE_TYPES = {"byte[]", "string", "MqttApplicationMessageReceivedEventArgs", "MqttMsgPublishEventArgs", "MessageEventArgs", "BasicDeliverEventArgs", "ConsumeContext", "ProcessMessageEventArgs", "ReadOnlyMemory", "ArraySegment", "Message"}

# Values that become harmless for one kind of place: class.method -> tags
CLEAN = table("""
html: HttpUtility.HtmlEncode HttpUtility.HtmlAttributeEncode WebUtility.HtmlEncode HtmlEncoder.Encode AntiXssEncoder.HtmlEncode AntiXss.HtmlEncode Encoder.HtmlEncode Encoder.HtmlAttributeEncode HttpServerUtility.HtmlEncode Server.HtmlEncode SecurityElement.Escape HtmlSanitizer.Sanitize Sanitizer.GetSafeHtmlFragment HttpUtility.JavaScriptStringEncode JavaScriptEncoder.Encode Encoder.JavaScriptEncode HttpUtility.UrlEncode WebUtility.UrlEncode Uri.EscapeDataString UrlEncoder.Encode Server.UrlEncode HttpServerUtility.UrlEncode
xml: SecurityElement.Escape HttpUtility.HtmlEncode WebUtility.HtmlEncode Encoder.XmlEncode Encoder.XmlAttributeEncode XmlConvert.EncodeName Uri.EscapeDataString
xpath: SecurityElement.Escape XmlConvert.EncodeName
ldap: Encoder.LdapFilterEncode Encoder.LdapDistinguishedNameEncode Encoder.LdapEncode
url: HttpUtility.UrlEncode WebUtility.UrlEncode Uri.EscapeDataString UrlEncoder.Encode Server.UrlEncode HttpServerUtility.UrlEncode HttpUtility.UrlPathEncode
crlf: HttpUtility.UrlEncode WebUtility.UrlEncode Uri.EscapeDataString UrlEncoder.Encode Server.UrlEncode HttpServerUtility.UrlEncode HttpUtility.HtmlEncode WebUtility.HtmlEncode HtmlEncoder.Encode Convert.ToBase64String Convert.ToHexString JsonSerializer.Serialize JsonConvert.SerializeObject HttpUtility.JavaScriptStringEncode Regex.Escape0
path: Path.GetFileName Path.GetFileNameWithoutExtension Path.GetExtension Convert.ToHexString Uri.EscapeDataString
regex: Regex.Escape
sql: SqlCommandBuilder.QuoteIdentifier DbCommandBuilder.QuoteIdentifier
cmd: PasteArguments.AppendArgument
""", many=True)
# Results that say nothing about the text they were made from
FLAT = {"Length", "Count", "GetHashCode", "Equals", "Contains", "ContainsKey", "ContainsValue", "StartsWith", "EndsWith", "IsMatch", "IndexOf", "LastIndexOf", "CompareTo", "Compare", "Exists", "GetType", "Any", "All", "HasValue", "IsNullOrEmpty", "IsNullOrWhiteSpace", "ReferenceEquals", "SequenceEqual", "Success", "ComputeHash", "HashData", "LongLength", "IsDefined", "TryAdd", "IsLetterOrDigit",
        "IsDigit", "IsLetter", "Rank", "IsWhiteSpace", "EndOfStream", "HasRows", "IsDBNull"}
MAYBE_NULL = set("""Environment.GetEnvironmentVariable StreamReader.ReadLine TextReader.ReadLine Console.ReadLine StreamReader.ReadLineAsync TextReader.ReadLineAsync Path.GetDirectoryName Directory.GetParent Type.GetType Type.GetMethod Type.GetProperty Type.GetField Type.GetConstructor Assembly.GetType Assembly.GetManifestResourceStream Assembly.GetEntryAssembly
ConfigurationManager.AppSettings ConfigurationSettings.AppSettings WebConfigurationManager.AppSettings IConfiguration.Item RegistryKey.OpenSubKey RegistryKey.GetValue Registry.GetValue HttpRequest.Item0 NameValueCollection.Item0 HttpCookieCollection.Item HttpCookieCollection.Get DbCommand.ExecuteScalar IDbCommand.ExecuteScalar Process.Start0 List.Find Array.Find
Enumerable.FirstOrDefault Enumerable.LastOrDefault Enumerable.SingleOrDefault Enumerable.ElementAtOrDefault Enumerable.FirstOrDefaultAsync Enumerable.SingleOrDefaultAsync DbSet.Find DbSet.FindAsync DbSet.FirstOrDefault XmlNode.SelectSingleNode XmlNode.Attributes0 XElement.Element XElement.Attribute XContainer.Element XDocument.Element XDocument.Root Session.Item HttpSessionState.Item Cache.Item Cache.Get
JsonSerializer.Deserialize JsonConvert.DeserializeObject Attribute.GetCustomAttribute MethodBase.DeclaringType Hashtable.Item FirstChild ResourceManager.GetString Enumerable.Max0 HttpContext.Current ClaimsPrincipal.FindFirst Application.OpenForms.Item ZipArchive.GetEntry Dictionary.GetValueOrDefault TreeNode.Parent0 XmlNode.ParentNode DataGridView.CurrentRow ListControl.SelectedItem ComboBox.SelectedItem ListBox.SelectedItem DataContext0""".split())
