"""What functions of Go and of common libraries mean for the checks: where outside data enters, what makes it harmless, what gives a value back."""
import re

# label: web = HTTP and its family, net = raw network, msg = broker, device = controller or sensor, stdin, file, args, env, db
FAR = frozenset({"web", "net", "msg", "device", "stdin"})
WIDE = FAR | {"file", "args", "env"}
PEOPLE = frozenset({"web", "net", "msg", "stdin"})

GIN, ECHO, FIBER = "github.com/gin-gonic/gin.Context.", "github.com/labstack/echo.Context.", "github.com/gofiber/fiber.Ctx."
SOURCE_CALL = {}


def source(label, names, prefix=""):
    for n in names.split():
        SOURCE_CALL[prefix + n] = label


source("web", "FormValue PostFormValue PathValue Cookie Cookies CookiesNamed UserAgent Referer FormFile MultipartReader BasicAuth", "net/http.Request.")
source("web", "Param Query DefaultQuery GetQuery QueryArray QueryMap GetQueryArray PostForm DefaultPostForm GetPostForm PostFormArray PostFormMap FormFile MultipartForm GetHeader GetRawData Cookie ClientIP FullPath", GIN)
source("web", "Param ParamValues QueryParam QueryParams QueryString FormValue FormParams FormFile MultipartForm Cookie Cookies RealIP", ECHO)
source("web", "Params AllParams Query Queries QueryInt FormValue FormFile MultipartForm Body BodyRaw Get Cookies OriginalURL Path Hostname IP IPs GetReqHeaders ParamsInt", FIBER)
source("web", "github.com/gorilla/mux.Vars github.com/go-chi/chi.URLParam github.com/go-chi/chi.URLParamFromCtx github.com/julienschmidt/httprouter.Params.ByName github.com/julienschmidt/httprouter.ParamsFromContext golang.org/x/net/websocket.Message.Receive "
       "github.com/gorilla/websocket.Conn.ReadMessage github.com/coder/websocket.Conn.Read google.golang.org/grpc/metadata.FromIncomingContext net/http.Client.Get0")
source("net", "net.Conn.Read0 net.PacketConn.ReadFrom0 net.UDPConn.ReadFromUDP0 golang.org/x/crypto/ssh.ConnMetadata.User golang.org/x/crypto/ssh.ConnMetadata.ClientVersion net.LookupTXT net.LookupHost net.LookupCNAME net.LookupAddr")
source("msg", "Payload Topic", "github.com/eclipse/paho.mqtt.golang.Message.")
source("device", "ReadCoils ReadDiscreteInputs ReadInputRegisters ReadHoldingRegisters ReadWriteMultipleRegisters ReadFIFOQueue", "github.com/goburrow/modbus.Client.")
source("device", "ReadCoils ReadDiscreteInputs ReadInputRegisters ReadHoldingRegisters ReadWriteMultipleRegisters ReadFIFOQueue", "github.com/grid-x/modbus.Client.")
source("device", "ReadCoil ReadCoils ReadDiscreteInput ReadDiscreteInputs ReadRegister ReadRegisters ReadUint32 ReadUint32s ReadFloat32 ReadFloat32s ReadUint64 ReadUint64s ReadFloat64 ReadFloat64s ReadBytes ReadRawBytes", "github.com/simonvetter/modbus.ModbusClient.")
source("device", "Get GetNext GetBulk WalkAll BulkWalkAll", "github.com/gosnmp/gosnmp.GoSNMP.")
source("args", "flag.Arg flag.Args flag.String flag.Int flag.Int64 flag.Uint flag.Uint64 flag.Float64 flag.Bool flag.Duration flag.FlagSet.String flag.FlagSet.Int flag.FlagSet.Arg flag.FlagSet.Args")
source("env", "os.Getenv os.LookupEnv os.Environ syscall.Getenv")
source("file", "os.ReadFile io/ioutil.ReadFile os.ReadDir io/ioutil.ReadDir embed.FS.ReadFile0 os.Readlink path/filepath.Glob")
source("db", "database/sql.Rows.Columns")

# a field that holds outside data: (type, field)
SOURCE_FIELD = {("net/http.Request", f): "web" for f in "URL Header Body Form PostForm MultipartForm RequestURI Host Trailer RemoteAddr0 Method0 Pattern0".split()}
SOURCE_FIELD.update({("net/http.Response", f): "net" for f in ("Body", "Header", "Status")})
SOURCE_FIELD.update({("github.com/gin-gonic/gin.Context", f): "web" for f in ("Params",)})
SOURCE_FIELD.update({("github.com/nats-io/nats.go.Msg", f): "msg" for f in ("Data", "Subject", "Header")})
SOURCE_FIELD.update({("github.com/rabbitmq/amqp091-go.Delivery", f): "msg" for f in ("Body", "Headers", "RoutingKey")})
SOURCE_FIELD.update({("github.com/eclipse/paho.golang/paho.Publish", f): "msg" for f in ("Payload", "Topic", "Properties")})
SOURCE_FIELD.update({("github.com/mochi-mqtt/server/packets.Packet", f): "msg" for f in ("Payload", "TopicName", "Connect")})
SOURCE_FIELD.update({("github.com/brutella/can.Frame", f): "device" for f in ("Data", "ID", "Length")})
SOURCE_FIELD.update({("github.com/gosnmp/gosnmp.SnmpPDU", f): "device" for f in ("Value", "Name")})
SOURCE_FIELD.update({("os", "Args"): "args", ("os", "Stdin"): "stdin"})

SOURCE_FIELD.update({(t, f): "archive" for t in ("archive/zip.File", "archive/zip.FileHeader", "archive/tar.Header") for f in ("Name", "Linkname")})

# type of a value that is outside data as a whole when it is a parameter
SOURCE_PARAM = {"net/http.Request": None, "github.com/eclipse/paho.mqtt.golang.Message": None}

# the reader that an argument gives: the bytes come out through these
READS_INTO = {"io.ReadFull": (0, 1), "io.ReadAtLeast": (0, 1), "encoding/binary.Read": (0, 2)}
READERS = {"net.Conn", "net.TCPConn", "net.UDPConn", "net.UnixConn", "net.PacketConn", "net.IPConn", "crypto/tls.Conn"}
SERIAL = {"go.bug.st/serial.Port", "github.com/tarm/serial.Port", "github.com/goburrow/serial.Port", "github.com/jacobsa/go-serial/serial.Port"}
DECODE = {"encoding/json.Unmarshal": (0, 1), "encoding/xml.Unmarshal": (0, 1), "gopkg.in/yaml.Unmarshal": (0, 1), "gopkg.in/yaml.UnmarshalStrict": (0, 1), "github.com/BurntSushi/toml.Unmarshal": (0, 1), "github.com/BurntSushi/toml.Decode": (0, 1), "github.com/pelletier/go-toml.Unmarshal": (0, 1),
          "go.mongodb.org/mongo-driver/bson.Unmarshal": (0, 1), "encoding/asn1.Unmarshal": (0, 1), "encoding/json/v2.Unmarshal": (0, 1), "encoding/json/v2.UnmarshalRead": (0, 1), "encoding/binary.Decode": (0, 2), "encoding/hex.Decode": (1, 0), "encoding/json.Decoder.Decode": (None, 0), "encoding/xml.Decoder.Decode": (None, 0), "encoding/gob.Decoder.Decode": (None, 0),
          "gopkg.in/yaml.Decoder.Decode": (None, 0), "fmt.Sscanf": (0, 2), "fmt.Sscan": (0, 1), "fmt.Sscanln": (0, 1), "fmt.Fscanf": (0, 2), "fmt.Fscan": (0, 1), "fmt.Fscanln": (0, 1), "fmt.Scan": ("stdin", 0), "fmt.Scanln": ("stdin", 0), "fmt.Scanf": ("stdin", 1),
          GIN + "Bind": ("web", 0), GIN + "ShouldBind": ("web", 0), GIN + "BindJSON": ("web", 0), GIN + "ShouldBindJSON": ("web", 0), GIN + "BindQuery": ("web", 0), GIN + "ShouldBindQuery": ("web", 0), GIN + "BindUri": ("web", 0), GIN + "ShouldBindUri": ("web", 0), GIN + "ShouldBindWith": ("web", 0), GIN + "ShouldBindBodyWith": ("web", 0),
          GIN + "MustBindWith": ("web", 0), ECHO + "Bind": ("web", 0), FIBER + "BodyParser": ("web", 0), FIBER + "QueryParser": ("web", 0), FIBER + "ParamsParser": ("web", 0), "github.com/gorilla/websocket.Conn.ReadJSON": ("web", 0), "database/sql.Row.Scan": ("db", 0), "database/sql.Rows.Scan": ("db", 0),
          "github.com/simonvetter/modbus.ModbusClient.x": (None, 0)}

# what makes a value harmless, by the kind of place where it goes
CLEANS = {"path/filepath.Base": "path", "path.Base": "path", "html.EscapeString": "html", "html/template.HTMLEscapeString": "html", "html/template.JSEscapeString": "html", "net/url.QueryEscape": "url html path sql crlf shell", "net/url.PathEscape": "url html path crlf", "net/url.Values.Encode": "url crlf",
          "strconv.Quote": "crlf log", "strconv.QuoteToASCII": "crlf log", "regexp.QuoteMeta": "regex", "github.com/go-ldap/ldap.EscapeFilter": "ldap", "github.com/go-ldap/ldap.EscapeDN": "ldap", "encoding/hex.EncodeToString": "all", "encoding/base64.Encoding.EncodeToString": "path html sql shell crlf log ldap",
          "github.com/google/uuid.Parse": "all", "github.com/google/uuid.MustParse": "all", "net/mail.ParseAddress": "crlf", "path/filepath.Localize": "path", "database/sql.x": "", "github.com/lib/pq.QuoteIdentifier": "sql", "github.com/jackc/pgx/v5.Identifier.Sanitize": "sql", "github.com/jackc/pgx.Identifier.Sanitize": "sql",
          "al.essio.dev/pkg/shellescape.Quote": "shell", "github.com/alessio/shellescape.Quote": "shell", "encoding/json.Marshal": "html crlf log", "github.com/microcosm-cc/bluemonday.Policy.Sanitize": "html", "net/netip.ParseAddr": "all", "net.ParseIP": "all", "net/netip.ParseAddrPort": "all", "net.ParseCIDR": "all", "net/netip.ParsePrefix": "all", "time.Parse": "all", "time.ParseDuration": "all", "mime.TypeByExtension": "all"}
HASHES = re.compile(r"^(crypto/(sha\d+|md5|sha3|hmac|subtle)|hash)|\.Sum(\d+|32|64)?$|bcrypt\.GenerateFromPassword|HashPassword")

# a check that lets only good values pass: function -> (argument that is checked, what it is then clean of)
CHECKS = {"path/filepath.IsLocal": (0, "path"), "regexp.Regexp.MatchString": (0, "all"), "regexp.Regexp.Match": (0, "all"), "regexp.MatchString": (1, "all"), "slices.Contains": (1, "all"), "slices.ContainsFunc": (0, "all"), "net/netip.Addr.IsLoopback": (0, "all"), "io/fs.ValidPath": (0, "path"), "maps.x": (0, "all"),
          "unicode/utf8.ValidString": (0, "utf8"), "strings.EqualFold": (0, "all"), "golang.org/x/exp/slices.Contains": (1, "all")}
# a check that throws bad values out: true means bad
REFUSES = {"strings.Contains": (0, "path shell crlf url"), "strings.ContainsAny": (0, "path shell crlf url sql html"), "strings.ContainsRune": (0, "path shell crlf url"), "strings.HasPrefix": (0, "option"), "strings.IndexAny0": (0, "path shell")}

PASS = re.compile(r"^(strings|bytes|strconv|unicode|slices|maps|path|path/filepath|text/template|html|net/url|encoding/(json|xml|hex|base64|base32|binary|csv|pem)|bufio|io|io/ioutil|fmt|errors|time|math|unicode/utf8|unicode/utf16|compress/\w+|archive/\w+|mime(/\w+)?|regexp|net/textproto|gopkg\.in/yaml|os|net|net/http|log|sync|sort|reflect|context|golang\.org/x/net/context|crypto/tls)\.")
NEVER = re.compile(r"^(regexp\.Regexp\.Match\w*|regexp\.Match\w*|sort\.Search\w*|slices\.(Contains|Index|Equal|BinarySearch)\w*|os\.File\.(Fd|Name|Stat|Close|Sync)|len|cap|make|new|print|println|close|delete|clear|panic|recover|copy|os\.(Stat|Lstat|MkdirAll|Mkdir|Remove|RemoveAll|WriteFile|Create|Chmod|Rename|Getpid|Hostname|Exit)|time\.(Now|Since|Until|Sleep|After|Tick|NewTimer|NewTicker)|context\.|sync\.|log\.|errors\.New|strings\.(Contains|HasPrefix|HasSuffix|EqualFold|Index\w*|LastIndex\w*|Count|Compare)|bytes\.(Equal|Contains|HasPrefix|HasSuffix|Index\w*|Compare)|reflect\.(DeepEqual|TypeOf)|"
                   r"crypto/|hash|math/rand|net\.(Dial\w*|Listen\w*)|net/http\.(StatusText|ListenAndServe\w*|HandleFunc|Handle|NewServeMux|Error|Redirect)|fmt\.(Print\w*|Fprint\w*|Errorf0)|regexp\.(MustCompile|Compile)|unicode\.(Is\w+)|unicode/utf8\.(RuneCount\w*|Valid\w*|RuneLen))")

QUIET = {"fmt.Print", "fmt.Println", "fmt.Printf", "fmt.Fprint", "fmt.Fprintf", "fmt.Fprintln", "strings.Builder.WriteString", "strings.Builder.WriteByte", "strings.Builder.WriteRune", "strings.Builder.Write", "bytes.Buffer.WriteString", "bytes.Buffer.WriteByte", "bytes.Buffer.WriteRune", "bytes.Buffer.Write",
         "hash.Hash.Write", "crypto/rand.Read0", "math/rand.Read", "math/rand/v2.Read", "bufio.Writer.WriteString", "bufio.Writer.Write", "bufio.Writer.WriteByte", "bufio.Writer.WriteRune", "text/tabwriter.Writer.Write", "io.PipeWriter.Close", "io.PipeReader.Close", "io.PipeWriter.CloseWithError", "io.PipeReader.CloseWithError",
         "strings.Builder.x", "encoding/csv.Writer.Write", "github.com/spf13/cobra.Command.Help", "github.com/spf13/cobra.Command.Usage", "flag.FlagSet.Parse", "net/http.ResponseWriter.Write", "io.WriteString"}

SHELLS = re.compile(r"(?i)(^|[\\/])(sh|bash|zsh|ksh|dash|ash|cmd|cmd\.exe|powershell|powershell\.exe|pwsh|pwsh\.exe)$")
LOGGING = re.compile(r"^(log|log/slog|github\.com/sirupsen/logrus|go\.uber\.org/zap|github\.com/rs/zerolog(/log)?|github\.com/hashicorp/go-hclog|github\.com/go-kit/log|k8s\.io/klog|github\.com/golang/glog)\.")
LOGNAME = re.compile(r"(?i)(^|\.)(log|logger|lc|slog|klog|glog|sugar|logging|l|lg)$")
LOGWORD = re.compile(r"^(Print|Info|Warn|Warning|Error|Debug|Trace|Fatal|Panic|Notice|Critical|Log|Verbose|Output)(f|w|ln|Context|S|_)?$")
TIMED = re.compile(r"(?i)timeout|deadline|WithTimeout|WithDeadline")
SECRETWORD = re.compile(r"(?i)(passw(or)?d|passwd|pwd$|secret|token|api_?key|private_?key|credential|passphrase|auth_?key|access_?key|encryption_?key|signing_?key|\bpsk\b|community)")
PLANTWORD = re.compile(r"(?i)(set_?point|setpunkt|valve|pump|motor|drive|breaker|conveyor|heater|burner|boiler|chiller|compressor|fan|damper|relay|coil|register|holding|actuator|dose|dosing|recipe|flow|pressure|temperature|level|speed|interlock|plc|rtu|modbus|opc_?ua|s7|bacnet|hmi|scada|output|gpio|turbine|generator|inverter|charger|battery|robot|crane|furnace|reactor|tank|mixer)")
SAFETYWORD = re.compile(r"(?i)(\bsis\b|safety|emergency|e_?stop|estop|interlock|\btrip\b|shut_?down_?valve|\besd\b|bypass|inhibit|override|\bforce(d|_?value|_?on|_?off|table)?\b|muting|guard_?door|light_?curtain|failsafe|f_?cpu|burner_?management|gas_?detect|fire_?(alarm|panel))")

# writes to controllers and devices: callee -> index of the value (None = whole call)
WRITES = {}


def writes(prefix, names, at):
    for n in names.split():
        WRITES[prefix + n] = at


for _m in ("github.com/goburrow/modbus.Client.", "github.com/grid-x/modbus.Client."):
    writes(_m, "WriteSingleCoil WriteSingleRegister", 1)
    writes(_m, "WriteMultipleCoils WriteMultipleRegisters", 2)
    writes(_m, "ReadWriteMultipleRegisters", 4)
    writes(_m, "MaskWriteRegister", 1)
writes("github.com/simonvetter/modbus.ModbusClient.", "WriteCoil WriteCoils WriteCoilValue WriteRegister WriteRegisters WriteUint32 WriteUint32s WriteFloat32 WriteFloat32s WriteUint64 WriteUint64s WriteFloat64 WriteFloat64s WriteBytes WriteRawBytes", 1)
writes("github.com/robinson/gos7.Client.", "AGWriteDB AGWriteMB AGWriteEB AGWriteAB AGWriteTM AGWriteCT AGWriteMulti", 3)
writes("github.com/gopcua/opcua.Client.", "Write Call", 1)
writes("github.com/gopcua/opcua.Node.", "x", 1)
writes("github.com/gosnmp/gosnmp.GoSNMP.", "Set", 0)
writes("github.com/brutella/can.Bus.", "Publish", 0)
writes("github.com/stianeikeland/go-rpio.Pin.", "High Low Write Toggle PwmMode DutyCycle", 0)
writes("github.com/warthog618/go-gpiocdev.Line.", "SetValue", 0)
writes("github.com/warthog618/go-gpiocdev.Lines.", "SetValues", 0)
writes("machine.Pin.", "High Low Set", 0)
CONTROL = re.compile(r"\.(PLCStop|PLCHotStart|PLCColdStart|PLCStart|PLCGetStatus0|DBFill|Download|SetSessionPassword0|Reset0|ReinitializeDevice|DeviceCommunicationControl)$")
