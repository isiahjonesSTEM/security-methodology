# Language surface

Every keyword, built-in name and language feature of Go 1.0 to 1.27, every public package of the standard library, the comments and settings that change a program, TinyGo, and the libraries that are common in plants and on the web, with the risk and the checks that look at it.

`python3 scripts/surface.py PATH` lists what a project uses. `python3 scripts/surface.py --self-check` compares this page and `scripts/std.txt` with every version of Go on this computer.

## Keywords

| Element | Risk | What to test |
|---|---|---|
| `func` `return` `defer` | Error is not given back; defer takes its values at once, or stands in a loop | GO-ERR-01 to 07, GO-TYP-06, 07, 08, GO-RES-05 |
| `go` `chan` `select` | Goroutine that never ends, or whose panic ends the program; value dropped or waited for without an end | GO-GOR-01 to 09, GO-CHN-01 to 07, GO-CTX-04 |
| `if` `else` `switch` `case` `default` `fallthrough` | Unknown value does nothing without a word; condition that is always the same; check that is the wrong way round | GO-TYP-03, 10, 11, GO-ERR-18, GO-NIL-03 to 05, GO-NUM-14 |
| `for` `range` `break` `continue` `goto` | Loop without an end or one step too far; break leaves only the switch; copy of the entry is changed; variable of the loop in a goroutine before Go 1.22 | GO-TYP-05, 12, GO-SLC-06, 11, 13, GO-GOR-05, GO-CHN-05 |
| `var` `const` `type` `struct` `interface` `map` | Zero value that looks like a real one; struct with a lock is copied; map that was never made; order of a map | GO-JSN-01, GO-TYP-02, GO-NIL-01, 10, GO-SLC-07, GO-CON-02 |
| `package` `import` | Code that runs only because it is imported; module of somebody else | GO-TYP-09, GO-WEB-18, GO-PKG-01 to 11 |

## Built-in functions and values

| Element | Risk | What to test |
|---|---|---|
| `append` `cap` `clear` `copy` `len` | New entry is lost or overwrites others; nothing is copied; first entry of an empty list | GO-SLC-01 to 04, 09, 10, 12, 16 |
| `make` `new` | Size from outside takes all memory; negative size panics | GO-SLC-08, GO-NET-06 |
| `close` `delete` | Channel closed twice, or while others send | GO-CHN-01, 02 |
| `panic` `recover` | Outside data ends the program; recover hides it, or does nothing | GO-PAN-01 to 07, GO-GOR-07 |
| `max` `min` `complex` `imag` `real` | NaN goes through as it is | GO-NUM-08, 09 |
| `print` `println` | Test output that stays in the program | GO-LOG-01 |
| `nil` `true` `false` `iota` `_` | nil that is used; a pointer of nil inside of an interface; error put into _ | GO-NIL-02 to 10, GO-ERR-02, 15 |
| `bool` `string` `byte` `rune` `error` `any` `comparable` | Text cut in the middle of a letter; number that becomes a letter; any that holds another type | GO-STR-01, 02, GO-PAN-07, GO-JSN-05, GO-TYP-04 |
| `int` `int8` `int16` `int32` `int64` `uint` `uint8` `uint16` `uint32` `uint64` `uintptr` | Overflow without a word; value cut off; int has 32 bits on a small controller | GO-NUM-01 to 04, 10 to 17, GO-UNS-01 |
| `float32` `float64` `complex64` `complex128` | NaN and infinity from a device; comparison with ==; rounding | GO-NUM-05 to 09, 11, 15 |

## Language features

| Element | Risk | What to test |
|---|---|---|
| `goroutines` | Shared data without a lock; no limit; nobody waits | GO-GOR-01 to 09, GO-CON-01 to 14; prove with race |
| `closures` | Shares variables with the code around it | GO-GOR-05, 09, GO-CON-01 |
| `methods with a value receiver` | Changes a copy | GO-TYP-01, 02 |
| `embedded types` | MarshalJSON or a lock of the inner type counts for the whole one | GO-JSN-14, GO-TYP-02 |
| `type assertions` | Panics when the type is another one; does not find a wrapped error | GO-PAN-07, GO-ERR-09, 21 |
| `type switches` | Unknown type does nothing | GO-TYP-03, GO-ERR-09 |
| `generics` | Hides which type is really used; the limit of the type is not the limit of the value | Read the call with the real types; GO-NUM-01, 02 |
| `range over functions` | Iterator goes on after break, or holds a lock or a file open (Go 1.23) | GO-RES-02, GO-CON-06 |
| `struct tags` | Written in a wrong way, they are ignored without a word | GO-JSN-02, 03, 10 |
| `labels` | break and continue reach an outer loop; the wrong one leaves a control loop | GO-TYP-05 |
| `raw strings` | SQL, HTML, scripts and templates in the program | GO-SQL-01, GO-INJ-01, 03, GO-STR-05 |
| `init functions` | Runs before main, in an order that nobody sees; cannot report an error | GO-TYP-09, GO-SAF-05 |
| `dot imports` | Hides where a name comes from | Read the import with the names it brings |
| `build tags` | Other code runs on another system; test code in the product | GO-BLD-01, GO-LOG-01; scan and prove for each system |
| `cgo` | Memory rules of C; no protection of Go | GO-CGO-01 to 05, then `defect-testing:c` |
| `assembly` | No checks at all | GO-UNS-06, then `defect-testing:assembly` |
| `tests` | A test that was switched off; no fuzz test for code that reads messages | GO-QLT-10 |
| `fuzz tests` | Good sign; look at how long they run and what they reach | Run them with the dynamic testing skill |

## Comments that change the program

| Element | Risk | What to test |
|---|---|---|
| `//go:build` `// +build` | Decides which files count; the two forms can say different things | GO-BLD-01, GO-OLD-04 |
| `//go:embed` | Key or hidden file in the program | GO-SEC-04 |
| `//go:generate` | Starts a program of somebody else | GO-BLD-02 |
| `//go:linkname` | Reaches into the inside of the runtime; stops working with the next version | GO-UNS-05 |
| `//go:noescape` `//go:nosplit` `//go:norace` `//go:uintptrescapes` `//go:uintptrkeepalive` `//go:nocheckptr` `//go:notinheap` `//go:systemstack` `//go:nowritebarrier` `//go:nowritebarrierrec` `//go:yeswritebarrierrec` | Promise to the compiler that nobody checks; wrong ones destroy memory, or hide a race from the detector | GO-UNS-01 to 06; ask who needs it |
| `//go:noinline` `//go:fix` `//go:debug` | //go:debug brings back an older, weaker behavior | GO-OLD-03 |
| `//go:wasmimport` `//go:wasmexport` `//go:cgo_import_dynamic` `//export` `#cgo` | Border to other languages; flags for the C compiler | GO-CGO-01 to 05, GO-BLD-02 |
| `//go:interrupt` `//go:section` `//go:align` `//go:volatile` | TinyGo and hardware: code of an interrupt, place in memory | GO-TNY-01, 02, 06 |
| `//nolint` `// #nosec` `//lint:ignore` | Finding of another analyzer was switched off | GO-BLD-05; read each one and ask for the reason |

## Standard library

Every public package of Go 1.0 to 1.27. The names in each package stand in `scripts/std.txt`.

| Package | Risk | What to test |
|---|---|---|
| `bufio` `io` `io/fs` `io/ioutil` `iter` | Everything is read without a limit; result is kept while the next read overwrites it; loop ends early without a word; ioutil is old | GO-FIL-10, GO-SLC-14, 15, GO-ERR-14, 19, GO-NET-07, GO-OLD-02 |
| `os` `path` `path/filepath` `embed` | Path leaves its folder; file that everybody can write; half a file after a power cut; folder deleted | GO-FIL-01, 04 to 09, 11, 14, 15, GO-RES-02, 06, GO-ERR-13 |
| `archive/tar` `archive/zip` `compress/bzip2` `compress/flate` `compress/gzip` `compress/lzw` `compress/zlib` | Name in the archive decides where a file goes; small file becomes a very large one | GO-FIL-02, 03 |
| `os/exec` `plugin` | Outside text becomes a command; library from a place that others can write | GO-CMD-01 to 10, GO-RFL-02 |
| `os/signal` `os/user` `syscall` `syscall/js` | Stop signal is lost, and outputs stay on; old way to the system | GO-CHN-03, GO-SAF-03, GO-WEB-17, GO-OLD-02 |
| `database/sql` `database/sql/driver` | Query built from text; rows stay open; NULL; no transaction | GO-SQL-01 to 11, GO-RES-03, 04 |
| `encoding` `encoding/ascii85` `encoding/base32` `encoding/base64` `encoding/hex` `encoding/pem` `encoding/csv` | Error of the decoder is ignored; formula in a CSV file for a spreadsheet program | GO-ERR-01, 05, GO-FIL-10 |
| `encoding/json` `encoding/json/jsontext` `encoding/json/v2` | Missing field becomes 0; unknown and doubled fields; numbers lose digits; v2 decides some of this in another way | GO-JSN-01 to 10, 12, 14 |
| `encoding/xml` `encoding/asn1` | Reads loose XML; the check and the use read it in different ways | GO-JSN-06, 13 |
| `encoding/gob` `net/rpc` `net/rpc/jsonrpc` | Made for trusted programs; no login | GO-JSN-11, GO-NET-10, 13 |
| `encoding/binary` `math/bits` | Wrong order of bytes; length field that nobody checks; shift before the value is large enough | GO-PRT-04, 07, GO-NET-06, GO-NUM-10, 17 |
| `errors` `fmt` | Cause is lost; text of an error decides; format and values do not fit | GO-ERR-08 to 12, 21, GO-STR-08, 09 |
| `log` `log/slog` `log/syslog` `expvar` | Fatal ends the program; secret or line breaks in the log; expvar shows the command line | GO-LOG-01 to 05, GO-PAN-02, GO-SEC-02, GO-INJ-06, GO-WEB-09 |
| `flag` | Password as an argument is seen by everybody | GO-CMD-07, GO-SEC-03 |
| `net` `net/netip` `net/textproto` `net/mail` `net/smtp` | No time limit; one read taken for a message; listens everywhere; line breaks in a header | GO-NET-01 to 15, GO-INJ-07, GO-ACC-09 |
| `net/http` `net/http/cgi` `net/http/fcgi` `net/http/cookiejar` `net/http/httptrace` `net/http/httputil` `net/url` | No time limit; handler goes on after an error; body stays open; address from outside; login missing | GO-WEB-01 to 18, GO-ACC-01 to 10, GO-RES-01, 07, GO-NET-01 |
| `net/http/pprof` `runtime/pprof` `runtime/trace` `runtime/coverage` | Inside of the program is shown to everybody | GO-WEB-09, GO-BLD-01 |
| `html` `html/template` `text/template` `text/template/parse` | Text of others becomes part of a page or of the template | GO-INJ-01 to 03 |
| `crypto` `crypto/aes` `crypto/cipher` `crypto/hmac` `crypto/hkdf` `crypto/pbkdf2` `crypto/subtle` | ECB, CBC without a check for changes, nonce used twice, password made into a key too fast, compared with == | GO-CRY-03, 05, 06, 12, GO-ACC-02 |
| `crypto/des` `crypto/rc4` `crypto/md5` `crypto/sha1` `crypto/dsa` | Broken or too weak | GO-CRY-01, 02, 07 |
| `crypto/sha256` `crypto/sha3` `crypto/sha512` | Fine for a checksum, too fast for passwords | GO-CRY-07 |
| `crypto/rsa` `crypto/ecdsa` `crypto/ecdh` `crypto/ed25519` `crypto/elliptic` `crypto/hpke` `crypto/mldsa` `crypto/mlkem` `crypto/mlkem/mlkemtest` `crypto/fips140` `crypto/boring` `crypto/tls/fipsonly` | Key too short; old padding; own calculation with curves | GO-CRY-08, 10, GO-OLD-02 |
| `crypto/rand` | Error is ignored before Go 1.24 | GO-CRY-04, 09 |
| `crypto/tls` `crypto/x509` `crypto/x509/pkix` | Check switched off; old version allowed; nobody sees the end of a certificate | GO-TLS-01 to 10 |
| `math` `math/big` `math/cmplx` | NaN; rounding; very large number from outside takes hours | GO-NUM-05 to 15 |
| `math/rand` `math/rand/v2` | Can be guessed | GO-CRY-04, GO-ACC-06 |
| `hash` `hash/adler32` `hash/crc32` `hash/crc64` `hash/fnv` `hash/maphash` | No protection against people; maphash changes with each start | GO-CRY-11 |
| `strings` `bytes` `strconv` `text/scanner` `text/tabwriter` `unicode` `unicode/utf16` `unicode/utf8` | Result is thrown away; cut in the middle of a letter; -1 used as a position; number too large for its type | GO-STR-01 to 04, 10 to 12, GO-NUM-08, 12, GO-UNS-04 |
| `regexp` `regexp/syntax` | Not tied to start and end; made again each time; pattern from outside | GO-STR-05 to 07 |
| `sort` `slices` `maps` `cmp` `container/heap` `container/list` `container/ring` `index/suffixarray` | Order function that contradicts itself; order of a map; list that only grows | GO-SLC-03, 05, 07, 13, 16 |
| `sync` `sync/atomic` | Lock not released, taken twice or copied; two values that belong together | GO-CON-01 to 14, GO-TYP-02, GO-GOR-03, 04 |
| `context` | Time limit is lost, never ends, or ends too early | GO-CTX-01 to 06 |
| `time` `time/tzdata` | Clock is set; number without a unit; summer time; ticker drops beats | GO-TIM-01 to 11, GO-SAF-08, GO-SCD-08 |
| `reflect` `unsafe` `structs` `arena` | Type system is switched off | GO-UNS-01 to 05, GO-RFL-01 |
| `runtime` `runtime/cgo` `runtime/debug` `runtime/metrics` `runtime/secret` `runtime/race` `runtime/msan` `runtime/asan` `unique` `weak` | Garbage collector switched off or without a limit; finalizer that never runs; stack shown to the caller | GO-RUN-01, 02, GO-RES-09, GO-LOG-04 |
| `debug/buildinfo` `debug/dwarf` `debug/elf` `debug/gosym` `debug/macho` `debug/pe` `debug/plan9obj` | Reads files that others made; panics or takes much memory with bad ones | GO-PAN-05, GO-FIL-10 |
| `go/ast` `go/build` `go/build/constraint` `go/constant` `go/doc` `go/doc/comment` `go/format` `go/importer` `go/parser` `go/printer` `go/scanner` `go/token` `go/types` `go/types/exportdata` `go/version` `go/analysis` | Tools that make or change code | GO-BLD-02 |
| `image` `image/color` `image/color/palette` `image/draw` `image/gif` `image/jpeg` `image/png` `mime` `mime/multipart` `mime/quotedprintable` | Small picture with very large sides; kind of a file taken as sent | GO-FIL-03, 10, 13 |
| `testing` `testing/cryptotest` `testing/fstest` `testing/iotest` `testing/quick` `testing/slogtest` `testing/synctest` `net/http/httptest` | Belongs in tests, not in the product | GO-LOG-01, GO-BLD-01 |
| `simd` `simd/archsimd` `uuid` | New (Go 1.26 and 1.27); needs a processor or version that a plant computer may not have | GO-OLD-04, GO-UNS-06 |

## TinyGo

| Package | Risk | What to test |
|---|---|---|
| `machine` `device` `runtime/interrupt` `runtime/volatile` `machine/usb` | Shared with an interrupt; interrupt that waits; pin without a known state; no watchdog | GO-TNY-01 to 06 |
| `tinygo.org/x/drivers`, `tinygo.org/x/bluetooth`, `tinygo.org/x/drivers/netlink` | Wi-Fi password in the code; sensor that does not answer | GO-TNY-04, GO-PRT-11, GO-TLS-01 |

## Settings of the running program (GODEBUG)

| Setting | Risk | What to test |
|---|---|---|
| `tls10server` `tlsrsakex` `tls3des` `tlssha1` `tlsmaxrsasize` `tlsunsafeekm` `tlsauth` `tlskex` `tlsmlkem` `tlssecpmlkem` `tlskyber` `tlsdemote256ecc` `tlsechgrease` `tlssigalgscert` `tlsupki` `x509keypairleaf` | Brings back weaker TLS of an older version | GO-OLD-03, GO-TLS-02, 04 |
| `x509sha1` `x509negativeserial` `x509rsacrt` `x509sha256skid` `x509usefallbackroots` `x509usepolicies` `x509sslcertoverrideplatform` `rsa1024min` | Accepts certificates and keys that Go refuses now | GO-OLD-03, GO-CRY-08 |
| `zipinsecurepath` `tarinsecurepath` `winsymlink` `winreadlinkvolume` `embedfollowsymlinks` `execerrdot` | File names and programs from places that others can write | GO-OLD-03, GO-FIL-02, GO-CMD-04 |
| `http2client` `http2server` `http2debug` `httplaxcontentlength` `httpmuxgo121` `httpcookiemaxnum` `httpservecontentkeepheaders` `httpservecontentmaxranges` `httptransportcancelrequest` `multipartmaxheaders` `multipartmaxparts` `multipartfiles` `urlmaxqueryparams` `urlstrictcolons` `htmlmetacontenturlescape` `jstmpllitinterp` | Limit or check for requests is off; http2debug=2 writes headers with keys to the log | GO-OLD-03, GO-WEB-02, GO-SEC-02 |
| `netdns` `netedns0` `multipathtcp` `netmarshal` | Names are looked up in another way than on the test computer | Test with the network of the plant |
| `panicnil` `asynctimerchan` `randautoseed` `randseednop` `gotypesalias` `dataindependenttiming` `cryptocustomrand` `fips140` `fips140ems` | Old behavior of panic, timers and random numbers | GO-OLD-03, GO-TIM-07, 08, GO-CRY-04 |
| `containermaxprocs` `updatemaxprocs` `decoratemappings` `tracebacklabels` `gctrace` `schedtrace` `madvdontneed` `cgocheck` `checkptr` `invalidptr` `allocfreetrace` `asyncpreemptoff` | Fewer or more processors than thought; checks of cgo off; output for tests | GO-RUN-01, 02 |
| `allowmultiplevcs` `gocachehash` `gocachetest` `gocacheverify` `gotestjsonbuildtext` `installgoroot` | Only for the go command; does not belong on a plant computer | Ask why it is set |

## Settings of the go command

| Setting | Risk | What to test |
|---|---|---|
| `GOFLAGS` `GOINSECURE` `GONOSUMCHECK` `GONOSUMDB` `GONOPROXY` `GOPRIVATE` `GOSUMDB` `GOPROXY` `GOVCS` `GOAUTH` | Module comes without a check, or its name goes to others | GO-PKG-05, 10, 11 |
| `GO111MODULE` `GOPATH` `GOTOOLCHAIN` `GOEXPERIMENT` `GOFIPS140` `GOWORK` `GOROOT` `GOBIN` `GOCACHE` `GOMODCACHE` `GOENV` | Other version or folder than the one that was tested | GO-PKG-09, GO-BLD-04, 07 |
| `CGO_ENABLED` `CGO_CFLAGS` `CGO_CPPFLAGS` `CGO_CXXFLAGS` `CGO_LDFLAGS` `CC` `CXX` | Protection of the C compiler is switched off | `defect-testing:c` |
| `GOOS` `GOARCH` `GOARM` `GOARM64` `GOAMD64` `GO386` `GOMIPS` `GOMIPS64` `GOPPC64` `GORISCV64` `GOWASM` | Decides the size of int, the order of bytes and which files count; the wrong one does not start on the controller | GO-NUM-16, GO-CON-08, GO-OLD-04, 07 |
| `GOGC` `GOMEMLIMIT` `GOMAXPROCS` `GODEBUG` `GOTRACEBACK` `GORACE` `GOCOVERDIR` | Memory fills up; program shows its inside when it ends | GO-RUN-01, 02, GO-OLD-03 |
| `-ldflags`, `-X`, `-s -w`, `-trimpath`, `-race`, `-tags`, `-gcflags`, `-buildmode`, `-mod=mod`, `-buildvcs=false`, `-insecure` | Secret in the program; test build in the plant; nobody knows which source it came from | GO-SEC-05, GO-BLD-01, 07, GO-BIN-03 to 05, GO-PKG-05 |

## Module and build files

| Element | Risk | What to test |
|---|---|---|
| `module` `go` `toolchain` `require` `replace` `exclude` `retract` `tool` `ignore` `godebug` `use` | Old version, other source than the name says, version taken back | GO-OLD-01, 03, GO-PKG-01 to 08 |
| `go.mod`, `go.sum`, `go.work`, `go.work.sum`, `vendor/modules.txt` | Missing entries; folder and list differ | GO-PKG-03, 04, 06, 08 |
| `Godeps.json`, `Gopkg.toml`, `Gopkg.lock`, `glide.yaml`, `glide.lock`, `vendor.json`, `vendor.conf` | Tools that nobody repairs any more | GO-PKG-09 |
| `Makefile`, `Dockerfile`, `.goreleaser.yml`, `.github/workflows`, `.gitlab-ci.yml`, `Jenkinsfile`, `magefile.go`, `Taskfile.yml` | Downloads and starts something; runs as root; old base image | GO-BLD-02 to 04, 08, GO-PKG-05, 06 |
| `.golangci.yml`, `staticcheck.conf` | Checks that are switched off | GO-BLD-05; ask why each one is off |
| `systemd unit`, `init script` | Nothing starts the gateway again after a crash | GO-RUN-02, GO-SAF-03, GO-BLD-03 |

## Plant, device and bus libraries

| Package | Risk | What to test |
|---|---|---|
| `github.com/goburrow/modbus`, `github.com/grid-x/modbus`, `github.com/simonvetter/modbus`, `github.com/otfabric/go-modbus`, `github.com/tbrandon/mbserver`, `github.com/things-go/go-modbus`, `github.com/wz2b/modbus` | No login at all; one connection for several goroutines; late answer taken for the new one; off by one | GO-PRT-03, 04, 07, 09, 11, 12, GO-SCD-01, 02 |
| `github.com/gopcua/opcua`, `github.com/awcullen/opcua`, `github.com/konimarti/opc` | Security None; status of each value is ignored | GO-PRT-01, 02, GO-SCD-03 |
| `github.com/robinson/gos7`, `github.com/danomagnum/gologix`, `github.com/loki-os/go-ethernet-ip` | Writes and stops a controller without a login | GO-PRT-03, GO-SCD-09, GO-SAF-01 |
| `github.com/alexbeltran/gobacnet`, `github.com/ulbios/bacnet`, `github.com/absmach/bacnet`, `github.com/vapourismo/knx-go` | Everybody in the network can write | GO-PRT-03, GO-SAF-02 |
| `github.com/riclolsen/go-iecp5`, `github.com/thinkgos/go-iecp5`, `github.com/wendy512/go-iecp5`, `github.com/apache/plc4x/plc4go` | Telecontrol without a login; select before operate; time of the value | GO-PRT-03, 07, GO-SCD-03, 07 |
| `github.com/eclipse/paho.mqtt.golang`, `github.com/eclipse/paho.golang`, `github.com/mochi-mqtt/server`, `github.com/wind-c/comqtt`, `github.com/nats-io/nats.go`, `github.com/nats-io/nats-server`, `github.com/segmentio/kafka-go`, `github.com/IBM/sarama`, `github.com/rabbitmq/amqp091-go` | No TLS or login; command stays with the broker; token is not looked at; no last will | GO-PRT-05, 06, 08, 13, GO-SCD-05, 07 |
| `github.com/gosnmp/gosnmp`, `github.com/influxdata/go-syslog`, `github.com/beevik/ntp` | Community public or private; answer without a check | GO-PRT-07, 10 |
| `github.com/tarm/serial`, `go.bug.st/serial`, `github.com/goburrow/serial`, `github.com/jacobsa/go-serial` | No time limit; bytes of the last answer are still there | GO-PRT-11, 12 |
| `github.com/brutella/can`, `go.einride.tech/can`, `github.com/go-daq/canbus`, `github.com/brutella/hap` | Any station can send any message | GO-PRT-07, GO-SCD-01 |
| `github.com/stianeikeland/go-rpio`, `github.com/warthog618/go-gpiocdev`, `periph.io/x`, `gobot.io/x/gobot` | Pin keeps its state when the program ends | GO-SAF-03, 05, GO-TNY-05 |
| `github.com/edgexfoundry`, `github.com/influxdata/telegraf`, `github.com/kubeedge/kubeedge`, `github.com/redpanda-data/benthos`, `go.thethings.network/lorawan-stack`, `github.com/chirpstack` | Gateway that writes to devices; settings decide who may | GO-SCD-01 to 10, GO-ACC-01 |

## Web, data and service libraries

| Package | Risk | What to test |
|---|---|---|
| `github.com/gin-gonic/gin`, `github.com/labstack/echo`, `github.com/gofiber/fiber`, `github.com/valyala/fasthttp`, `github.com/go-chi/chi`, `github.com/gorilla/mux`, `github.com/julienschmidt/httprouter`, `github.com/beego/beego`, `github.com/kataras/iris` | Handler goes on after Abort; request is used after the answer; trusts every proxy; debug mode | GO-WEB-01 to 18, GO-ACC-01, 10 |
| `google.golang.org/grpc`, `google.golang.org/protobuf`, `github.com/golang/protobuf`, `connectrpc.com/connect` | No TLS; no check of the caller; field that was not sent is 0 | GO-NET-12, 13, GO-JSN-01 |
| `github.com/gorilla/websocket`, `github.com/coder/websocket`, `nhooyr.io/websocket`, `golang.org/x/net` | Every origin; two goroutines write at the same time | GO-WEB-13, GO-PRT-09, GO-NET-06 |
| `github.com/golang-jwt/jwt`, `github.com/dgrijalva/jwt-go`, `github.com/square/go-jose`, `github.com/go-jose/go-jose`, `github.com/coreos/go-oidc`, `golang.org/x/oauth2` | Signature, method or end is not checked | GO-ACC-04, 05, 07 |
| `gorm.io/gorm`, `github.com/jinzhu/gorm`, `github.com/jmoiron/sqlx`, `github.com/jackc/pgx`, `github.com/lib/pq`, `github.com/go-sql-driver/mysql`, `github.com/mattn/go-sqlite3`, `modernc.org/sqlite`, `github.com/microsoft/go-mssqldb`, `go.etcd.io/bbolt` | Text becomes a condition; changes all rows; TLS off | GO-SQL-01 to 11 |
| `go.mongodb.org/mongo-driver`, `github.com/influxdata/influxdb-client-go`, `github.com/influxdata/influxdb`, `github.com/redis/go-redis`, `github.com/elastic/go-elasticsearch` | Query built from text | GO-INJ-05, GO-SEC-01 |
| `gopkg.in/yaml`, `github.com/goccy/go-yaml`, `sigs.k8s.io/yaml`, `github.com/BurntSushi/toml`, `github.com/pelletier/go-toml`, `github.com/spf13/viper`, `github.com/fxamacker/cbor`, `github.com/vmihailenco/msgpack` | Missing or misspelled setting becomes 0 without a word | GO-JSN-01, 04, GO-SCD-02 |
| `golang.org/x/crypto`, `github.com/pkg/sftp`, `github.com/gliderlabs/ssh`, `github.com/jlaffaye/ftp`, `github.com/pin/tftp`, `github.com/go-ldap/ldap` | Key of the server is not checked; login without TLS; search built from text | GO-TLS-05, GO-ACC-09, 11, GO-INJ-04, GO-CRY-07, 13 |
| `github.com/sirupsen/logrus`, `go.uber.org/zap`, `github.com/rs/zerolog`, `k8s.io/klog`, `github.com/golang/glog`, `gopkg.in/natefinch/lumberjack`, `go.opentelemetry.io/otel` | Secret in the log; Fatal ends the program | GO-SEC-02, GO-LOG-02, 05 |
| `github.com/dop251/goja`, `github.com/robertkrimen/otto`, `github.com/traefik/yaegi`, `github.com/yuin/gopher-lua`, `github.com/expr-lang/expr`, `github.com/Knetic/govaluate`, `go.starlark.net`, `github.com/tetratelabs/wazero`, `github.com/google/cel-go` | Runs text of others | GO-RFL-03 |
| `github.com/spf13/cobra`, `github.com/urfave/cli`, `github.com/fsnotify/fsnotify`, `github.com/robfig/cron`, `github.com/google/uuid`, `github.com/pkg/errors`, `github.com/stretchr/testify`, `golang.org/x/sync`, `golang.org/x/time`, `golang.org/x/exp`, `golang.org/x/text`, `golang.org/x/tools`, `golang.org/x/mod`, `golang.org/x/term` | Job that runs twice or not at all; wrapped errors; test library in the product | GO-TIM-09, GO-ERR-08, GO-BLD-01 |
| `golang.org/x/sys`, `github.com/ebitengine/purego`, `github.com/kardianos/service` | Direct calls into the system | GO-UNS-01 to 03, GO-RFL-02 |
| `k8s.io/client-go`, `github.com/docker/docker`, `github.com/containerd/containerd`, `github.com/libvirt/libvirt-go` | Rights over all containers or machines | GO-ACC-01, GO-CMD-01, then the container skill |
| `github.com/sashabaranov/go-openai`, `github.com/openai/openai-go`, `github.com/anthropics/anthropic-sdk-go`, `github.com/tmc/langchaingo`, `github.com/ollama/ollama`, `github.com/mark3labs/mcp-go`, `github.com/modelcontextprotocol/go-sdk` | Text of a model becomes a command, a file name or a setpoint | GO-SAF-12, GO-SEC-01, then `testing:ai-agent` |
