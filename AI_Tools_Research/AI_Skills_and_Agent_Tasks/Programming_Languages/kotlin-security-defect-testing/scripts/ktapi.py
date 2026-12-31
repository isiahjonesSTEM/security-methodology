"""What functions of Kotlin, Java, Android and common libraries mean for the checks: where outside data enters, what makes it harmless, what changes a plant."""
import re

# web = a request to a server of the program, net = answer or raw data of the network, msg = broker or push, device = controller, sensor, Bluetooth, NFC, USB,
# app = another app on the phone, page = a page in a web view, stdin, user = typed by the person at the screen, file, args, env, db
FAR = frozenset({"web", "net", "msg", "device", "app", "page", "stdin", "udp"})
WIDE = FAR | {"file", "args", "env", "user"}
PEOPLE = frozenset({"web", "msg", "app", "page", "stdin"})
SOURCE_CALL, SOURCE_PROP = {}, {}


def source(label, names, prefix="", table=SOURCE_CALL):
    for n in names.split():
        table[prefix + n] = label


# ---- requests to a server of the program
source("web", "receive receiveNullable receiveText receiveParameters receiveMultipart receiveStream receiveChannel", "io.ktor.server.request.")
source("web", "readText readBytes readReason", "io.ktor.websocket.")
for _c in ("io.ktor.server.routing.RoutingCall.", "io.ktor.server.application.ApplicationCall.", "io.ktor.server.application.PipelineCall.", "io.ktor.server.routing.RoutingPipelineCall."):
    source("web", "parameters pathParameters queryParameters", _c, SOURCE_PROP)
for _c in ("io.ktor.server.routing.RoutingRequest.", "io.ktor.server.request.ApplicationRequest.", "io.ktor.server.request.PipelineRequest.", "io.ktor.server.routing.RoutingPipelineRequest."):
    source("web", "queryParameters headers cookies rawQueryParameters", _c, SOURCE_PROP)
source("web", "uri queryString header userAgent path", "io.ktor.server.request.")
source("web", "getParameter getParameterValues getParameterMap getHeader getHeaders getQueryString getRequestURI getPathInfo getInputStream getReader getCookies getPart getParts", "jakarta.servlet.http.HttpServletRequest.")
source("web", "getParameter getParameterValues getParameterMap getInputStream getReader", "jakarta.servlet.ServletRequest.")
source("web", "getParameter getHeader getQueryString getInputStream getReader getCookies", "javax.servlet.http.HttpServletRequest.")
source("web", "getOriginalFilename getBytes getInputStream", "org.springframework.web.multipart.MultipartFile.")
source("web", "getPayload", "org.springframework.web.socket.TextMessage.")
SOURCE_ANNO = {"RequestParam": "web", "PathVariable": "web", "RequestBody": "web", "RequestHeader": "web", "CookieValue": "web", "ModelAttribute": "web", "RequestPart": "web", "MatrixVariable": "web", "QueryParam": "web", "PathParam": "web",
               "HeaderParam": "web", "FormParam": "web", "Payload": "msg", "P": "", "BodyParam": "web"}
SOURCE_ANNO.pop("P")

# ---- answers of the network
source("net", "string bytes charStream byteStream source byteString", "okhttp3.ResponseBody.")
source("net", "header headers", "okhttp3.Response.")
source("net", "body bodyNullable", "io.ktor.client.call.")
source("net", "bodyAsText readBytes readRawBytes bodyAsChannel bodyAsBytes", "io.ktor.client.statement.")
source("net", "body errorBody", "retrofit2.Response.")
source("net", "getInputStream", "java.net.Socket.")
source("net", "getInputStream getHeaderField getContentType getContent getErrorStream", "java.net.URLConnection.")
source("net", "getInputStream getHeaderField getErrorStream", "java.net.HttpURLConnection.")
source("net", "getInputStream", "javax.net.ssl.HttpsURLConnection.")
source("net", "openStream", "java.net.URL.")
source("net", "body", "java.net.http.HttpResponse.")
source("udp", "getData", "java.net.DatagramPacket.")
source("net", "openReadChannel", "io.ktor.network.sockets.")

# ---- brokers and push
source("msg", "getPayload toString", "org.eclipse.paho.client.mqttv3.MqttMessage.")
source("msg", "getPayload toString", "org.eclipse.paho.mqttv5.common.MqttMessage.")
source("msg", "getPayloadAsBytes getPayload getTopic", "com.hivemq.client.mqtt.mqtt5.message.publish.Mqtt5Publish.")
source("msg", "getPayloadAsBytes getPayload getTopic", "com.hivemq.client.mqtt.mqtt3.message.publish.Mqtt3Publish.")
source("msg", "getData getNotification getRawData", "com.google.firebase.messaging.RemoteMessage.")
source("msg", "value key", "org.apache.kafka.clients.consumer.ConsumerRecord.")

# ---- controllers, sensors, Bluetooth, NFC, USB and serial
source("device", "getValue getIntValue getFloatValue getStringValue", "android.bluetooth.BluetoothGattCharacteristic.")
source("device", "getValue", "android.bluetooth.BluetoothGattDescriptor.")
source("device", "getInputStream", "android.bluetooth.BluetoothSocket.")
source("device", "getBytes getManufacturerSpecificData getServiceData getDeviceName", "android.bluetooth.le.ScanRecord.")
source("device", "getName getAlias", "android.bluetooth.BluetoothDevice.")
source("device", "getPayload getId", "android.nfc.NdefRecord.")
source("device", "getRecords toByteArray", "android.nfc.NdefMessage.")
source("device", "getNdefMessage getCachedNdefMessage", "android.nfc.tech.Ndef.")
source("device", "transceive", "android.nfc.tech.IsoDep.")
source("device", "transceive", "android.nfc.tech.NfcA.")
source("device", "transceive readBlock", "android.nfc.tech.MifareClassic.")
source("device", "transceive readPages", "android.nfc.tech.MifareUltralight.")
source("device", "read observe", "com.juul.kable.Peripheral.")
source("device", "getValue", "no.nordicsemi.android.ble.data.Data.")
source("device", "getInputStream", "com.fazecast.jSerialComm.SerialPort.")
source("device", "readMultipleRegisters readInputRegisters readCoils readInputDiscretes readWriteMultipleRegisters", "com.ghgande.j2mod.modbus.facade.AbstractModbusMaster.")
source("device", "getValue toShort toUnsignedShort toBytes", "com.ghgande.j2mod.modbus.procimg.InputRegister.")
source("device", "readHoldingRegisters readInputRegisters readCoils readDiscreteInputs", "com.digitalpetri.modbus.client.ModbusTcpClient.")
source("device", "readValue readValues readValuesAsync readValueAsync", "org.eclipse.milo.opcua.sdk.client.OpcUaClient.")
source("device", "getInteger getFloat getDouble getString getBoolean getLong getShort getObject", "org.apache.plc4x.java.api.messages.PlcReadResponse.")
source("device", "rawValue displayValue", "com.google.mlkit.vision.barcode.common.Barcode.")
source("device", "getRawValue getDisplayValue", "com.google.mlkit.vision.barcode.common.Barcode.")
source("device", "getContents", "com.journeyapps.barcodescanner.ScanIntentResult.")

# ---- another app on the phone
source("app", "getStringExtra getIntExtra getLongExtra getDoubleExtra getFloatExtra getBooleanExtra getByteArrayExtra getParcelableExtra getSerializableExtra getExtras getData getDataString getAction getClipData getStringArrayListExtra getStringArrayExtra getParcelableArrayListExtra getBundleExtra", "android.content.Intent.")
source("app", "getReferrer getCallingPackage", "android.app.Activity.")
source("app", "getInputExtras", "android.app.RemoteInput.")

# ---- the person at the screen
source("user", "getText", "android.widget.EditText.")
source("user", "getText", "com.google.android.material.textfield.TextInputEditText.")
source("user", "getText", "android.widget.TextView.")
source("stdin", "readLine readln readlnOrNull", "kotlin.io.")

# ---- files, environment
source("zip", "getName", "java.util.zip.ZipEntry.")
source("zip", "getName", "java.util.jar.JarEntry.")
source("zip", "getName", "org.apache.commons.compress.archivers.ArchiveEntry.")
source("zip", "getName", "org.apache.commons.compress.archivers.tar.TarArchiveEntry.")
source("env", "getenv getProperty", "java.lang.System.")
source("file", "readText readBytes readLines useLines forEachLine inputStream bufferedReader reader", "kotlin.io.")
source("file", "readText readLines readBytes", "kotlin.io.path.")
source("file", "readAllBytes readAllLines readString lines newInputStream", "java.nio.file.Files.")
source("db", "getString getInt getLong getDouble getObject getBytes", "java.sql.ResultSet.")
source("db", "getString getInt getLong getDouble getBlob getFloat", "android.database.Cursor.")

source("web", "originalFileName", "io.ktor.http.content.PartData.FileItem.", SOURCE_PROP)
source("web", "originalFileName value provider", "io.ktor.http.content.PartData.", SOURCE_PROP)
source("web", "value", "io.ktor.http.content.PartData.FormItem.", SOURCE_PROP)
for _t in (SOURCE_CALL,):                           # name instead of getName(), when the library is not known here
    for _k in list(_t):
        _a, _b = _k.rsplit(".", 1)
        if re.match(r"get[A-Z]", _b):
            SOURCE_PROP.setdefault(f"{_a}.{_b[3].lower()}{_b[4:]}", _t[_k])

# parameters of functions that others call: name of the function -> which parameter holds outside data
PARAMS = {"onReceive": {1: "app"}, "onNewIntent": {0: "app"}, "onActivityResult": {2: "app"}, "onStartCommand": {0: "app"}, "onBind": {0: "app"}, "onHandleIntent": {0: "app"}, "messageArrived": {0: "msg", 1: "msg"}, "onMessageReceived": {0: "msg"},
          "onMessage": {0: "msg", 1: "msg"}, "handleTextMessage": {1: "msg"}, "onCharacteristicRead": {2: "device"}, "onCharacteristicChanged": {1: "device", 2: "device"}, "onDescriptorRead": {3: "device"}, "onNewData": {0: "device"},
          "onDataReceived": {0: "device", 1: "device"}, "processCommandApdu": {0: "device"}, "onTagDiscovered": {0: "device"}, "onScanResult": {1: "device"}, "query": {0: "app", 2: "app", 3: "app", 4: "app"}, "openFile": {0: "app"},
          "insert": {0: "app", 1: "app"}, "delete": {0: "app", 1: "app", 2: "app"}, "update": {0: "app", 1: "app", 2: "app"}, "call": {0: "app", 1: "app", 2: "app"}, "onCharacteristicWriteRequest": {6: "device"}, "onServiceResolved": {0: "net"},
          "channelRead0": {1: "net"}, "channelRead": {1: "net"}, "shouldInterceptRequest": {1: "page"}, "shouldOverrideUrlLoading": {1: "page"}, "onJsAlert": {2: "page"}}
# functions that fill a buffer: name -> (which argument, label; None = what the stream itself holds)
BUFFER = {"java.io.InputStream.read": (0, None), "java.io.DataInputStream.readFully": (0, None), "java.io.DataInputStream.read": (0, None), "com.fazecast.jSerialComm.SerialPort.readBytes": (0, "device"),
          "com.hoho.android.usbserial.driver.UsbSerialPort.read": (0, "device"), "java.net.DatagramSocket.receive": (0, "udp"), "android.hardware.usb.UsbDeviceConnection.bulkTransfer": (1, "device"), "java.io.BufferedInputStream.read": (0, None),
          "java.nio.channels.SocketChannel.read": (0, "net"), "android.nfc.tech.MifareUltralight.transceive": (9, "device")}
# { ... } that are run at once: how the value comes in, and what comes back
SCOPE = {"let": ("it", "value"), "also": ("it", "self"), "run": ("this", "value"), "apply": ("this", "self"), "with": ("this", "value"), "use": ("it", "value"), "takeIf": ("it", "self"), "takeUnless": ("it", "self"), "useLines": ("it", "value"), "buildString": ("this", "value")}
ITERATE = {"forEach": "", "forEachIndexed": "", "onEach": "self", "map": "value", "mapNotNull": "value", "mapIndexed": "value", "flatMap": "value", "filter": "self", "filterNot": "self", "filterIndexed": "self", "filterNotNull": "self", "any": "", "all": "", "none": "", "count": "",
           "first": "self", "firstOrNull": "self", "find": "self", "last": "self", "lastOrNull": "self", "single": "self", "singleOrNull": "self", "takeWhile": "self", "dropWhile": "self", "sortedBy": "self", "sortedByDescending": "self", "groupBy": "self", "associateBy": "self",
           "associate": "value", "associateWith": "value", "sumOf": "value", "maxOf": "value", "minOf": "value", "maxByOrNull": "self", "minByOrNull": "self", "maxBy": "self", "minBy": "self", "fold": "value", "reduce": "value", "joinToString": "value", "partition": "self",
           "distinctBy": "self", "collect": "", "collectLatest": "", "repeat": "", "forEachLine": "", "removeIf": "", "removeAll": "", "transform": "value", "mapLatest": "value", "flatMapLatest": "value", "chunked": "value", "windowed": "value", "consumeEach": ""}
KEEP = {"withContext", "coroutineScope", "supervisorScope", "withTimeout", "withTimeoutOrNull", "runBlocking", "async", "runCatching", "synchronized", "withLock", "lazy", "remember", "transaction", "newSuspendedTransaction", "withPermit", "getOrElse", "ifEmpty", "ifBlank", "getOrPut",
        "suspendCoroutine", "suspendCancellableCoroutine", "callbackFlow", "flow", "channelFlow", "measureTimedValue", "withTransaction", "recoverCatching", "recover", "fold", "mapCatching", "memScoped", "usePinned"}
# { ... } that gets outside data by the name of the function
PICKS = {"onMessage": "msg", "subscribeWith": "msg"}

NEVER = re.compile(r"^(kotlin\.(collections\.(indexOf\w+|lastIndexOf\w*|binarySearch\w*|count|size|isEmpty|isNotEmpty|contains|indexOf|containsKey)|text\.(indexOf\w*|lastIndexOf\w*|isEmpty|isNotEmpty|isBlank|isNotBlank|isNullOrBlank|isNullOrEmpty|contains|startsWith|endsWith|matches|indexOf|toBoolean\w*|equals)|Any\.(hashCode|equals)|String\.(equals|hashCode))|java\.io\.File\.(exists|delete|length|isFile|isDirectory|mkdirs?|canRead|createNewFile)|java\.util\.UUID\.randomUUID)$")
HASHES = re.compile(r"(MessageDigest\.(digest|isEqual)|Mac\.doFinal|\.hashCode|Signature\.(sign|verify)|\.(insert|update|delete|save|insertAndGetId|execSQL)$|SecureRandom)")
PASS = re.compile(r"^(kotlin\.|kotlinx\.(serialization|io|coroutines\.flow)|com\.ghgande\.j2mod\.modbus\.procimg|org\.eclipse\.(milo\.opcua\.stack\.core\.types\.builtin|paho\.\S+\.MqttMessage)|java\.(lang\.(String|StringBuilder|Integer|Long|Double|Float|Boolean|Byte|Short|Character|Math)|net\.(URL|URI|URLDecoder|URLEncoder|InetAddress|InetSocketAddress)|io\.|nio\.|util\.(Base64|zip|Scanner|Arrays|Objects|Optional|Locale)|math\.|text\.|time\.)|org\.json\.|com\.google\.gson\.|com\.fasterxml\."
                  r"|com\.squareup\.moshi|okio\.|android\.(net\.Uri|os\.(Bundle|BaseBundle)|content\.(Intent|ComponentName)|text\.|util\.(Base64|JsonReader)|nfc\.)|androidx\.core\.(net|os|content)|io\.ktor\.(http|util)|org\.springframework\.http|org\.apache\.commons|(toString|copy|trim|format|get|getOrNull|first|firstOrNull|toList|getValue|decodeFromString|fromJson|readValue|parse|of|from|valueOf|parseToJsonElement|toByteArray|component\d|toDomain|toModel|toEntity|asString|asJsonObject|to[A-Z]\w*)$)")
# what a function makes harmless
CLEANS = {"java.net.URLEncoder.encode": "url path html crlf log sql", "android.net.Uri.encode": "url path html crlf", "android.text.TextUtils.htmlEncode": "html", "android.text.Html.escapeHtml": "html", "io.ktor.server.html.escape": "html", "escapeHTML": "html", "escapeHtml4": "html",
          "org.apache.commons.text.StringEscapeUtils.escapeHtml4": "html", "org.jsoup.Jsoup.clean": "html", "org.springframework.web.util.HtmlUtils.htmlEscape": "html", "encodeURLParameter": "url path html crlf", "encodeURLPath": "url html crlf", "encodeURLPathPart": "url path html crlf",
          "java.util.regex.Pattern.quote": "regex", "kotlin.text.Regex.Companion.escape": "regex", "android.database.DatabaseUtils.sqlEscapeString": "sql", "org.json.JSONObject.quote": "js json html", "java.util.Base64.Encoder.encodeToString": "html url path crlf log sql js json cmd",
          "encodeToString": "json", "lastPathSegment": "", "getName": "path", "toHexString": "all", "toUUID": "all", "java.util.UUID.fromString": "all", "java.net.InetAddress.getByName": "cmd crlf", "getFileName": "path"}
CHECKS = {"android.webkit.URLUtil.isHttpsUrl": (0, "scheme"), "android.text.TextUtils.isDigitsOnly": (0, "all")}
# functions of Java that can give null, and what it means
MAYBE = {"java.io.File.listFiles": "listFiles gives null when the folder is missing or closed", "java.io.File.list": "list gives null when the folder is missing", "java.io.File.getParentFile": "a file without a folder in its name has no parentFile", "java.io.File.getParent": "a file without a folder in its name has no parent",
         "java.io.BufferedReader.readLine": "readLine gives null at the end", "java.lang.System.getenv": "the environment variable may be missing", "java.lang.System.getProperty": "the property may be missing", "java.lang.Class.getResource": "the resource may be missing",
         "java.lang.Class.getResourceAsStream": "the resource may be missing", "java.lang.ClassLoader.getResourceAsStream": "the resource may be missing", "java.net.URLConnection.getHeaderField": "the header may be missing", "java.net.HttpURLConnection.getErrorStream": "there is no error stream without an error",
         "java.sql.ResultSet.getString": "the column can hold NULL", "java.sql.ResultSet.getTimestamp": "the column can hold NULL", "java.sql.ResultSet.getObject": "the column can hold NULL", "jakarta.servlet.http.HttpServletRequest.getHeader": "the header may be missing",
         "jakarta.servlet.ServletRequest.getParameter": "the parameter may be missing", "jakarta.servlet.http.HttpServletRequest.getParameter": "the parameter may be missing", "javax.servlet.http.HttpServletRequest.getParameter": "the parameter may be missing", "java.util.Properties.getProperty": "the property may be missing",
         "org.springframework.web.multipart.MultipartFile.getOriginalFilename": "the sender can leave the name out", "java.util.Queue.poll": "poll gives null when the queue is empty", "java.util.concurrent.BlockingQueue.poll": "poll gives null when nothing came in time", "java.util.Map.get": "the key may be missing",
         "android.bluetooth.BluetoothGattCharacteristic.getValue": "the value is null before the first read", "android.bluetooth.BluetoothGatt.getService": "the device may not have this service", "android.bluetooth.BluetoothGattService.getCharacteristic": "the device may not have this characteristic",
         "android.bluetooth.BluetoothAdapter.getDefaultAdapter": "a device without Bluetooth has no adapter", "android.bluetooth.BluetoothManager.getAdapter": "a device without Bluetooth has no adapter", "android.bluetooth.BluetoothDevice.getName": "a device without a name, or a missing permission", "android.nfc.NfcAdapter.getDefaultAdapter": "a device without NFC has no adapter",
         "android.bluetooth.BluetoothGattCharacteristic.getIntValue": "the value can be too short", "android.bluetooth.BluetoothDevice.connectGatt": "", "android.webkit.WebView.getUrl": "no page is loaded yet", "android.content.Intent.getExtras": "an Intent without extras", "android.database.Cursor.getString": "the column can hold NULL",
         "java.util.concurrent.atomic.AtomicReference.get": "nobody has set it yet", "java.lang.Throwable.getMessage": "an exception can have no message", "java.net.URI.getHost": "an address without a host", "java.net.URI.getQuery": "an address without a query"}
MAYBE = {k: v for k, v in MAYBE.items() if v}
MAYBE.update({"android.bluetooth.BluetoothDevice.getUuids": "nobody has asked the device for its services yet", "android.bluetooth.BluetoothDevice.getAlias": "a device without another name",
              "android.bluetooth.le.ScanRecord.getDeviceName": "the device does not send a name", "android.bluetooth.le.ScanRecord.getServiceUuids": "the device does not send services",
              "android.bluetooth.le.ScanRecord.getServiceData": "the device does not send data", "android.bluetooth.le.ScanRecord.getManufacturerSpecificData": "the device does not send data of a maker",
              "android.content.Context.getExternalFilesDir": "the storage is not there", "android.content.Context.getExternalCacheDir": "the storage is not there",
              "android.location.LocationManager.getLastKnownLocation": "no place is known yet", "android.nfc.tech.IsoDep.get": "the tag is of another kind", "android.nfc.tech.Ndef.get": "the tag is of another kind",
              "android.nfc.tech.NfcA.get": "the tag is of another kind", "android.nfc.tech.NfcV.get": "the tag is of another kind", "android.nfc.tech.MifareClassic.get": "the tag is of another kind",
              "android.nfc.tech.MifareUltralight.get": "the tag is of another kind", "android.nfc.tech.Ndef.getCachedNdefMessage": "the tag is empty", "android.nfc.tech.Ndef.getNdefMessage": "the tag is empty",
              "android.hardware.usb.UsbManager.openDevice": "no permission, or the device is gone", "android.hardware.usb.UsbManager.getAccessoryList": "nothing is connected",
              "android.hardware.usb.UsbDevice.getSerialNumber": "the device has no number", "android.net.ConnectivityManager.getActiveNetworkInfo": "there is no network",
              "android.net.ConnectivityManager.getActiveNetwork": "there is no network", "android.net.ConnectivityManager.getNetworkCapabilities": "the network is gone",
              "android.content.pm.PackageManager.getLaunchIntentForPackage": "the app is not installed", "android.graphics.BitmapFactory.decodeFile": "it is not a picture",
              "android.graphics.BitmapFactory.decodeStream": "it is not a picture", "android.graphics.BitmapFactory.decodeByteArray": "it is not a picture",
              "android.content.ContentResolver.query": "the other app does not answer", "android.content.ContentResolver.openInputStream": "the other app does not answer",
              "android.content.ContentResolver.openOutputStream": "the other app does not answer", "java.sql.ResultSet.getBytes": "the column can hold NULL", "java.sql.ResultSet.getBlob": "the column can hold NULL",
              "java.sql.ResultSet.getDate": "the column can hold NULL", "java.sql.ResultSet.getBigDecimal": "the column can hold NULL", "java.sql.ResultSet.getArray": "the column can hold NULL",
              "java.net.NetworkInterface.getByName": "there is no such interface", "java.net.NetworkInterface.getHardwareAddress": "an interface without an address",
              "java.security.KeyStore.getCertificate": "the name is not in the store", "java.security.KeyStore.getKey": "the name is not in the store", "java.util.zip.ZipFile.getEntry": "the archive does not hold it",
              "java.util.jar.JarFile.getManifest": "the archive has no manifest", "java.util.jar.JarFile.getJarEntry": "the archive does not hold it", "java.lang.System.console": "started without a terminal",
              "redis.clients.jedis.Jedis.get": "the key may be missing", "redis.clients.jedis.UnifiedJedis.get": "the key may be missing"})


def validator(name):
    """The name of a function that says whether a value is allowed."""
    return re.match(r"(?i)(is|has|are)_?(valid|allowed|safe|known|legal|permitted|authorized|within|in_?range|trusted|supported)|(validate|sanitize|verify|ensure|check|require|assert)([A-Z]\w*)?(Input|Name|Path|Url|Id|Param|Range|Value|Limits?|Setpoint|Tag|Host|File)|is_?(invalid|blocked|forbidden|illegal|unsafe|out_?of)", name or "") is not None


def refusing(name):
    """isInvalid: true means no."""
    return re.match(r"(?i)is_?(invalid|blocked|forbidden|illegal|unsafe|out_?of)|has_?(invalid|illegal)", name or "") is not None


def escaper(name):
    return re.match(r"(?i)(sanitize|escape|quote|clean|encode|normalize|validated|safe)([A-Z_]\w*)?$", name or "") is not None


# ---- plants
EQUIPMENT = re.compile(r"(?i:valve|pump|motor|heater|burner|(?<![a-z])fans?(?![a-z])|compressor|breaker|relay|damper|dos(ing|er)|chlor|actuator|contactor|conveyor|turbine|boiler|chiller|(?<![a-z])vfd|(?<![a-z])drive(?!r)|(?<![a-z])gate(?!way|r)|crane|elevator|mixer|agitator|furnace|pwm|inverter|charger|charge_?point|(?<![a-z])tap_?changer|solenoid|hoist|robot|spindle)")
SENSOR = re.compile(r"(?i:temp(erature)?s?(?!late|orary|file|dir|l)|pressure|(?<![a-z])level(?!s\b|_?DB)|flow_?rate|(?<![a-z])speed|(?<![a-z])rpm|sensor|vibration|humidity|voltage|current(?=$|[A-Z_]*(amps|reading|value))|torque|(?<![a-z])ph\b|setpoint|set_point|(?<![a-z])sp\b|measure(ment|d)|telemetry|reading|register)")
SETPOINT = re.compile(r"(?i)set_?point|target_?(temp|pressure|speed|level|flow|value)|(?<![a-z])sp(?=$|[_A-Z])|desired_?(temp|value|state)|(?<![a-z])limit|threshold|alarm_?(high|low|limit)")
SAFETYWORD = re.compile(r"(?i:interlock|(?<![a-z])trip(?!le|s?\b|_?id|p)|(?<![a-z])e_?stop|emergency|safety(?!_?net)|(?<![a-z])esd|(?<![a-z])sis\b|permissive|guard_?(door|lock)|light_?curtain|relief|over(pressure|temp|speed|current)|(?<![a-z])sil\d?\b|burner_?management|(?<![a-z])bms_?burner|gas_?detect|fire_?(alarm|detect|suppress))")
BYPASS = re.compile(r"(?i)bypass|override_?(interlock|safety|trip|limit|alarm|permissive)|defeat|inhibit|(skip|ignore|disable|suppress|mask|without)_?(all_?)?(interlock|safety|alarm|trip|limit|permissive|protection|estop)|force_?(on|off|output|open|close|start|run|valve|coil)")
PLANTWORD = re.compile(f"{EQUIPMENT.pattern}|{SENSOR.pattern}|{SAFETYWORD.pattern}|(?i:plc|scada|modbus|bacnet|opc_?ua|(?<![a-z])s7|profinet|historian|(?<![a-z])rtu|coil|actuate|plant)")
SECRETWORD = re.compile(r"(?i)(pass(word|wd|phrase|code)|(?<![a-z])pwd|secret|api_?key|access_?key|private_?key|shared_?key|client_?secret|(?<![a-z])token|(?<![a-z])psk|credential|(?<![a-z])pin(?=$|_?code|[A-Z_]))")
# calls that change something on a device or in a plant
WRITES = {}


def writes(kind, names, prefix):
    for n in names.split():
        WRITES[prefix + n] = kind


writes("modbus", "writeCoil writeMultipleCoils writeSingleRegister writeMultipleRegisters maskWriteRegister readWriteMultipleRegisters", "com.ghgande.j2mod.modbus.facade.AbstractModbusMaster.")
writes("modbus", "writeSingleCoil writeMultipleCoils writeSingleRegister writeMultipleRegisters writeSingleCoilAsync writeMultipleCoilsAsync writeSingleRegisterAsync writeMultipleRegistersAsync", "com.digitalpetri.modbus.client.ModbusClient.")
writes("modbus", "writeSingleCoil writeMultipleCoils writeSingleRegister writeMultipleRegisters", "com.digitalpetri.modbus.client.ModbusTcpClient.")
writes("opcua", "writeValue writeValues writeValuesAsync writeValueAsync writeAsync write call callAsync", "org.eclipse.milo.opcua.sdk.client.OpcUaClient.")
writes("plc", "writeRequestBuilder", "org.apache.plc4x.java.api.PlcConnection.")
writes("ble", "writeCharacteristic", "android.bluetooth.BluetoothGatt.")
writes("ble", "write", "com.juul.kable.Peripheral.")
writes("ble", "writeCharacteristic", "no.nordicsemi.android.ble.BleManager.")
writes("usb", "write", "com.hoho.android.usbserial.driver.UsbSerialPort.")
writes("serial", "writeBytes", "com.fazecast.jSerialComm.SerialPort.")
writes("mqtt", "publish", "org.eclipse.paho.client.mqttv3.MqttClient.")
writes("mqtt", "publish", "org.eclipse.paho.client.mqttv3.MqttAsyncClient.")
writes("mqtt", "publish", "org.eclipse.paho.client.mqttv3.IMqttClient.")
writes("mqtt", "publish", "org.eclipse.paho.client.mqttv3.IMqttAsyncClient.")
writes("mqtt", "publish", "org.eclipse.paho.mqttv5.client.MqttClient.")
writes("mqtt", "publish", "org.eclipse.paho.mqttv5.client.MqttAsyncClient.")
WRITE_NAME = re.compile(r"^(write(Single|Multiple)?(Holding)?(Register|Coil|Tag|Point|Value|Property|PresentValue|Variable|Output|DO|AO|Characteristic|Setpoint|Db|Area|Node)s?(Async|Blocking|Sync)?|setpoint|(set|send|change|update|push|apply)(Setpoint|Set[pP]oint|Output|Coil|Register|Relay|Valve|Pump|Motor|Heater|Fan|Breaker|Speed|Command|TargetTemperature|Control|Mode|State|Position|Dose|Charging\w*)\w*"
                        r"|(open|close|start|stop|run|trip|reset|enable|disable|toggle|switch|turn)(On|Off)?(The)?(Valve|Pump|Motor|Heater|Fan|Breaker|Relay|Burner|Conveyor|Drive|Dosing|Door|Gate|Unit|Machine|Output|Boiler|Compressor|Charging|Charger|Plant|Line(?![A-Z]))\w*|(send|execute|issue|dispatch|run)(Control|Plc|Device|Remote)?(Command|Control|Action)s?|actuate\w*|command(Valve|Pump|Unit|Device)|controlPoint|publishCommand|remoteStart\w*|remoteStop\w*|unlock(Connector|Door)\w*)$")
READ_NAME = re.compile(r"^(read|get|fetch|poll|load|query|request|observe)(Holding|Input|Multiple|Single)?(Register|Coil|Tag|Point|Value|Property|PresentValue|Measurement|Sensor|Temperature|Pressure|Level|Flow|Speed|Status|State|Telemetry|Reading|Setpoint)s?\w*$")


STRONG = re.compile(EQUIPMENT.pattern + r"|(?i:set_?point|(?<![a-z])coil|relay|(?<![a-z])dose|charging|target_?temp)")
PLACE = re.compile(r"(?i)modbus|mqtt|opc[._ -]?ua|(?<![a-z])plc4?|scada|bacnet|(?<![a-z])s7(?![a-z])|(?<![a-z])rtu|bluetoothgatt|valve|(?<![a-z])pump|actuator|setpoint|inductiveautomation|baja|ocpp|iec6\d{4}|dlms|interlock|charge_?point|(?<![a-z])tags?\b")


def of_a_plant(u):
    """Does this file speak of machines or their protocols at all?"""
    if u is None:
        return False
    got = getattr(u, "plant_", None)
    if got is None:
        got = u.plant_ = len({m.group(0).lower() for m in PLACE.finditer(u.source)}) > 0 and PLACE.search(re.sub(r"(?i)\btags?\b", "", u.source)) is not None or "inductiveautomation" in u.source
    return got


def writes_plant(c, name, project=None):
    """The kind of plant write of a call, or ''. c is the node of the call."""
    kind = WRITES.get(c.callee)
    if kind == "mqtt":
        text = " ".join(filter(None, (_show(a.x) for a in c.args[:2])))
        return "mqtt" if re.search(r"(?i)cmd|command|/set\b|control|setpoint|/write|actuat", text) or EQUIPMENT.search(text) else ""
    if kind:
        return kind
    if not WRITE_NAME.match(name) or c.callee.startswith(("kotlin.", "java.", "androidx.", "android.")):
        return ""
    words = name + " " + _show(c.fn)
    if STRONG.search(words):
        return "own"
    if re.match(r"(set|change|update|push|apply|enable|disable|switch|toggle|start|stop|turn|reset|open|close|unlock)", name) and not re.search(r"(?i)register|output|command|remote", words):
        return ""
    return "own" if of_a_plant(getattr(getattr(c, "home", None), "unit", None)) else ""


def _show(x):
    from ktmodel import show
    return show(x)
