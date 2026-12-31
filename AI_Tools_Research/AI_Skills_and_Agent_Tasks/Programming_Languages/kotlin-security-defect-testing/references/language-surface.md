# Language surface

Every keyword and language feature of Kotlin 1.0 to 2.5, every public package of its standard library, the packages of Android, the libraries that are common in apps, services and plants, and the settings that change a program, with the risk and what to test. Old versions stay on this page, because equipment in plants still runs them.

`python3 scripts/surface.py PATH` lists what a project uses. `python3 scripts/surface.py --self-check` compares this page and `scripts/libs.txt` with every version of Kotlin on this computer.

## Keywords

| Element | Risk | What to test |
|---|---|---|
| `val` `var` `const` `lateinit` | Value that is read before it is set; changed by two threads; default that looks like a real value | KT-NUL-04, 09, 11, KT-THR-01, KT-CLS-08, 11 |
| `fun` `return` `suspend` `tailrec` `operator` `infix` `inline` `noinline` `crossinline` `reified` | Return leaves more than was meant; function that calls itself without an end; waits on the wrong thread | KT-CTL-04, 08, KT-COR-01, 03, 08 |
| `null` `is` `!is` `as` `as?` | null from Java, a map or another device; cast that throws | KT-NUL-01 to 10, KT-JVA-04, KT-COL-14 |
| `if` `else` `when` `in` `!in` | Unknown state passes without a word; the same condition twice; the wrong way round | KT-CTL-01, 02, 06, 12 |
| `for` `while` `do` `break` `continue` | One step too far; counts down with ..; never ends; lines behind it never run | KT-COL-03 to 05, KT-CTL-07, 11, KT-NET-04 |
| `try` `catch` `finally` `throw` | Nothing is done; the cancel of a coroutine is swallowed; result is hidden | KT-EXC-01 to 08, 14, 16 to 18, KT-COR-09, 11 |
| `class` `interface` `object` `companion` `enum` `annotation` `typealias` `constructor` `init` | Property is used before it is set; one object for the whole app; entry of an enum moves | KT-NUL-11, 12, KT-CLS-01, 08, 09, KT-JSN-13 |
| `data` `value` `inner` `sealed` | Property that equals ignores; secret in toString; new state is taken for an old one | KT-CLS-02 to 05, KT-CTL-02 |
| `get` `set` `field` `by` `delegate` | Property calls itself; made on first use by two threads | KT-CLS-07, KT-THR-09, 14 |
| `this` `super` `it` | Another object than expected | KT-CTL-09 |
| `true` `false` `and` `or` | Both sides are always calculated; brackets are missing | KT-CTL-10, KT-NUM-10 |
| `public` `private` `protected` `internal` `open` `final` `abstract` `override` | Open to Java under another name; class below changes what the constructor uses | KT-JVA-03, KT-NUL-12, KT-FLW-06 |
| `external` `expect` `actual` | Code in C; platforms that behave differently | KT-NAT-04, 05, 09 |
| `package` `import` `file` `out` `where` `vararg` `dynamic` | dynamic switches the type system off in Kotlin/JS | KT-NAT-08 |
| `contract` `typeof` `yield` | contract is a promise that nobody checks; typeof and yield are kept free for later | Read the function that makes the promise |
| `param` `property` `receiver` `setparam` `all` `context` `header` `impl` | Where an annotation counts; a wrong place makes it do nothing. header and impl are the names of expect and actual before 1.2 | KT-JSN-10, KT-NAT-09 |

## Language features

| Element | Risk | What to test |
|---|---|---|
| `string templates` | Outside text becomes part of a statement, command, page or address; the word null | KT-SQL-01, KT-CMD-01, KT-INJ-01, KT-NUL-08, KT-STR-16 |
| `raw strings` | SQL, HTML, scripts and patterns in the program | KT-SQL-01, 03, KT-STR-05, 06 |
| `!!` | Ends the app when the value is missing | KT-NUL-01, 09, 10, KT-WEB-12 |
| `safe calls` | A command is skipped, and nobody learns of it | KT-NUL-07 |
| `elvis operator` | A missing value becomes 0 or false | KT-NUL-06, KT-CTL-05 |
| `lambdas` | Never called; return leaves the function around it; it and this are mixed up | KT-CTL-03, 04, 09 |
| `scope functions` | let, run, with, apply and also: the wrong object is changed; the second way runs too | KT-CTL-05, 09, 13 |
| `extension functions` | Chosen by the written type, not by the real one; hides that a value can be null | Read the call with the real type; KT-NUL-06 |
| `delegated properties` | by lazy without protection; settings read from a map | KT-THR-09, 14, KT-NUL-05 |
| `destructuring` | Values by their place; a new field moves them | KT-CLS-05 |
| `default and named arguments` | Two values of the same type are swapped; Java does not see the default | KT-CLS-06, KT-JVA-08, KT-JSN-01 |
| `operator overloading` | + and [ ] do something else than the reader thinks | Read the operator; KT-NUM-01, KT-COL-09 |
| `ranges` | Counts one too many, or not at all | KT-COL-03, 04, KT-STR-01 |
| `generics` | The type is gone at run time | KT-JVA-04 |
| `coroutines` | Work without an owner; cancel is swallowed; shared data without a lock | KT-COR-01 to 20 |
| `flows` | Values are dropped; flow ends after an error; state that everybody can change | KT-FLW-01 to 12 |
| `labels` | break and return leave another block than meant | KT-CTL-04 |
| `unsigned numbers` | Goes below zero and becomes very large | KT-NUM-16 |
| `value classes` | Compared by content, not by object; the range is not checked by itself | KT-CLS-05, 10; require in init |
| `contracts` | Promise to the compiler that nobody checks | Read the function that makes the promise |
| `multi-dollar strings` | The number of $ decides what is a value (since 2.2) | KT-STR-16 |
| `when guards` | A guard is false, and the state falls into else (since 2.2) | KT-CTL-01, 02 |
| `context parameters` | Login or connection comes from the surroundings and is not seen in the call (since 2.4) | KT-WEB-01, 02 |
| `explicit backing fields` | The inner type can be changed, the outer one cannot (since 2.4) | KT-FLW-06 |
| `companion blocks` | Shared values of the class (since 2.5) | KT-CLS-08, 11 |
| `DSL builders` | buildString, html, routing: this is another object in each { ... } | KT-CTL-09, KT-INJ-01 |
| `Compose screens` | Runs again with each drawing | KT-UIS-04, 05 |
| `scripts` | A .kts file runs everything in it at once | KT-BLD-04, KT-CMD-01, KT-COR-19 |

## Annotations that change the program

| Element | Risk | What to test |
|---|---|---|
| `@Suppress` `@OptIn` `@SuppressLint` `@SubclassOptInRequired` | A warning was switched off | KT-JVA-07, KT-QLT-09 |
| `@JvmStatic` `@JvmOverloads` `@JvmField` `@JvmName` `@JvmSuppressWildcards` `@JvmWildcard` `@JvmInline` `@JvmRecord` `@JvmDefault` `@JvmMultifileClass` `@JvmPackageName` `@JvmSerializableLambda` `@JvmExposeBoxed` `@Throws` | What Java and Swift see | KT-JVA-03, 08, KT-EXC-13, KT-NAT-06 |
| `@Volatile` `@Synchronized` `@Strictfp` `@Transient` | ++ on a @Volatile value is still two steps | KT-THR-01, 06, 07 |
| `@Serializable` `@SerialName` `@Contextual` `@Polymorphic` `@EncodeDefault` `@JsonProperty` `@SerializedName` `@Json` `@Parcelize` | Name and default of a field; which class is made from data | KT-JSN-01 to 13 |
| `@Composable` `@Preview` `@Stable` `@Immutable` | @Stable is a promise that nobody checks | KT-UIS-04, 05 |
| `@Entity` `@Dao` `@Query` `@RawQuery` `@Insert` `@Update` `@Delete` `@Transaction` `@Database` `@ColumnInfo` | Statement from text; steps without a transaction; database is thrown away | KT-SQL-06, 08, 09, KT-STO-08 |
| `@RestController` `@Controller` `@RequestMapping` `@GetMapping` `@PostMapping` `@PutMapping` `@DeleteMapping` `@PreAuthorize` `@Secured` `@RolesAllowed` `@Valid` `@CrossOrigin` `@Scheduled` `@Transactional` `@Async` `@ConfigurationProperties` | Door to the outside; right that is missing; @Transactional and @Async do nothing on a private or own call | KT-WEB-01 to 14, KT-RES-04 |
| `@GET` `@POST` `@PUT` `@DELETE` `@PATCH` `@Path` `@Header` `@Url` `@Body` `@Streaming` | Address or header from outside | KT-WEB-05, KT-INJ-02, KT-NET-01 |
| `@JavascriptInterface` `@JsExport` `@JsName` `@JsModule` `@JsFun` `@WasmExport` `@WasmImport` `@CName` `@ObjCName` `@ObjCAction` `@SymbolName` `@ExperimentalForeignApi` | Border to a page, to JavaScript, C or Swift | KT-WVW-02, KT-NAT-01 to 09 |
| `@Keep` `@RequiresApi` `@RequiresPermission` `@MainThread` `@WorkerThread` `@VisibleForTesting` `@TestOnly` `@Deprecated` `@Ignore` `@Disabled` | Android version or right that is missing on the device; test that is off | KT-AND-08, KT-COR-14, KT-QLT-07, KT-OLD-03 |
| `@Inject` `@Singleton` `@HiltAndroidApp` `@AndroidEntryPoint` `@HiltViewModel` `@Provides` `@Module` `@Component` | One object for all, shared by threads | KT-THR-01, KT-CLS-08 |

## Standard library of Kotlin

Every public package of the Kotlin standard library from 1.0 to 2.5, with the ones for the browser, Native and WebAssembly. Names of functions and types are in `scripts/libs.txt`.

| Package | Risk | What to test |
|---|---|---|
| `kotlin` `kotlin.annotation` | TODO, error, require and assert; toInt cuts off; runCatching takes everything | KT-EXC-04, 05, 09 to 11, KT-NUM-02, 11 |
| `kotlin.collections` `kotlin.collections.builders` `kotlin.collections.jdk8` `kotlin.collections.unsigned` `kotlin.sequences` `kotlin.streams.jdk8` `kotlin.enums` | Empty list; position from outside; new list that nobody uses; sequence that never runs | KT-COL-01 to 16, KT-RES-09 |
| `kotlin.comparisons` `kotlin.ranges` | Order function that contradicts itself; one step too far | KT-CLS-12, KT-COL-03, 04 |
| `kotlin.concurrent` `kotlin.concurrent.atomics` | Two steps on an atomic value; timer or thread without an end | KT-THR-03, 06, 11 to 13 |
| `kotlin.contracts` `kotlin.properties` `kotlin.experimental` | Promise to the compiler; observable that throws | Read the block; KT-THR-14 |
| `kotlin.coroutines` `kotlin.coroutines.intrinsics` `kotlin.coroutines.cancellation` `kotlin.coroutines.debug` | Nobody goes on, or twice; cancel is swallowed | KT-COR-15, KT-EXC-04 |
| `kotlin.coroutines.experimental` `kotlin.coroutines.experimental.intrinsics` `kotlin.coroutines.experimental.migration` `kotlin.native.concurrent` | From the time of experiments, or the old memory of Native; gone from newer versions | KT-OLD-05, 09, KT-NAT-10 |
| `kotlin.io` `kotlin.io.path` `kotlin.io.encoding` | Path leaves its folder; the answer of delete() is not read; whole file is read; not closed; Base64 is no protection | KT-EXC-15, KT-FIL-01, 05 to 08, KT-RES-01, 06, KT-JSN-09, KT-STR-10 |
| `kotlin.math` `kotlin.random` `kotlin.random.jdk8` | NaN; rounding; can be guessed | KT-NUM-03 to 19, KT-CRY-05 |
| `kotlin.reflect` `kotlin.reflect.full` `kotlin.reflect.jvm` `kotlin.jdk7` `kotlin.jvm` `kotlin.jvm.functions` `kotlin.jvm.jdk8` `kotlin.jvm.optionals` | Name from outside chooses the code; names change with R8 | KT-JVA-01, 06, KT-BLD-03 |
| `kotlin.system` | Ends the process; time from the clock of the device | KT-EXC-12, KT-TIM-01 |
| `kotlin.test` `kotlin.test.junit` `kotlin.test.junit.annotations` | Belongs in tests, not in the product | KT-QLT-07 |
| `kotlin.text` `kotlin.text.jdk8` `kotlin.text.unicode` | Cut at a position that is not there; pattern that never ends; language of the device | KT-STR-01 to 17, KT-EXC-09 |
| `kotlin.time` `kotlin.time.jdk8` `kotlin.uuid` | Unit of a number; clock that jumps | KT-TIM-01 to 09 |
| `kotlin.js` `kotlin.js.collections` `kotlin.browser` `kotlin.dom` `kotlinx.browser` `kotlinx.dom` `org.w3c.dom` `org.w3c.fetch` `org.w3c.files` `org.w3c.xhr` `org.w3c.workers` `org.w3c.notifications` `org.w3c.performance` `org.khronos.webgl` | Text becomes script or page; missing field is found late | KT-NAT-07, 08, KT-INJ-01 |
| `kotlin.native` `kotlin.native.internal` `kotlin.native.ref` `kotlin.native.runtime` `kotlin.native.concurrent.freeze` `kotlinx.cinterop` `platform.posix` `platform.Foundation` `platform.UIKit` `platform.Security` `platform.CoreBluetooth` `platform.CoreNFC` `platform.LocalAuthentication` `platform.darwin` `platform.CoreFoundation` `platform.CommonCrypto` `platform.WebKit` | Memory of C; nobody checks pointer and length; exception reaches Swift | KT-NAT-01 to 06, 09, 10 |
| `kotlin.wasm` `kotlin.wasm.unsafe` `kotlin.wasm.unsafeCast` | Memory without checks at the border to the host | KT-NAT-02, 07 |

## Libraries of the Kotlin team

| Package | Risk | What to test |
|---|---|---|
| `kotlinx.coroutines` `kotlinx.coroutines.android` `kotlinx.coroutines.channels` `kotlinx.coroutines.flow` `kotlinx.coroutines.sync` `kotlinx.coroutines.selects` `kotlinx.coroutines.future` `kotlinx.coroutines.rx2` `kotlinx.coroutines.rx3` `kotlinx.coroutines.reactive` `kotlinx.coroutines.reactor` `kotlinx.coroutines.tasks` `kotlinx.coroutines.debug` `kotlinx.coroutines.test` `kotlinx.coroutines.javafx` `kotlinx.coroutines.swing` `kotlinx.coroutines.time` `kotlinx.coroutines.guava` `kotlinx.coroutines.slf4j` `kotlinx.coroutines.jdk9` `kotlinx.coroutines.intrinsics` `kotlinx.coroutines.scheduling` | Work without an owner, a time limit or a listener; values are dropped | KT-COR-01 to 20, KT-FLW-01 to 12 |
| `kotlinx.serialization` `kotlinx.serialization.json` `kotlinx.serialization.protobuf` `kotlinx.serialization.cbor` `kotlinx.serialization.hocon` `kotlinx.serialization.properties` `kotlinx.serialization.modules` | Missing field gets a default; unknown fields are hidden; no limit for the size | KT-JSN-02 to 04, 06, 09 to 13 |
| `kotlinx.datetime` `kotlinx.io` `kotlinx.atomicfu` `kotlinx.collections.immutable` `kotlinx.html` `kotlinx.cli` `kotlinx.metadata` `kotlinx.rpc` `kotlinx.fuzz` `kotlinx.schema` | Zone of the device; unsafe { } in a page; two steps on an atomic value | KT-TIM-01 to 09, KT-INJ-01, KT-THR-06 |
| `kotlinx.parcelize` `kotlinx.android.parcel` `kotlinx.android.synthetic` `org.jetbrains.anko` | Data from another app; the last three are retired | KT-AND-03, 04, KT-OLD-04 |
| `androidx.compose` `org.jetbrains.compose` `org.jetbrains.skiko` | Runs again with each drawing; state is lost or old | KT-UIS-02 to 05, 07 to 11 |
| `org.jetbrains.exposed` `org.jetbrains.exposed.v1` | exec with text; steps without a transaction | KT-SQL-01, 03, 05 to 09 |

## Android

The public packages of Android up to 17 (API 37). `python3 scripts/surface.py --self-check --android PATH` compares this section with an android.jar.

| Package | Risk | What to test |
|---|---|---|
| `android` `android.app` `android.appfunctions` `android.app.admin` `android.app.job` `android.app.backup` `android.app.role` `android.app.people` `android.app.usage` `android.appwidget` `android.service` `android.accessibilityservice` `android.accounts` | Open screens and services; work that Android ends; alarm as a notification; right over the whole device | KT-AND-01, 05 to 07, 11, 15, 16, KT-BGW-01 to 09 |
| `android.content` `android.content.pm` `android.content.res` `android.os` `android.os.health` `android.permission` | Intent, link or provider from another app; right is missing; old Android | KT-AND-01 to 09, 13, 14, KT-NUL-10, KT-OLD-06, 07 |
| `android.bluetooth` `android.bluetooth.le` `android.companion` | Everybody near can send; status is not checked; next step comes too early | KT-BLE-01 to 10, KT-RES-07 |
| `android.nfc` `android.hardware.usb` `android.hardware.input` `android.hardware.camera2` `android.hardware.biometrics` `android.hardware.fingerprint` `android.hardware.location` `android.hardware.radio` `android.hardware.ir` `android.car` `android.car.hardware` `android.media` `android.media.projection` `android.speech` `android.uwb` `android.ranging` | Text or bytes of a tag or device; finger is only asked; sensor is not released | KT-BLE-05, 06, 08, KT-STO-05, 06, KT-RES-07 |
| `android.net` `android.net.http` `android.net.wifi` `android.net.nsd` `android.net.vpn` `android.telephony` `android.telecom` `android.location` `android.location.provider` | Network that is lost; name of a device is trusted; place of a person | KT-NET-01, 05, 08, KT-BGW-07, KT-TLS-04 |
| `android.webkit` | Page that can use the app | KT-WVW-01 to 09 |
| `android.provider` `android.database` `android.database.sqlite` `android.preference` `android.print` `android.printservice` `android.app.appsearch` | Statement from text; file that all can read; data that stays | KT-SQL-01 to 09, KT-STO-01 to 10, KT-FIL-08 |
| `android.security` `android.security.identity` `android.security.keystore` `android.credentials` `android.service.credentials` `android.drm` `android.crypto.hpke` | Key without a login or hardware | KT-STO-05, 06, KT-CRY-01 to 08 |
| `android.view` `android.view.accessibility` `android.view.autofill` `android.view.inputmethod` `android.view.animation` `android.widget` `android.inputmethodservice` `android.window` `android.transition` `android.animation` `android.graphics` `android.graphics.drawable` `android.graphics.pdf` `android.gesture` `android.text` `android.text.format` `android.text.method` `android.text.style` `android.icu` `android.opengl` `android.renderscript` `android.support` `android.appcompat` | Button that can be covered or pressed twice; entry without a check; screen that is gone | KT-UIS-01 to 13, KT-AND-10, KT-STR-04 |
| `android.util` `android.system` `android.sax` `android.adservices` `android.health` `android.health.connect` `android.se` `android.mtp` `android.companion.virtual` `android.telephony.mbms` `android.hardware` `android.R` `android.annotation` `android.service.autofill` `android.service.notification` `android.service.quicksettings` `android.service.wallpaper` `android.service.voice` `android.service.vr` `android.service.dreams` `android.service.media` `android.service.carrier` `android.service.chooser` `android.service.controls` `android.devicelock` `android.ondevicepersonalization` `android.federatedcompute` | Log in the plant version; data of a person; outputs that can be used from the lock screen | KT-LOG-03, KT-AND-16, KT-SEC-04 |
| `androidx.activity` `androidx.fragment` `androidx.appcompat` `androidx.core` `androidx.lifecycle` `androidx.navigation` `androidx.savedstate` `androidx.recyclerview` `androidx.constraintlayout` `androidx.preference` `androidx.databinding` `androidx.viewbinding` `androidx.legacy` `androidx.multidex` `androidx.startup` `androidx.window` `androidx.arch` `com.google.android.material` `com.google.accompanist` | State is lost; screen is gone; place in a list chooses the device | KT-UIS-01 to 13, KT-SCD-07, KT-WVW-07 |
| `androidx.work` `androidx.room` `androidx.sqlite` `androidx.datastore` `androidx.paging` `androidx.concurrent` `androidx.media3` `androidx.camera` `androidx.bluetooth` `androidx.car` `androidx.wear` `androidx.tv` `androidx.glance` `androidx.health` `androidx.enterprise` `androidx.webkit` `androidx.browser` `androidx.biometric` `androidx.credentials` `androidx.security` `androidx.exifinterface` `androidx.documentfile` `androidx.collection` `androidx.localbroadcastmanager` `androidx.test` `androidx.hilt` `androidx.tracing` `androidx.profileinstaller` | Command is sent later or twice; database is thrown away; security-crypto is not continued | KT-BGW-01 to 06, KT-STO-01, 06 to 09, KT-WVW-01 to 06 |
| `com.google.firebase` `com.google.android.gms` `com.google.mlkit` `com.google.android.play` `com.google.zxing` `com.journeyapps` `com.huawei.hms` | Message or code from outside chooses what is done; cloud that is not there in the plant | KT-BLE-08, KT-BGW-02, KT-OLD-08, KT-SEC-02, 03 |
| `dagger` `javax.inject` `org.koin` `toothpick` `timber.log` `leakcanary` `butterknife` `com.squareup.leakcanary` `com.jakewharton` | One object for all; log in the plant version; test tool in the product | KT-THR-01, KT-LOG-03, KT-OLD-04 |

## Web, data and service libraries

| Package | Risk | What to test |
|---|---|---|
| `io.ktor` `io.ktor.server` `io.ktor.client` `io.ktor.http` `io.ktor.network` `io.ktor.websocket` `io.ktor.serialization` `io.ktor.util` | Route without a login; every page may call; error text goes out; no time limit | KT-WEB-01 to 14, KT-NET-01 to 08, KT-RES-02, 05, KT-RUN-01 |
| `org.springframework` `org.springframework.boot` `org.springframework.web` `org.springframework.security` `org.springframework.data` `org.springframework.jdbc` `org.springframework.kafka` `org.springframework.amqp` `org.springframework.integration` `org.springframework.cloud` | Right is missing; open help pages; SpEL and SQL from text | KT-WEB-01 to 14, KT-RUN-01, 04, KT-JVA-02, KT-SQL-01 |
| `io.micronaut` `io.quarkus` `io.javalin` `org.http4k` `io.vertx` `io.netty` `spark` `com.sparkjava` `ratpack` `jakarta.ws.rs` `javax.ws.rs` `jakarta.servlet` `javax.servlet` `org.eclipse.jetty` `org.apache.tomcat` `org.apache.catalina` `fi.iki.elonen` | Route without a login; request without a limit | KT-WEB-01 to 14 |
| `okhttp3` `okio` `retrofit2` `com.android.volley` `org.apache.http` `org.apache.hc` `com.github.kittinunf.fuel` `com.apollographql` `com.squareup.wire` `io.grpc` `com.google.protobuf` | No encryption or time limit; answer is not closed or not checked | KT-NET-01 to 08, KT-RES-02, 05, KT-TLS-01 to 07, KT-LOG-02 |
| `com.google.gson` `com.squareup.moshi` `com.fasterxml.jackson` `com.thoughtworks.xstream` `com.esotericsoftware.kryo` `org.yaml.snakeyaml` `org.json` `org.simpleframework.xml` `org.w3c.dom.ls` `javax.xml` `org.xml.sax` `org.xmlpull` `com.charleskorn.kaml` `org.jsoup` `net.mamoe.yamlkt` | Value without ? becomes null; class name in the data; outside entities | KT-JSN-01 to 13, KT-EXC-09 |
| `com.auth0.jwt` `io.jsonwebtoken` `com.nimbusds` `org.pac4j` `org.keycloak` `net.openid.appauth` | Token is only read; login that anybody can go around | KT-ACC-01 to 09 |
| `java.sql` `javax.sql` `com.zaxxer.hikari` `org.jooq` `org.hibernate` `jakarta.persistence` `javax.persistence` `app.cash.sqldelight` `net.sqlcipher` `io.realm` `io.objectbox` `org.ktorm` `com.mongodb` `org.litote.kmongo` `org.influxdb` `com.influxdb` `redis.clients` `io.lettuce` `org.neo4j` `org.flywaydb` `org.liquibase` `org.h2` | Statement from text; connection stays open; login in the code | KT-SQL-01 to 09, KT-RES-03 to 05, KT-INJ-03, KT-SEC-01 |
| `org.slf4j` `ch.qos.logback` `org.apache.logging.log4j` `org.apache.log4j` `io.github.oshai` `mu` `io.github.microutils` `co.touchlab.kermit` `io.sentry` `com.bugsnag` `org.acra` | Secret or line breaks in the log; cause is missing | KT-SEC-04, KT-LOG-01 to 05 |
| `org.bouncycastle` `org.spongycastle` `com.google.crypto.tink` `org.conscrypt` `org.libsodium` `com.goterl` | Weak method, fixed start value, answer is not used | KT-CRY-01 to 09 |
| `io.reactivex` `rx` `org.reactivestreams` `reactor` `io.projectreactor` `arrow` `com.badoo.reaktive` | Subscription without an end; error without a listener | KT-RES-07, KT-EXC-05, KT-FLW-05 |
| `com.jcraft.jsch` `net.schmizz.sshj` `org.apache.sshd` `org.apache.commons.net` `com.github.mwiede` | Takes every host key; FTP without encryption | KT-TLS-05, KT-NET-01 |
| `com.aallam.openai` `com.openai` `com.anthropic` `dev.langchain4j` `ai.koog` `org.springframework.ai` `com.google.ai.client` `com.google.ai.edge` `com.google.genai` `com.google.firebase.ai` `com.google.firebase.vertexai` `com.azure.ai` `io.modelcontextprotocol` `com.google.mlkit` `org.tensorflow.lite` `ai.onnxruntime` | Foreign text becomes an order for the model; an answer or a tool acts on a plant without a person | KT-INJ-06, KT-SAF-11. Then the AI agent skill |
| `freemarker` `org.thymeleaf` `com.github.mustachejava` `io.pebbletemplates` `org.apache.velocity` `com.github.spullara` `gg.jte` | Text of others becomes the template | KT-INJ-01, 05 |
| `com.github.ajalt` `com.xenomachina` `picocli` `org.jetbrains.kotlin.cli` `kotlin.script` `kotlin.scripting` `javax.script` `groovy.lang` `org.mozilla.javascript` `app.cash.quickjs` `org.luaj` `com.chaquo` | Text is run as a program; password as an argument | KT-JVA-02, KT-CMD-01 to 05, KT-SEC-01 |
| `com.google.common` `org.apache.commons` `org.apache.poi` `com.itextpdf` `org.apache.pdfbox` `com.opencsv` `net.lingala.zip4j` `org.zeroturnaround` `coil` `com.bumptech.glide` `com.squareup.picasso` `com.github.PhilJay` | File from outside with a very large size or a path; formula in a table | KT-FIL-01 to 08, KT-INJ-04, KT-CMD-03, 04 |
| `org.junit` `junit.framework` `io.kotest` `io.mockk` `org.mockito` `strikt` `assertk` `org.robolectric` `io.strikt` `org.spekframework` `app.cash.turbine` `org.testcontainers` `com.google.truth` | Belongs in tests, not in the product | KT-QLT-07 |

## Plant, device and bus libraries

| Package | Risk | What to test |
|---|---|---|
| `com.ghgande.j2mod` `net.wimpi.modbus` `com.digitalpetri.modbus` `com.serotonin.modbus4j` `com.intelligt.modbus` `de.re.easymodbus` | No login at all; signed numbers; one off; order of the words | KT-PRT-01, 05 to 11, KT-NUM-09, KT-SCD-01 to 03 |
| `org.eclipse.milo` `org.opcfoundation` `com.prosysopc` | SecurityPolicy None; status and age of a value | KT-PRT-04, 11, KT-SCD-03, 04 |
| `com.github.s7connector` `com.sourceforge.snap7` `Moka7` `si.trina.moka7` `org.apache.plc4x` `etherip` `com.digitalpetri.enip` | Writes and stops a controller without a login | KT-PRT-01, 07, KT-SAF-01 to 10, KT-SCD-11 |
| `com.serotonin.bacnet4j` `tuwien.auto.calimero` `io.calimero` `li.pitschmann.knx` `com.infiniteautomation` | Everybody in the network can write | KT-PRT-01, KT-SCD-02, 06 |
| `org.openmuc.j60870` `org.openmuc.openiec61850` `com.beanit` `org.openmuc.jdlms` `org.openmuc.jmbus` `gurux.dlms` `org.openmuc.j62056` `io.stepfunc.dnp3` `com.automatak.dnp3` | Telecontrol without a login; time and quality of the value | KT-PRT-01, 06, KT-SCD-03 to 05 |
| `org.eclipse.paho` `com.hivemq` `info.mqtt` `io.github.davidepianca98` `org.eclipse.tahu` `io.moquette` `org.apache.kafka` `com.rabbitmq` `org.eclipse.californium` `org.eclipse.leshan` `io.nats` | No TLS or login; stored command is done again | KT-PRT-02, 03, KT-JSN-03, 04, KT-SCD-02 |
| `com.juul.kable` `no.nordicsemi.android` `com.polidea.rxandroidble2` `com.polidea.rxandroidble3` `com.jakewharton.rx2` `com.welie.blessed` `com.clj.fastble` `com.espressif` `org.altbeacon` | Command without a login above the pairing | KT-BLE-01 to 10 |
| `com.fazecast.jSerialComm` `com.hoho.android.usbserial` `com.felhr.usbserial` `android_serialport_api` `gnu.io` `purejavacomm` `jssc` `com.pi4j` `com.diozero` `com.google.android.things` | No time limit; bytes of the last answer; pin keeps its state | KT-BLE-05, 06, KT-PRT-05, 06, KT-SAF-04 |
| `eu.chargetime.ocpp` `com.izivia.ocpp` `org.openhab` `org.eclipse.kura` `org.eclipse.ditto` `org.thingsboard` `com.inductiveautomation.ignition` `io.kindling` `javax.baja` `com.tridium` | Gateway or SCADA that writes to devices; right of the caller | KT-SCD-01 to 11, KT-WEB-01, 02 |
| `com.digi.xbee` `com.zsmartsystems.zigbee` `chip.devicecontroller` `chip.platform` `com.google.android.gms.home` `com.google.homesampleapp` `org.snmp4j` `org.apache.commons.net.ntp` `com.instacart.library.truetime` `com.thingclips` | Name of a device is trusted; community public; time without a check | KT-NET-05, 07, KT-TIM-08 |

## Classes of Java that Kotlin uses

Every public class of these packages, with its risk, is in the language surface of the Java skill (`defect-testing:java`).

| Package | Risk | What to test |
|---|---|---|
| `java.lang` `java.lang.reflect` `java.lang.invoke` `java.lang.ref` `java.lang.management` `java.lang.instrument` `java.lang.annotation` `java.lang.module` `java.lang.runtime` `java.lang.foreign` `java.lang.constant` `java.lang.classfile` | null that Kotlin cannot see; command from text; class from a name | KT-NUL-02, 03, KT-CMD-01 to 05, KT-JVA-01, 06, KT-RES-08, KT-THR-08, 13 |
| `java.util` `java.util.function` `java.util.stream` `java.util.regex` `java.util.logging` `java.util.prefs` `java.util.spi` `java.util.random` | Shared without a lock; can be guessed; pattern that never ends | KT-THR-02, KT-CRY-05, KT-STR-05 to 08, KT-JVA-05 |
| `java.util.concurrent` `java.util.concurrent.atomic` `java.util.concurrent.locks` `java.util.concurrent.flow` | Pool without a limit; planned task that never runs again | KT-THR-03 to 12, KT-COR-17 |
| `java.util.zip` `java.util.jar` `java.nio.file` `java.nio.file.attribute` `java.nio.file.spi` `java.io` | Name in the archive; not closed; open for all; objects from outside | KT-FIL-01 to 08, KT-RES-01, 06, 10, KT-JSN-05 |
| `java.nio` `java.nio.channels` `java.nio.channels.spi` `java.nio.charset` `java.nio.charset.spi` | Fewer bytes than asked for; character set; order of the bytes | KT-NET-04, KT-STR-09, KT-PRT-07 |
| `java.net` `java.net.http` `java.net.spi` `javax.net` `javax.net.ssl` `java.rmi` `java.rmi.server` `java.rmi.registry` `java.rmi.dgc` `com.sun.net.httpserver` | No time limit, no encryption, every certificate; listens everywhere | KT-NET-01 to 08, KT-TLS-01 to 07, KT-WEB-05 |
| `java.security` `java.security.cert` `java.security.spec` `java.security.interfaces` `javax.crypto` `javax.crypto.spec` `javax.crypto.interfaces` `javax.security.auth` `javax.security.auth.callback` `javax.security.auth.login` `javax.security.auth.spi` `javax.security.auth.x500` `javax.security.auth.kerberos` `javax.security.sasl` `javax.security.cert` `org.ietf.jgss` | Weak method; fixed key or start value; answer is not used | KT-CRY-01 to 09, KT-ACC-03 |
| `java.time` `java.time.format` `java.time.chrono` `java.time.temporal` `java.time.zone` `java.text` `java.text.spi` `java.math` | Zone and language of the device; wrong pattern; rounding | KT-TIM-01 to 09, KT-NUM-14, KT-STR-04 |
| `javax.xml.parsers` `javax.xml.transform` `javax.xml.stream` `javax.xml.xpath` `javax.xml.validation` `javax.xml.namespace` `javax.xml.datatype` `javax.xml.catalog` `javax.xml.crypto` `javax.naming` `javax.naming.directory` `javax.naming.ldap` `javax.naming.event` `javax.management` `javax.management.remote` | Outside entities; query from text; management without a login | KT-JSN-08, KT-INJ-03, KT-RUN-01 |
| `java.awt` `java.awt.event` `java.awt.image` `java.awt.datatransfer` `java.applet` `java.beans` `javax.swing` `javafx` `javax.imageio` `javax.print` `javax.sound` `javax.accessibility` `javax.annotation` `javax.tools` `javax.lang.model` `javax.transaction` `sun.misc` `sun.security` `com.sun.jna` `jdk.internal` | Screen is changed from another thread; inner parts of Java that go away; native code without checks | KT-COR-14, KT-UIS-06 to 13, KT-NAT-04, 05, KT-OLD-02 |

## Android manifest

| Setting | Risk | What to test |
|---|---|---|
| `exported` `permission` `grantUriPermissions` `android:process` `singleUser` `visibleToInstantApps` `protectionLevel` `readPermission` `writePermission` `path-permission` `authorities` | Door for every app | KT-AND-01, 09, 11, 14 |
| `debuggable` `testOnly` `profileable` `allowBackup` `fullBackupContent` `dataExtractionRules` `usesCleartextTraffic` `networkSecurityConfig` `requestLegacyExternalStorage` `hasFragileUserData` `extractNativeLibs` | Test version; secrets in a backup; no encryption | KT-AND-12, KT-STO-02, 03, KT-NET-08, KT-TLS-04, KT-APK-01, 05 |
| `uses-permission` `uses-permission-sdk-23` `uses-feature` `uses-library` `uses-native-library` `queries` `uses-sdk` `minSdkVersion` `targetSdkVersion` `maxSdkVersion` | More rights than needed; Android without repairs | KT-AND-07, 13, KT-OLD-07 |
| `activity` `activity-alias` `service` `receiver` `provider` `intent-filter` `data` `scheme` `autoVerify` `launchMode` `taskAffinity` `lockTaskMode` `allowTaskReparenting` `excludeFromRecents` `showWhenLocked` `turnScreenOn` `foregroundServiceType` `directBootAware` `stopWithTask` | Link that anybody can send; screen above the lock; service that is ended | KT-AND-01, 02, 15, 16, KT-WVW-07, KT-BGW-08 |
| `cleartextTrafficPermitted` `trust-anchors` `certificates` `debug-overrides` `pin-set` `domain-config` | Encryption or check is switched off for an address | KT-NET-08, KT-TLS-04, 07 |
| `external-path` `root-path` `files-path` `cache-path` | Gives away more than one folder | KT-STO-04 |

## Build files and settings

| Element | Risk | What to test |
|---|---|---|
| `build.gradle.kts` `build.gradle` `settings.gradle.kts` `libs.versions.toml` `gradle.properties` `local.properties` `buildSrc` `pom.xml` `Amper` | Old or open versions; secret; something is fetched and run | KT-PKG-01 to 08, KT-BLD-01 to 07, KT-SEC-02 |
| `gradle-wrapper.properties` `gradle-wrapper.jar` `verification-metadata.xml` `gradle.lockfile` `kotlin-js-store` | Nobody checks what was downloaded | KT-PKG-05, 06 |
| `proguard-rules.pro` `consumer-rules.pro` `R8` | Keeps everything, or breaks names | KT-BLD-03, KT-JSN-10 |
| `isMinifyEnabled` `isDebuggable` `isShrinkResources` `signingConfig` `buildConfigField` `resValue` `manifestPlaceholders` `abortOnError` `checkReleaseBuilds` `allWarningsAsErrors` `warningsAsErrors` `baseline` | Release version like a test version; checks are off | KT-BLD-01, 02, 07, KT-SEC-03, KT-APK-01 |
| `kapt` `ksp` `allopen` `noarg` `jpa` `parcelize` `compose-compiler` `power-assert` `kotlin-android-extensions` `kotlinx-serialization` `kotlin-lombok` `sam-with-receiver` `js-plain-objects` | Changes the code during the build; the retired ones do not work any more | KT-OLD-04, KT-PKG-07, 08 |
| `apiVersion` `languageVersion` `jvmTarget` `jvmToolchain` `-Xjsr305` `-Xjspecify-annotations` `-Xno-param-assertions` `-Xno-call-assertions` `-Xno-receiver-assertions` `-Xskip-metadata-version-check` `-Xskip-prerelease-check` `-Xsuppress-version-warnings` `-Xsuppress-warning` `-Xwarning-level` `-Xreturn-value-checker` `-Xreport-all-warnings` `-Xallow-unstable-dependencies` `-Xjvm-default` `-Xlambdas` `-Xsam-conversions` `-Xcontext-receivers` `-Xcontext-parameters` `-Xfriend-paths` `-opt-in` `-progressive` `-nowarn` `-Werror` | The three -Xno-...-assertions switch the null checks off; skip and suppress hide a version that does not fit; -progressive and the return value checker help | KT-NUL-02, 03, KT-PKG-07, KT-BLD-07, KT-OLD-01, 03, 09 |
| `kotlin.code.style` `kotlin.incremental` `kotlin.mpp.androidSourceSetLayoutVersion` `kotlin.native.binary.memoryModel` `kotlin.native.binary.freezing` `kotlin.js.compiler` `android.useAndroidX` `android.enableJetifier` `android.enableR8` `android.suppressUnsupportedCompileSdk` `systemProp.http` `org.gradle.jvmargs` `org.gradle.daemon` `org.gradle.debug` | Old memory or compiler; Jetifier for libraries that nobody repairs | KT-OLD-02, 09, KT-NAT-10, KT-PKG-02, 04 |
| `Dockerfile` `docker-compose.yml` `.github/workflows` `.gitlab-ci.yml` `Jenkinsfile` `bitrise.yml` `azure-pipelines.yml` `fastlane` | Runs as root; steps without a fixed version; secrets | KT-BLD-05, 06, KT-RUN-01 to 03, 05, KT-SEC-07 |
| `application.yml` `application.conf` `application.properties` `logback.xml` `systemd unit` | Development mode, open help pages, login in the file | KT-RUN-01 to 05, KT-SEC-01, 05, 06 |
| `detekt.yml` `.editorconfig` `lint.xml` `lint-baseline.xml` `detekt-baseline.xml` | Checks that are switched off | KT-QLT-09; ask why each one is off |
| `.apk` `.aab` `.aar` `.jar` `.dex` `.so` `.klib` | Finished file that shows more, or other things, than the source | KT-APK-01 to 06, KT-PKG-06 |
