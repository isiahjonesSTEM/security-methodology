// Nothing in this file is a defect. Each part does in the right way what another sample does wrong.
package samples.clean

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.slf4j.LoggerFactory
import java.io.DataInputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.math.BigDecimal
import java.math.RoundingMode
import java.net.InetSocketAddress
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.sql.Connection
import java.time.Duration
import java.time.Instant
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.zip.ZipInputStream
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.math.abs
import kotlin.math.roundToInt

private const val MAX_FRAME = 1024
private const val MAX_ENTRIES = 100
private const val MAX_BYTES = 10_000_000L

data class Sample(val name: String, val value: Double, val at: Instant)

sealed interface State {
    data object Off : State
    data class On(val speed: Int) : State
    data class Failed(val reason: String) : State
}

class Reader(private val folder: File, private val db: Connection, private val scope: CoroutineScope) {
    private val log = LoggerFactory.getLogger(Reader::class.java)
    private val lock = Mutex()
    private val newest = mutableMapOf<String, Sample>()
    private val count = AtomicInteger()
    private val inner = MutableStateFlow<State>(State.Off)
    val state: StateFlow<State> = inner.asStateFlow()

    fun text(state: State): String = when (state) {
        is State.Off -> "off"
        is State.On -> String.format(Locale.ROOT, "on %d", state.speed)
        is State.Failed -> state.reason
    }

    suspend fun store(sample: Sample) = lock.withLock {
        newest[sample.name] = sample
        count.incrementAndGet()
    }

    suspend fun find(name: String): Sample? = lock.withLock { newest[name] }

    fun watch(commands: Channel<Int>) = scope.launch {
        for (speed in commands) {
            if (speed in 0..100) inner.update { State.On(speed) }
        }
    }

    private var polling: Job? = null

    fun again(host: String) {
        polling?.cancel()
        polling = scope.launch {
            while (isActive) {
                fetch(host)
                delay(1_000)
            }
        }
    }

    fun poll(host: String) = scope.launch {
        var pause = 1_000L
        while (isActive) {
            try {
                val frame = withTimeout(5_000) { fetch(host) }
                log.info("{} bytes", frame.size)
                pause = 1_000L
            } catch (e: CancellationException) {
                throw e
            } catch (e: IOException) {
                log.warn("no answer from the reader", e)
                pause = (pause * 2).coerceAtMost(60_000L)
            }
            delay(pause)
        }
    }

    private suspend fun fetch(host: String): ByteArray = withContext(Dispatchers.IO) {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(host, 9000), 3_000)
            socket.soTimeout = 3_000
            frame(DataInputStream(socket.getInputStream()))
        }
    }

    fun frame(input: DataInputStream): ByteArray {
        val size = input.readUnsignedShort()
        if (size !in 1..MAX_FRAME) throw IOException("frame of $size bytes")
        return ByteArray(size).also { input.readFully(it) }
    }

    fun open(name: String): File {
        val root = folder.canonicalFile
        val file = File(root, name).canonicalFile
        require(file.path.startsWith(root.path + File.separator)) { "outside of the folder" }
        return file
    }

    fun unpack(stream: InputStream, target: File) {
        val root = target.canonicalPath + File.separator
        var left = MAX_BYTES
        ZipInputStream(stream).use { zip ->
            repeat(MAX_ENTRIES) {
                val entry = zip.nextEntry ?: return
                val file = File(target, entry.name).canonicalFile
                if (!file.path.startsWith(root)) throw IOException("entry outside of the folder")
                file.outputStream().use { out ->
                    val buffer = ByteArray(4096)
                    while (true) {
                        val n = zip.read(buffer)
                        if (n < 0) break
                        left -= n
                        if (left < 0) throw IOException("too large")
                        out.write(buffer, 0, n)
                    }
                }
            }
        }
    }

    fun rows(unit: String): List<String> =
        db.prepareStatement("select name from tags where unit = ? order by name limit 100").use { s ->
            s.setString(1, unit)
            s.executeQuery().use { r ->
                buildList {
                    while (r.next()) add(r.getString(1).orEmpty())
                }
            }
        }

    fun ping(host: String): Boolean {
        require(Regex("[a-z0-9.-]{1,60}").matches(host) && !host.startsWith("-")) { "host" }
        val process = ProcessBuilder("ping", "-c", "1", "--", host).redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start()
        if (!process.waitFor(5, TimeUnit.SECONDS)) {
            process.destroyForcibly()
            return false
        }
        return process.exitValue() == 0
    }

    fun lock(key: SecretKey, text: ByteArray): ByteArray {
        val nonce = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
        return nonce + cipher.doFinal(text)
    }

    fun same(given: ByteArray, expected: ByteArray): Boolean = MessageDigest.isEqual(given, expected)

    fun price(amount: Int, each: BigDecimal): BigDecimal = each.multiply(BigDecimal(amount)).setScale(2, RoundingMode.HALF_UP)

    fun percent(part: Int, whole: Int): Int = if (whole == 0) 0 else (part * 100.0 / whole).roundToInt()

    fun close(a: Double, b: Double): Boolean = a.isFinite() && b.isFinite() && abs(a - b) < 0.001

    fun fresh(sample: Sample, now: Instant): Boolean = Duration.between(sample.at, now) < Duration.ofSeconds(30)

    fun first(names: List<String>): String = names.firstOrNull()?.lowercase(Locale.ROOT) ?: "none"

    fun port(text: String): Int? = text.trim().toIntOrNull()?.takeIf { it in 1..65_535 }

    suspend fun long(values: List<Int>): Long = withContext(Dispatchers.Default) {
        var sum = 0L
        for (v in values) {
            ensureActive()
            sum += v
        }
        sum
    }
}
