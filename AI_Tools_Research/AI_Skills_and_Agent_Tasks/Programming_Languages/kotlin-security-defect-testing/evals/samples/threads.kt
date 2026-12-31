// Threads, locks, files and connections.
package samples.threads

import android.content.BroadcastReceiver
import android.content.Context
import android.content.IntentFilter
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.Socket
import java.sql.Connection
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.thread
import okhttp3.OkHttpClient
import okhttp3.Request

interface Bus {
    fun read(address: Int): Int
    fun write(address: Int, value: Int)
}

class Poller(private val bus: Bus) {
    private var latest = 0 // EXPECT KT-THR-01
    private val table = HashMap<Int, Int>() // EXPECT KT-THR-02
    private val lock = ReentrantLock()
    private val first = Any()
    private val second = Any()
    @Volatile private var ticks = 0
    private val total = AtomicInteger()
    private var label = "bus"
    private var ready = false
    private var cache: Map<Int, Int>? = null
    private val monitor = Object()
    private val config by lazy(LazyThreadSafetyMode.NONE) { File("bus.json").readText() } // EXPECT KT-THR-14

    fun start() {
        thread {
            while (true) {
                latest = bus.read(1)
                table[1] = latest
                ticks++ // EXPECT KT-THR-06
                println(config)
                Thread.sleep(100)
            }
        }
        thread { println(config) }
    }

    fun value(): Int = latest + (table[1] ?: 0)

    fun early(address: Int): Int {
        lock.lock()
        if (address < 0) return -1 // EXPECT KT-THR-03
        val v = table.size
        lock.unlock()
        return v
    }

    fun slow(address: Int): Int = synchronized(first) {
        Thread.sleep(500) // EXPECT KT-THR-04
        address
    }

    fun one() = synchronized(first) { synchronized(second) { println("1") } } // EXPECT KT-THR-05

    fun two() = synchronized(second) { synchronized(first) { println("2") } }

    fun named() = synchronized(label) { label = "next" } // EXPECT KT-THR-07

    fun check(limit: Int) {
        if (total.get() < limit) {
            total.set(total.get() + 1) // EXPECT KT-THR-06
        }
    }

    fun await() = synchronized(monitor) {
        if (!ready) monitor.wait() // EXPECT KT-THR-08
    }

    fun cached(): Map<Int, Int> {
        if (cache == null) { // EXPECT KT-THR-09
            cache = mapOf(1 to bus.read(1))
        }
        return cache ?: emptyMap()
    }

    fun rest() {
        try {
            Thread.sleep(1000)
        } catch (e: InterruptedException) { // EXPECT KT-THR-10
            println("woke up")
        }
    }

    fun serve(sockets: Iterator<Socket>) {
        for (socket in sockets) {
            thread { bus.write(1, socket.getInputStream().read()) } // EXPECT KT-THR-11
        }
    }

    fun plan() {
        Executors.newSingleThreadScheduledExecutor().scheduleAtFixedRate({ bus.read(2) }, 0, 1, TimeUnit.SECONDS) // EXPECT KT-THR-12
    }

    fun wrong() {
        val worker = Thread { bus.read(3) }
        worker.run() // EXPECT KT-THR-13
    }
}

class Files(private val connection: Connection) {
    fun size(path: String): Int {
        val stream = FileInputStream(path) // EXPECT KT-RES-01
        return stream.read()
    }

    fun change(path: String): Int {
        val stream = FileInputStream(path)
        val n = stream.read() // EXPECT KT-EXC-17
        stream.close()
        return n
    }

    fun fetch(url: String): Int {
        val client = OkHttpClient() // EXPECT KT-RES-05
        val answer = client.newCall(Request.Builder().url(url).build()).execute() // EXPECT KT-RES-02
        return answer.code
    }

    fun rows(): Int {
        val statement = connection.prepareStatement("select count(*) from tags") // EXPECT KT-RES-03
        val rows = statement.executeQuery()
        return if (rows.next()) rows.getInt(1) else 0
    }

    fun move(from: Int, to: Int) {
        connection.autoCommit = false // EXPECT KT-RES-04
        connection.createStatement().use { it.executeUpdate("update stock set n = n - 1 where id = 1") }
        connection.createStatement().use { it.executeUpdate("update stock set n = n + 1 where id = 2") }
        connection.commit()
    }

    fun scratch(): Int {
        val file = File.createTempFile("report", ".csv") // EXPECT KT-RES-06
        file.writeText("a;b")
        return file.length().toInt()
    }

    fun lazyLines(path: String): Sequence<String> = File(path).bufferedReader().use { it.lineSequence() } // EXPECT KT-RES-09

    fun save(path: String, state: ByteArray) {
        FileOutputStream(path).use { it.write(state) } // EXPECT KT-RES-10
        println("saved")
    }
}

class Watcher(private val context: Context, private val receiver: BroadcastReceiver, private val listener: SensorEventListener) {
    fun begin(filter: IntentFilter, sensors: SensorManager) {
        context.registerReceiver(receiver, filter, Context.RECEIVER_NOT_EXPORTED) // EXPECT KT-RES-07
    }

    protected fun finalize() { // EXPECT KT-RES-08
        println("close the valve")
    }
}
