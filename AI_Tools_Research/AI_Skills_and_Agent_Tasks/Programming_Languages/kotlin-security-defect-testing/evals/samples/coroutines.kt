// Coroutines, flows and channels.
package samples.coroutines

import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.viewModelScope
import java.io.File
import java.net.Socket
import java.util.concurrent.locks.ReentrantLock
import kotlin.coroutines.resume
import kotlin.coroutines.suspendCoroutine
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.launchIn
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.onEach
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

data class Alarm(val id: Int, val text: String)

interface Plc {
    suspend fun read(address: Int): Double
    suspend fun switchPump(on: Boolean)
    fun listen(listener: (Double) -> Unit)
    fun ignore(listener: (Double) -> Unit)
    fun ask(address: Int, answer: (Double) -> Unit)
}

class Screen(private val plc: Plc) : AppCompatActivity() {
    private lateinit var view: TextView
    private val values = MutableStateFlow(0.0)

    override fun onResume() {
        super.onResume()
        val level = runBlocking { plc.read(1) } // EXPECT KT-COR-01
        view.text = level.toString()
        lifecycleScope.launch(Dispatchers.IO) {
            val next = plc.read(2)
            view.text = next.toString() // EXPECT KT-COR-14
        }
        lifecycleScope.launch {
            values.collect { view.text = it.toString() } // EXPECT KT-FLW-09
            println("done") // EXPECT KT-FLW-10
        }
    }
}

class Panel(private val plc: Plc) : ViewModel() {
    val state = MutableStateFlow(listOf<Alarm>()) // EXPECT KT-FLW-06
    private val rows = MutableStateFlow(mutableListOf<Alarm>())
    private val events = MutableSharedFlow<Alarm>()
    private val alarmFlow = MutableStateFlow<Alarm?>(null)
    private val frames = Channel<ByteArray>(Channel.UNLIMITED) // EXPECT KT-FLW-11
    private var counter = 0
    private val mutex = Mutex()

    fun later() {
        GlobalScope.launch { plc.read(1) } // EXPECT KT-COR-02
    }

    fun report(file: File) {
        viewModelScope.launch {
            file.readText() // EXPECT KT-COR-03
        }
    }

    fun lost() {
        viewModelScope.async { plc.read(3) } // EXPECT KT-COR-04
    }

    fun outside() {
        try {
            viewModelScope.launch { plc.read(4) } // EXPECT KT-COR-05
        } catch (e: IllegalStateException) {
            println("never comes here $e")
        }
    }

    fun detached() {
        viewModelScope.launch(Job()) { plc.read(5) } // EXPECT KT-COR-07
    }

    fun crunch(values: List<Double>) {
        viewModelScope.launch(Dispatchers.Default) {
            var sum = 0.0
            while (sum < 1e12) { // EXPECT KT-COR-08
                for (v in values) sum += v * v
            }
        }
    }

    suspend fun pulse() {
        plc.switchPump(true)
        try {
            delay(5000)
        } finally {
            plc.switchPump(false) // EXPECT KT-COR-09
        }
    }

    fun count() {
        repeat(100) {
            viewModelScope.launch(Dispatchers.Default) {
                counter++ // EXPECT KT-COR-10
            }
        }
    }

    suspend fun dose() {
        plc.switchPump(true)
        delay(2000) // EXPECT KT-COR-11 KT-SAF-06
        plc.switchPump(false)
    }

    suspend fun limited(): Double = withTimeout(1000) { plc.read(6) } // EXPECT KT-COR-12

    suspend fun answer(): Double = suspendCoroutine { next -> // EXPECT KT-COR-15
        plc.ask(7) { next.resume(it) }
    }

    suspend fun inner() {
        mutex.withLock { counter = 0 }
    }

    suspend fun outer() {
        mutex.withLock {
            inner() // EXPECT KT-COR-18
        }
    }

    fun raise(alarm: Alarm) {
        alarmFlow.value = alarm // EXPECT KT-FLW-02
        events.tryEmit(alarm) // EXPECT KT-FLW-03
    }

    fun add(alarm: Alarm) {
        rows.value.add(alarm) // EXPECT KT-FLW-07
    }

    suspend fun plus(alarm: Alarm) {
        state.value = state.value + alarm // EXPECT KT-FLW-08
    }

    fun nothing(values: Flow<Double>) {
        values.map { it * 2 }.onEach { println(it) } // EXPECT KT-FLW-01
    }

    fun levels(): Flow<Double> = callbackFlow { // EXPECT KT-FLW-04
        plc.listen { trySend(it) }
        awaitClose { }
    }

    fun follow(values: Flow<Double>) {
        values.map { 100 / it.toInt() }.onEach { println(it) }.launchIn(viewModelScope) // EXPECT KT-FLW-05
    }
}

class Bridge(private val plc: Plc, private val alarms: Flow<Alarm>) {
    private val scope = CoroutineScope(Dispatchers.IO + Job()) // EXPECT KT-COR-06
    private val lock = ReentrantLock()
    private val commands = Channel<Int>()

    fun start() {
        scope.launch { alarms.collectLatest { println(it) } } // EXPECT KT-FLW-02
        scope.launch { plc.read(1) }
    }

    fun handle(socket: Socket) {
        val input = socket.getInputStream()
        while (input.read() >= 0) {
            scope.launch { plc.read(2) } // EXPECT KT-COR-13
        }
    }

    suspend fun waitForAnswer(answers: Channel<Double>): Double = answers.receive() // EXPECT KT-COR-16

    suspend fun change(address: Int): Double {
        lock.lock()
        try {
            return plc.read(address) // EXPECT KT-COR-17
        } finally {
            lock.unlock()
        }
    }

    suspend fun send(numbers: List<Int>) {
        for (n in numbers) commands.send(n)
        commands.close() // EXPECT KT-FLW-12
    }

    suspend fun more(number: Int) = commands.send(number)

    private var polling: Job? = null

    fun poll() {
        polling = scope.launch { // EXPECT KT-COR-20
            while (isActive) {
                println(plc.read(3))
                delay(1_000)
            }
        }
    }

    fun stop() = scope.launch { withContext(Dispatchers.IO) { println("stop") } }
}

fun main() {
    CoroutineScope(Dispatchers.Default).launch { println("start") } // EXPECT KT-COR-19
}
