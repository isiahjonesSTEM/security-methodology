// Failures that get lost, and failures that end the program.
package samples.errors

import java.io.File
import java.io.IOException
import java.util.concurrent.locks.ReentrantLock
import kotlin.system.exitProcess
import kotlinx.coroutines.delay

enum class Mode { AUTO, MANUAL }

interface Link {
    fun read(address: Int): Int
    suspend fun ask(address: Int): Int
    fun close()
}

class Poller(private val link: Link) {
    private var running = false
    private var step = 0
    private val lock = ReentrantLock()

    fun nothing(address: Int) {
        try {
            link.read(address)
        } catch (e: IOException) { // EXPECT KT-EXC-01
        }
    }

    fun level(address: Int): Int {
        var level = 0
        try {
            level = link.read(address)
        } catch (e: IOException) { // EXPECT KT-EXC-02
            println("read failed: $e")
        }
        return level
    }

    fun everything(address: Int): Int? = try {
        link.read(address)
    } catch (e: Throwable) { // EXPECT KT-EXC-03
        println(e)
        throw IllegalStateException("no value", e)
    }

    suspend fun loop() {
        while (running) {
            try {
                link.ask(1)
                delay(1000)
            } catch (e: Exception) { // EXPECT KT-EXC-04
                println("again: $e")
            }
        }
    }

    suspend fun quiet(address: Int): Int = runCatching { link.ask(address) }.getOrElse { -1 } // EXPECT KT-EXC-04

    fun forgotten(address: Int) {
        runCatching { link.read(address) } // EXPECT KT-EXC-05
    }

    fun names(file: File): List<String> = try {
        file.readLines()
    } catch (e: IOException) { // EXPECT KT-EXC-06
        emptyList()
    }

    fun load(file: File): String {
        try {
            return file.readText()
        } catch (e: IOException) {
            throw IllegalStateException("cannot load ${file.name}") // EXPECT KT-EXC-07
        }
    }

    fun hidden(address: Int): Int {
        try {
            return link.read(address)
        } finally {
            return 0 // EXPECT KT-EXC-08
        }
    }

    fun mode(args: Array<String>): Mode = Mode.valueOf(args[0]) // EXPECT KT-EXC-09 KT-COL-01

    fun speed(): Int {
        val text = readLine() ?: return 0
        return text.toInt() // EXPECT KT-EXC-09
    }

    fun limit(value: Double): Double {
        assert(value < 90.0) { "too hot" } // EXPECT KT-EXC-10
        return value
    }

    fun later(mode: Mode): Int = when (mode) {
        Mode.AUTO -> 1
        Mode.MANUAL -> TODO("write it") // EXPECT KT-EXC-11
    }

    fun stop(code: Int) {
        if (code > 3) {
            exitProcess(code) // EXPECT KT-EXC-12
        }
    }

    fun start(address: Int) {
        running = true // EXPECT KT-EXC-14
        step = link.read(address)
        step += 1
    }

    fun clean(folder: File) {
        File(folder, "old.csv").delete() // EXPECT KT-EXC-15
    }

    suspend fun connect(address: Int) {
        while (true) { // EXPECT KT-EXC-16
            try {
                link.ask(address)
                return
            } catch (e: IOException) {
                println("retry $e")
            }
        }
    }

    fun change(address: Int): Int {
        lock.lock()
        val value = link.read(address) // EXPECT KT-EXC-17
        lock.unlock()
        return value
    }

    fun handler() {
        Thread.setDefaultUncaughtExceptionHandler { _, e -> println("ignored $e") } // EXPECT KT-EXC-18
    }
}

object Api {
    @JvmStatic
    fun readState(path: String): String { // EXPECT KT-EXC-13
        if (path.isEmpty()) throw IOException("no path")
        return File(path).readText()
    }
}
