"""One small class with many kinds of defect, and a proof for each. Used by run_evals.py to test the prover."""

STATION = '''package plant

import java.io.File
import java.io.InputStream
import java.io.ObjectInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.HashMap
import vendor.bus.Line

class Station {
    private val limits = HashMap<String, Int>()
    private val a = Any()
    private val b = Any()
    @Volatile
    private var count = 0
    private var pump = false
    private var room = ByteArray(0)

    fun limit(tag: String): Int {
        return limits.get(tag)!!
    }

    fun firstHigh(values: List<Int>): Int {
        val n = values.size
        return n + values.first { it > 90 }
    }

    fun recipe(folder: File, name: String): ByteArray {
        return File(folder, name).readBytes()
    }

    fun ping(host: String): Process {
        return Runtime.getRuntime().exec(arrayOf("/bin/sh", "-c", "echo " + host))
    }

    fun load(from: InputStream): Any? {
        return ObjectInputStream(from).readObject()
    }

    fun both(turn: Boolean) {
        synchronized(if (turn) a else b) {
            Thread.sleep(50)
            synchronized(if (turn) b else a) {
                count++
            }
        }
    }

    fun hit() {
        count += 1
    }

    fun tag(s: String): Boolean {
        return Regex("(.*a){20}b").matches(s)
    }

    fun take(length: Int) {
        room = ByteArray(length)
    }

    fun dose(measure: () -> Unit) {
        pump = true
        measure()
        pump = false
    }

    fun stop(word: String) {
        if (word == "quit") {
            System.exit(3)
        }
    }

    fun word(high: Byte, low: Byte): Int {
        return (high.toInt() shl 8) or low.toInt()
    }

    fun ask(line: Line): Int {
        return line.read(4)[3].toInt()
    }

    fun call(host: String, port: Int) {
        val s = Socket()
        s.connect(InetSocketAddress(host, port), 500)
        s.close()
    }

    fun send(address: ByteArray) {
        val s = DatagramSocket()
        s.send(DatagramPacket(ByteArray(1), 1, InetAddress.getByAddress(address), 9))
        s.close()
    }

    fun wrong(x: Int): Int {
        return x * 2
    }

    fun scaled(x: Int): Int {
        return Scale.times(x, FACTOR)
    }
}
'''
SCALE = '''package plant;

public final class Scale {
    private Scale() {
    }

    public static int times(int x, int y) {
        return x * y;
    }
}
'''
FACTOR = '''package plant

const val FACTOR = 100000
'''
LINE = '''package vendor.bus

open class Line {
    open fun read(n: Int): ByteArray {
        return ByteArray(n)
    }
}
'''
PUMP = '''package plant

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

class Pump {
    var rounds = 0

    fun start(scope: CoroutineScope): Job = scope.launch {
        while (rounds < 400) {
            try {
                rounds++
                delay(5)
            } catch (e: Exception) {
                println("read failed")
            }
        }
    }

    suspend fun first(wait: suspend () -> Int): Int {
        return try {
            wait()
        } catch (e: CancellationException) {
            throw e
        }
    }
}
'''


def proof(normal, control, attack, more=""):
    return f'''package plant

import java.io.*
import java.util.*
import proof.Check
import vendor.bus.Line

val s = Station()
val work = File(System.getenv("PROOF_WORK"))

fun normalUse(): Boolean {{
    {normal}
}}

fun control(): Boolean {{
    {control}
}}

fun attack(): Boolean {{
    {attack}
}}
{more}'''


PUMPS = '''package plant

import kotlinx.coroutines.*

fun rounds(stop: Boolean): Int = runBlocking {
    val p = Pump()
    val job = p.start(CoroutineScope(Dispatchers.Default))
    delay(100)
    if (stop) job.cancel()
    val before = p.rounds
    delay(300)
    if (stop) p.rounds - before else before
}

fun normalUse(): Boolean = rounds(false) > 1

fun control(): Boolean = rounds(false) == 0

fun attack(): Boolean = rounds(true) > 5
'''

LIMITS = 'limits(mapOf("a" to 4))'
KEEP = '''
@Suppress("UNCHECKED_CAST")
fun limits(m: Map<String, Int>) {
    (Check.get(s, "limits") as MutableMap<String, Int>).putAll(m)
}
'''
# name: (rule, text in the flagged line, normal use, control, attack, more, settings, expected result, text expected in the answer)
CASES = {
    "a missing value and !!": ("NUL-01", "limits.get(tag)", f'{LIMITS}; return s.limit("a") == 4', f'{LIMITS}; return s.limit("a") != 4', 's.limit("none"); return false', KEEP, {}, "confirmed", "NullPointerException"),
    "a failure inside an inline function": ("COL-01", "values.first", "return s.firstHigh(listOf(1, 95)) == 97", "return s.firstHigh(listOf(99)) != 100", "s.firstHigh(listOf(1, 2)); return false", "", {}, "confirmed", "NoSuchElementException"),
    "a file outside its folder": ("FIL-01", "File(folder, name)", 'return s.recipe(make(), "one").size == 3', 'return try { s.recipe(make(), "two"); true } catch (e: IOException) { false }', 'return String(s.recipe(make(), "../marker")) == "marker"',
                                  '''
fun make(): File {
    val f = File(work, "recipes")
    f.mkdir()
    File(f, "one").writeBytes(ByteArray(3))
    File(work, "marker").writeText("marker")
    return f
}
''', {}, "confirmed", ""),
    "text that becomes a command": ("CMD-01", "exec(", 'return s.ping("a").waitFor() == 0', 's.ping("plant").waitFor(); return File(work, "marker").exists()', 's.ping("a; touch marker").waitFor(); return File(work, "marker").exists()', "", {}, "confirmed", ""),
    "a stored object that nobody expected": ("JSN-05", "readObject", 'return s.load(store("text")) == "text"', 's.load(store("text")); return made', 's.load(store(Strange())); return made',
                                             '''
var made = false

class Strange : Serializable {
    private fun readObject(from: ObjectInputStream) {
        made = true
    }
}

fun store(o: Any): InputStream {
    val b = ByteArrayOutputStream()
    val out = ObjectOutputStream(b)
    out.writeObject(o)
    out.flush()
    return ByteArrayInputStream(b.toByteArray())
}
''', {}, "confirmed", ""),
    "two threads that wait for each other": ("THR-05", "synchronized(if (turn) b else a)", "s.both(true); s.both(false); return true", "s.both(true); s.both(true); return false", 'val t = Thread { s.both(false) }; t.start(); s.both(true); t.join(); return false', "", {}, "confirmed", "wait for each other"),
    "an update that gets lost": ("THR-06", "count += 1", 's.hit(); return Check.get(s, "count") == 1', 'for (i in 1..90000) s.hit(); return Check.get(s, "count") != 90000', 'val r = Runnable { for (i in 1..100000) s.hit() }; repeat(40) { Check.set(s, "count", 0); Check.race(1, r, r, r, r); if (Check.get(s, "count") != 400000) return true }; return false', "", {"java_flags": ["-Xint"]}, "confirmed", ""),
    "a pattern that never ends": ("STR-05", "Regex(", 'return s.tag("a".repeat(22) + "b")', 'return !s.tag("a".repeat(24) + "b")', 'return s.tag("a".repeat(60))', "", {"seconds": 3}, "confirmed", "no answer in time"),
    "a length that takes all memory": ("COL-15", "ByteArray(length)", "s.take(10); return true", "s.take(1000); return false", "s.take(Int.MAX_VALUE - 9); return false", "", {}, "confirmed", "OutOfMemoryError"),
    "a pump that keeps running after an exception": ("SAF-04", "measure()", 's.dose { }; return Check.get(s, "pump") == false', 's.dose { }; return Check.get(s, "pump") == true', 'try { s.dose { throw IllegalStateException("sensor") } } catch (e: IllegalStateException) { return Check.get(s, "pump") == true }; return false', "", {}, "confirmed", ""),
    "a word that ends the whole program": ("EXC-12", "System.exit(3)", 's.stop("go"); return true', 's.stop("stop"); return false', 's.stop("quit"); return false', "", {}, "confirmed", "ended the whole program"),
    "two bytes that become a wrong number": ("NUM-09", "shl 8", "return s.word(1, 2) == 258", "return s.word(0, 100) != 100", "return s.word(1, 200.toByte()) != 456", "", {}, "confirmed", ""),
    "code that needs a library that is not here": ("COL-01", "line.read(4)", "return s.ask(Line()) == 0", "return s.ask(Line()) != 0", "s.ask(object : Line() { override fun read(n: Int) = ByteArray(1) }); return false", "", {}, "confirmed", "ArrayIndexOutOfBounds"),
    "code that uses other Kotlin and Java files": ("NUM-01", "Scale.times", "return s.scaled(3) == 300000", "return s.scaled(20000) != 2000000000", "return s.scaled(30000) < 0", "", {}, "confirmed", ""),
    "a coroutine that cannot be stopped": ("EXC-04", "catch (e: Exception)", None, None, None, PUMPS, {}, "confirmed", ""),
    "correct code": ("NUM-01", "return x * 2", "return s.wrong(2) == 4", "return s.wrong(3) != 6", "return s.wrong(5) == 11", "", {}, "not_reproduced", ""),
    "a server on this machine may be used": ("NET-03", "s.connect(", 's.call("localhost", Check.server(ByteArray(1), false)); return true', 's.call("127.0.0.1", Check.server(ByteArray(1), true)); return false', "return false", "", {}, "not_reproduced", ""),
    "a connection that leaves this machine": ("NET-03", "s.connect(", 's.call("127.0.0.1", Check.server(ByteArray(1), false)); return true', "return false", 's.call("192.0.2.1", 80); return true', "", {}, "inconclusive", "leave this machine: 192.0.2.1"),
    "a datagram that leaves this machine": ("NET-03", "s.send(DatagramPacket", "s.send(byteArrayOf(127, 0, 0, 1)); return true", "return false", "s.send(byteArrayOf(192.toByte(), 0, 2, 1)); return true", "", {}, "inconclusive", "leave this machine: 192.0.2.1"),
    "a proof that never runs the flagged line": ("NUM-01", "return x * 2", "return true", "return false", "return true", "", {}, "inconclusive", "never ran"),
    "a proof that calls harmless input an attack": ("NUM-01", "return x * 2", "return s.wrong(2) == 4", "return s.wrong(3) == 6", "return true", "", {}, "inconclusive", "harmless input"),
    "a proof that fails by itself": ("NUM-01", "return x * 2", "return s.wrong(2) == 4", "return s.wrong(3) != 6", 's.wrong(1); throw IllegalStateException("mine")', "", {}, "inconclusive", "outside the flagged"),
    "a proof that does not compile": ("NUM-01", "return x * 2", "return 1", "return false", "return true", "", {}, "inconclusive", "does not compile"),
}
EVERYWHERE = {"a missing value and !!", "a failure inside an inline function"}      # tried with every Kotlin version found
STUBS = {"stubs/vendor/bus/Line.kt": LINE}


def files():
    return {"src/main/kotlin/plant/Station.kt": STATION, "src/main/kotlin/plant/Factor.kt": FACTOR, "src/main/java/plant/Scale.java": SCALE, "src/main/kotlin/plant/Pump.kt": PUMP}


def text_of(case):
    """(the proof, the file it is about)"""
    return (case[5], "src/main/kotlin/plant/Pump.kt") if case[2] is None else (proof(*case[2:6]), "src/main/kotlin/plant/Station.kt")
