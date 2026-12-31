// Lists, maps, equality and data classes.
package samples.lists

import java.net.Socket
import java.io.DataInputStream

data class Point(val name: String, var value: Double) // EXPECT KT-CLS-03

data class Frame(val id: Int, val bytes: ByteArray) // EXPECT KT-COL-13

data class Login(val user: String, val password: String) // EXPECT KT-CLS-04

private val UNITS = arrayOf("bar", "kPa", "psi")

val visited = HashSet<Point>()

data class Pump(val id: Int) {
    var speed: Double = 0.0 // EXPECT KT-CLS-02
}

data class Limits(val low: Double, val high: Double, val step: Double)

class Trend(private val socket: Socket) {
    private val values = mutableListOf<Double>()
    private val names = HashMap<String, Point>()

    fun at(points: List<Point>): Point {
        val index = DataInputStream(socket.getInputStream()).readInt()
        return points[index] // EXPECT KT-COL-01
    }

    fun unit(): String {
        val code = socket.getInputStream().readNBytes(64)[0] // EXPECT KT-PRT-05
        return UNITS[code.toInt() and 0x0F] // EXPECT KT-COL-01
    }

    fun newest(points: List<Point>): Point = points.last() // EXPECT KT-COL-02

    fun all(points: List<Point>): Double {
        var sum = 0.0
        for (i in 0..points.size) { // EXPECT KT-COL-03
            sum += points[i].value
        }
        return sum
    }

    fun back(points: List<Point>) {
        for (i in 10..0) println(points.getOrNull(i)) // EXPECT KT-COL-04
    }

    fun drop(points: MutableList<Point>) {
        for (p in points) {
            if (p.value < 0) points.remove(p) // EXPECT KT-COL-05
        }
    }

    fun history(): List<Double> = values // EXPECT KT-COL-06

    fun sorted(points: MutableList<Point>): List<Point> {
        points.sortedBy { it.name } // EXPECT KT-COL-07
        return points
    }

    fun print(points: List<Point>) {
        points.asSequence().filter { it.value > 0 }.map { println(it) } // EXPECT KT-COL-08
    }

    fun named(points: Map<String, Point>): Point {
        val name = readln()
        return points.getValue(name) // EXPECT KT-COL-09
    }

    fun pair(ids: List<Int>, rows: List<Double>): Map<Int, Double> = ids.zip(rows).toMap() // EXPECT KT-COL-11

    fun byName(points: List<Point>): Map<String, Point> = points.associateBy { it.name } // EXPECT KT-COL-12

    fun wrong(ids: List<Int>, name: String): Boolean = (ids as List<Any>).contains(name) || ids.contains<Any>(name) // EXPECT KT-COL-14

    fun buffer(): ByteArray {
        val size = DataInputStream(socket.getInputStream()).readInt()
        return ByteArray(size) // EXPECT KT-COL-15
    }

    fun missing(wanted: List<String>, have: List<String>): Int {
        var count = 0
        for (w in wanted) {
            if (!have.contains(w)) count++ // EXPECT KT-COL-16
        }
        return count
    }
}

object Cache {
    private val seen = HashMap<String, Double>() // EXPECT KT-COL-10

    fun put(name: String, value: Double) {
        seen[name] = value
    }

    fun get(name: String): Double? = seen[name]
}

class Key(val name: String) {
    override fun equals(other: Any?): Boolean = other is Key && other.name == name // EXPECT KT-CLS-01
}

class Gauge(limits: Limits, name: String) {
    var name: String = name
    val limits: Limits = limits

    var level: Double = 0.0
        get() = level // EXPECT KT-CLS-07

    fun range(): Double {
        val (high, low) = limits // EXPECT KT-CLS-05
        return high - low
    }

    fun rename(name: String) {
        this.name = this.name // EXPECT KT-CLS-09
    }

    fun check(low: Double, high: Double): Boolean = low < high

    fun swap(low: Double, high: Double): Boolean = check(high, low) // EXPECT KT-CLS-06

    fun sameName(other: Gauge): Boolean = name === other.name // EXPECT KT-CLS-10

    companion object {
        val DEFAULTS = doubleArrayOf(0.0, 100.0) // EXPECT KT-CLS-11
    }
}

object Session { // EXPECT KT-CLS-08
    var connection: Socket? = null
}

class Job1(val priority: Int) : Comparable<Job1> {
    override fun compareTo(other: Job1): Int = priority - other.priority // EXPECT KT-CLS-12
}
