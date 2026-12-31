// Numbers that are too large, cut off or not a number.
package samples.numbers

import java.io.DataInputStream
import java.math.BigDecimal
import java.net.Socket

interface Drive {
    fun setSpeed(value: Double)
}

data class Range(val low: Double, val high: Double)

class Frames(private val socket: Socket, private val drive: Drive) {
    private val input = DataInputStream(socket.getInputStream())

    fun total(): Int {
        val count = input.readInt()
        return count * 20 // EXPECT KT-NUM-01
    }

    fun port(): Short {
        val number = input.readInt()
        return number.toShort() // EXPECT KT-NUM-02
    }

    fun days(days: Int): Long = (days * 86400000).toLong() // EXPECT KT-NUM-03

    fun share(): Int {
        val parts = input.readInt()
        return 1000 / parts // EXPECT KT-NUM-04
    }

    fun percent(done: Int, all: Int): Double = (done / all * 100).toDouble() // EXPECT KT-NUM-05

    fun same(flow: Double, share: Double, wanted: Double): Boolean = flow * share == wanted // EXPECT KT-NUM-06

    fun speed() {
        val speed = input.readDouble()
        drive.setSpeed(speed) // EXPECT KT-NUM-07 KT-SCD-01
    }

    fun unknown(value: Double): Boolean = value == Double.NaN // EXPECT KT-NUM-08

    fun register(bytes: ByteArray): Int {
        require(bytes.size >= 2)
        return (bytes[0].toInt() shl 8) + bytes[1].toInt() // EXPECT KT-NUM-09
    }

    fun word(high: Int, low: Int): Int = high shl 8 + low // EXPECT KT-NUM-10

    fun step(): Int {
        val position = input.readDouble()
        return position.toInt() // EXPECT KT-NUM-11
    }

    fun rounded(average: Double): Int = (average * 1.8 + 32).toInt() // EXPECT KT-NUM-12
}

class Bill(private val price: Double) { // EXPECT KT-NUM-13
    fun sum(count: Int): Double = price * count

    fun exact(price: Double): BigDecimal = BigDecimal(price) // EXPECT KT-NUM-14

    fun third(price: BigDecimal): BigDecimal = price.divide(BigDecimal("3")) // EXPECT KT-NUM-14
}

class Bits {
    fun high(value: Int): Int = value shl 32 // EXPECT KT-NUM-15

    fun rest(all: UInt, used: UInt): UInt = all - used // EXPECT KT-NUM-16

    fun negative(items: List<String>): Boolean = items.size < 0 // EXPECT KT-NUM-17

    fun slot(key: String, slots: Array<String>): String = slots[key.hashCode() % slots.size] // EXPECT KT-NUM-18

    fun equal(a: Int?, b: Int?): Boolean = a === b // EXPECT KT-NUM-19
}
