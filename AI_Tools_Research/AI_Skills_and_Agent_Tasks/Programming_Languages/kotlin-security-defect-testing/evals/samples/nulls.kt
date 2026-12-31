// Values that are missing, and what the program makes of them.
package samples.nulls

import android.content.Context
import android.hardware.usb.UsbManager
import java.io.File
import java.util.Properties

data class Tag(val name: String, val value: Double?, val unit: String?)

interface Connection {
    fun send(text: String)
}

class Store(private val tags: Map<String, Tag>, private val list: List<Tag>) {
    fun fromMap(name: String): Tag = tags[name]!! // EXPECT KT-NUL-01

    fun fromSearch(name: String): Double {
        val tag = list.find { it.name == name }
        return tag!!.value ?: Double.NaN // EXPECT KT-NUL-01
    }

    fun count(folder: String): Int = File(folder).listFiles().size // EXPECT KT-NUL-02

    fun sizes(folder: File): Long {
        var sum = 0L
        for (f in folder.listFiles()) { // EXPECT KT-NUL-02
            sum += f.length()
        }
        return sum
    }

    fun host(p: Properties): String {
        val host: String = p.getProperty("plc.host") // EXPECT KT-NUL-03
        return host.trim()
    }

    fun first(text: Any?): String = text as String // EXPECT KT-NUL-05
}

class Reader(private val connection: Connection?) {
    private lateinit var session: Connection
    var last: Tag? = null // EXPECT KT-THR-01

    fun open(next: Connection) {
        session = next
    }

    fun poll() {
        session.send("poll") // EXPECT KT-NUL-04
    }

    fun setpoint(temperature: Double?): Double {
        val setpoint = temperature ?: 0.0 // EXPECT KT-NUL-06
        return setpoint
    }

    fun openValve() {
        connection?.send("open valve 4") // EXPECT KT-NUL-07
    }

    fun label(tag: Tag): String = "Level: ${tag.value} ${tag.unit ?: "%"}" // EXPECT KT-NUL-08

    fun show(): String {
        if (last != null) {
            return last!!.name // EXPECT KT-NUL-09
        }
        return "no value"
    }

    fun forget() {
        Thread { last = null }.start()
    }

    fun usb(context: Context): Int {
        val manager = context.getSystemService(Context.USB_SERVICE) as UsbManager?
        return manager!!.deviceList.size // EXPECT KT-NUL-10
    }
}

class Order {
    private val total = count() // EXPECT KT-NUL-11
    private val parts = listOf("a", "bb")

    private fun count(): Int = parts.sumOf { it.length }

    fun size(): Int = total
}

abstract class Screen(title: String) {
    init {
        draw(title) // EXPECT KT-NUL-12
    }

    abstract fun draw(title: String)
}

class ValveScreen(private val valve: String) : Screen("Valve") {
    override fun draw(title: String) {
        println(title + valve.length)
    }
}
