// The border to Java, to C, to Swift and to the browser.
package samples.borders

import javax.script.ScriptEngineManager
import kotlin.reflect.full.declaredMemberProperties
import kotlin.reflect.jvm.isAccessible
import kotlinx.browser.document
import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.CPointer
import kotlinx.cinterop.StableRef
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.nativeHeap
import kotlinx.cinterop.readBytes

data class Setpoint(val pump: String, val value: Double)

class Loader {
    fun create(): Any {
        val name = readln()
        return Class.forName(name).getDeclaredConstructor().newInstance() // EXPECT KT-JVA-01
    }

    fun formula(): Any? {
        val text = readln()
        return ScriptEngineManager().getEngineByName("kts").eval(text) // EXPECT KT-JVA-02
    }

    fun cast(rows: Any): List<Setpoint> = rows as List<Setpoint> // EXPECT KT-JVA-04

    fun hidden(target: Setpoint): Any? {
        val field = Setpoint::class.java.getDeclaredField("value")
        field.isAccessible = true // EXPECT KT-JVA-06
        return field.get(target)
    }

    @Suppress("UNCHECKED_CAST", "UNSAFE_CALL") // EXPECT KT-JVA-07
    fun muted(map: Map<String, String>): Int = map.size
}

internal class Core {
    internal fun resetInterlock() = println("reset") // EXPECT KT-JVA-03
}

object Tools {
    fun scale(value: Double, factor: Double = 1.0): Double = value * factor
}

class Shared(private val names: java.util.ArrayList<String>) {
    fun list(): List<String> = names // EXPECT KT-JVA-05
}

class Native1 {
    fun outside(): CPointer<ByteVar> = memScoped { allocArray<ByteVar>(16) } // EXPECT KT-NAT-01

    fun leak(size: Int): CPointer<ByteVar> = nativeHeap.allocArray<ByteVar>(size) // EXPECT KT-NAT-01

    fun copy(data: CPointer<ByteVar>, length: Int): ByteArray = data.readBytes(length) // EXPECT KT-NAT-02

    fun keep(target: Any): StableRef<Any> = StableRef.create(target) // EXPECT KT-NAT-03

    fun library() {
        val path = readln()
        System.load(path) // EXPECT KT-NAT-04
    }

    external fun writeOutput(address: Int, value: Int): Int // EXPECT KT-NAT-05

    fun page() {
        val name = readln()
        document.getElementById("name")?.innerHTML = name // EXPECT KT-NAT-07
    }

    fun browser(row: dynamic): Double = row.value.unsafeCast<Double>() // EXPECT KT-NAT-08
}
