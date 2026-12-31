// Control flow, and data that is read and written.
package samples.control

import com.fasterxml.jackson.annotation.JsonTypeInfo
import com.fasterxml.jackson.databind.ObjectMapper
import com.google.gson.Gson
import java.io.File
import java.io.InputStream
import java.io.ObjectInputStream
import java.net.Socket
import javax.xml.parsers.DocumentBuilderFactory
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import org.springframework.data.repository.CrudRepository
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody

sealed class State {
    object Idle : State()
    object Running : State()
    data class Failed(val reason: String) : State()
}

class Unit7(private val rows: List<String>) {
    private var done = false
    private var name = ""

    fun act() {
        val command = readln()
        when (command) { // EXPECT KT-CTL-01
            "start" -> println("start")
            "stop" -> println("stop")
        }
    }

    fun color(state: State): String = when (state) {
        is State.Idle -> "gray"
        else -> "green" // EXPECT KT-CTL-02
    }

    fun forget() {
        rows.forEach { row -> { println(row) } } // EXPECT KT-CTL-03
    }

    fun search(word: String): Boolean {
        rows.forEach {
            if (it != word) return false // EXPECT KT-CTL-04
        }
        return true
    }

    fun both(value: Double?) {
        value?.let { save(it) } ?: println("no value") // EXPECT KT-CTL-05
    }

    private fun save(value: Double): Double? = if (value > 0) value else null

    fun twice(level: Int): String = when {
        level > 10 -> "high"
        level > 10 -> "very high" // EXPECT KT-CTL-06
        else -> "normal"
    }

    fun waitForEnd() {
        val limit = 3
        while (limit > 0) { // EXPECT KT-CTL-07
            println("waiting")
        }
    }

    fun depth(node: String): Int = 1 + depth(node.drop(1)) // EXPECT KT-CTL-08

    fun build(other: StringBuilder): StringBuilder = StringBuilder().apply {
        other.apply {
            append("a") // EXPECT KT-CTL-09
        }
    }

    fun ready(text: String?): Boolean = (text != null) and (text!!.length > 3) // EXPECT KT-CTL-10

    fun never(): Int {
        return 1
        println("never") // EXPECT KT-CTL-11
    }

    fun allowed(mode: String): Boolean = mode != "auto" || mode != "manual" // EXPECT KT-CTL-12

    fun safe(level: Double): Double? = level.takeIf { it > 100.0 } ?: error("too high") // EXPECT KT-CTL-13
}

data class Order(val id: Int, val unit: String, val count: Int = 1)

@Serializable
data class SetpointCommand(val pump: String, val setpoint: Double = 0.0) // EXPECT KT-JSN-02

@Serializable
data class Limit(val unit: String, val value: Double)

data class Account(val id: Long, val name: String, val isAdmin: Boolean)

interface Accounts : CrudRepository<Account, Long>

enum class Phase { ONE, TWO }

@Serializable
data class Report(val phase: Phase, val note: String) // EXPECT KT-JSN-13

@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS) // EXPECT KT-JSN-06
open class Shape

class Files(private val socket: Socket, private val accounts: Accounts) {
    private val lax = Json { ignoreUnknownKeys = true }

    fun order(text: String): Order = Gson().fromJson(text, Order::class.java) // EXPECT KT-JSN-01 KT-JSN-10

    fun command(text: String): SetpointCommand = lax.decodeFromString<SetpointCommand>(text) // EXPECT KT-JSN-03

    fun limit(): Double {
        val limit = Json.decodeFromString<Limit>(socket.getInputStream().bufferedReader().readLine()) // EXPECT KT-JSN-04
        return limit.value
    }

    fun objects(): Any = ObjectInputStream(socket.getInputStream()).readObject() // EXPECT KT-JSN-05

    fun typed(mapper: ObjectMapper): ObjectMapper = mapper.enableDefaultTyping() // EXPECT KT-JSN-06

    fun write(name: String, value: Double): String = "{\"name\": \"$name\", \"value\": $value}" // EXPECT KT-JSN-07

    fun xml(stream: InputStream): String {
        val factory = DocumentBuilderFactory.newInstance()
        return factory.newDocumentBuilder().parse(stream).documentElement.tagName // EXPECT KT-JSN-08
    }

    fun all(): String = socket.getInputStream().bufferedReader().readText() // EXPECT KT-JSN-09

    fun idOf(row: Map<String, Any>): Long = (row["id"] as Double).toLong() // EXPECT KT-JSN-11 KT-NUL-05

    @PostMapping("/accounts")
    fun create(@RequestBody account: Account): Account = accounts.save(account) // EXPECT KT-JSN-12
}

fun config(): String = File("app.json").readText()
