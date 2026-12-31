// Texts and times.
package samples.texts

import java.text.SimpleDateFormat
import java.time.Duration
import java.time.Instant
import java.time.LocalDate
import java.time.LocalDateTime
import java.time.format.DateTimeFormatter
import java.util.Calendar
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.delay
import org.slf4j.LoggerFactory

private val log = LoggerFactory.getLogger("texts")

class Line(private val raw: String) {
    fun code(): String = raw.substring(0, 4) // EXPECT KT-STR-01

    fun second(): String = raw.split(";")[1] // EXPECT KT-STR-02

    fun before(): String = raw.substring(0, raw.indexOf("=")) // EXPECT KT-STR-03

    fun wire(value: Double): String = "%.2f".format(value) // EXPECT KT-STR-04

    fun tagName(): Boolean = Regex("[A-Z]{2}[0-9]{3}").containsMatchIn(raw) // EXPECT KT-STR-05

    fun bytes(): ByteArray = (raw as java.lang.String).getBytes() // EXPECT KT-STR-09

    fun key(secret: ByteArray): String = String(secret) // EXPECT KT-STR-10

    fun digit(): Int = raw[0].code // EXPECT KT-STR-14

    fun clean(): String {
        raw.trim() // EXPECT KT-STR-15
        return raw
    }

    fun state(tag: Line): String = "state $tag.raw" // EXPECT KT-STR-16
}

fun find(names: List<String>): List<String> {
    val pattern = readln()
    return names.filter { it.matches(Regex(pattern)) } // EXPECT KT-STR-07 KT-STR-08
}

fun slow(): Boolean {
    val text = readln()
    return Regex("^(\\w+\\s?)*$").matches(text) // EXPECT KT-STR-06
}

fun report(rows: List<String>): String {
    var text = ""
    for (row in rows) {
        text += row + "\n" // EXPECT KT-STR-11
    }
    return text
}

fun few(name: String): String = String.format(Locale.ROOT, "%s is %d", name) // EXPECT KT-STR-12

fun message() {
    val text = readln()
    println(String.format(Locale.ROOT, text)) // EXPECT KT-STR-13
}

fun command() {
    val word = readln()
    if (word == "stop") println("stopping") // EXPECT KT-STR-17
}

class Clock {
    private var begin = System.currentTimeMillis()

    fun late(): Boolean = System.currentTimeMillis() - begin > 5000 // EXPECT KT-TIM-01

    suspend fun pause(pauseSeconds: Long) {
        delay(pauseSeconds) // EXPECT KT-TIM-02
    }

    fun stamp(): String = LocalDateTime.now().toString() // EXPECT KT-TIM-03

    fun day(date: Date): String = SimpleDateFormat("YYYY-MM-dd hh:mm", Locale.ROOT).format(date) // EXPECT KT-TIM-04

    fun tomorrow(now: Instant): Instant = now.plus(Duration.ofHours(24)) // EXPECT KT-TIM-06

    fun month(date: Date): String = SimpleDateFormat("dd MMM yyyy").format(date) // EXPECT KT-TIM-07

    fun birthday(): LocalDate = LocalDate.parse(readln(), DateTimeFormatter.ISO_DATE) // EXPECT KT-TIM-09

    companion object {
        private val shared = SimpleDateFormat("HH:mm", Locale.ROOT) // EXPECT KT-TIM-05

        fun time(date: Date): String = shared.format(date)
    }
}
