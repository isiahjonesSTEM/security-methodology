// Commands to a plant, done in the right way: limits, login, record, answer, quality and age.
package samples.cleanplant

import com.ghgande.j2mod.modbus.ModbusException
import com.ghgande.j2mod.modbus.facade.ModbusTCPMaster
import com.ghgande.j2mod.modbus.procimg.SimpleRegister
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.Application
import io.ktor.server.auth.authenticate
import io.ktor.server.auth.principal
import io.ktor.server.auth.jwt.JWTPrincipal
import io.ktor.server.request.receive
import io.ktor.server.response.respond
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import kotlinx.serialization.Serializable
import org.slf4j.LoggerFactory
import java.time.Clock
import java.time.Duration
import java.time.Instant

@JvmInline
value class Celsius(val value: Double)

@Serializable
data class SetpointRequest(val celsius: Double) {
    init {
        require(celsius.isFinite() && celsius in 5.0..60.0) { "outside of 5 to 60 degrees Celsius" }
    }
}

data class Value(val celsius: Celsius, val good: Boolean, val at: Instant)

class Heating(private val master: ModbusTCPMaster, private val clock: Clock) {
    private val audit = LoggerFactory.getLogger("audit")
    private var newest: Value? = null

    /** Address 41 of the list of the maker, tenths of a degree; the controller has limits of its own. */
    fun writeSetpoint(person: String, target: Celsius): Boolean {
        require(target.value.isFinite() && target.value in 5.0..60.0)
        val raw = Math.round(target.value * 10).toInt()
        return try {
            master.writeSingleRegister(1, 40, SimpleRegister(raw))
            val back = master.readMultipleRegisters(1, 40, 1).first().value
            audit.info("{} set {} to {} degrees Celsius, read back {}", person, "heating 1", target.value, back)
            back == raw
        } catch (e: ModbusException) {
            audit.warn("{}: setpoint of heating 1 failed", person, e)
            false
        }
    }

    fun current(): Value? {
        val value = newest ?: return null
        val old = Duration.between(value.at, clock.instant()) > Duration.ofSeconds(10)
        return if (old) value.copy(good = false) else value
    }
}

fun Application.heating(heating: Heating) {
    routing {
        authenticate("operators") {
            get("/heating") {
                val value = heating.current() ?: return@get call.respond(HttpStatusCode.ServiceUnavailable)
                call.respond(if (value.good) HttpStatusCode.OK else HttpStatusCode.GatewayTimeout)
            }
            post("/heating/setpoint") {
                val person = call.principal<JWTPrincipal>()?.subject ?: return@post call.respond(HttpStatusCode.Unauthorized)
                val request = call.receive<SetpointRequest>()
                val done = heating.writeSetpoint(person, Celsius(request.celsius))
                call.respond(if (done) HttpStatusCode.OK else HttpStatusCode.BadGateway)
            }
        }
    }
}
