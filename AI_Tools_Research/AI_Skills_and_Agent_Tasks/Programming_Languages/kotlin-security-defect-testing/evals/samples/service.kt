// A small service beside a plant: limits, addresses, times and records.
package samples.service

import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.auth.authenticate
import io.ktor.server.request.receive
import io.ktor.server.request.receiveMultipart
import io.ktor.server.response.respond
import io.ktor.server.response.respondText
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.server.websocket.WebSockets
import jakarta.servlet.http.HttpServletRequest
import kotlinx.serialization.Serializable
import java.time.Instant

@Serializable
data class Reading(val sensor: String, val time: Long, val temperature: Double)

interface Pumps {
    fun setPump(id: Int, on: Boolean)
}

class Service(private val pumps: Pumps) {
    private var newest: Instant = Instant.EPOCH

    fun Application.start() {
        install(WebSockets) // EXPECT KT-WEB-08
        routing {
            authenticate("token") {
                post("/upload") {
                    val parts = call.receiveMultipart() // EXPECT KT-WEB-08
                    call.respond(parts.toString())
                }
                post("/pumps/stop") {
                    pumps.setPump(1, false) // EXPECT KT-ACC-09
                    call.respondText("ok")
                }
                post("/reading") {
                    val reading = call.receive<Reading>()
                    newest = Instant.ofEpochMilli(reading.time) // EXPECT KT-TIM-08
                    call.respondText("ok")
                }
            }
        }
    }

    fun authFilter(request: HttpServletRequest): Boolean {
        if (request.requestURI.startsWith("/admin")) return false // EXPECT KT-WEB-14
        return true
    }

    fun last(): Instant = newest
}
