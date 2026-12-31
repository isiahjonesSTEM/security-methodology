// An assistant in an operator app: an AI model, and tools that it can call.
package samples.assistant

import ai.koog.agents.core.tools.annotations.Tool
import com.ghgande.j2mod.modbus.facade.ModbusTCPMaster
import com.ghgande.j2mod.modbus.procimg.SimpleRegister
import com.google.firebase.ai.GenerativeModel
import io.ktor.server.application.Application
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing

private const val HIGHEST = 80

class Assistant(private val model: GenerativeModel, private val master: ModbusTCPMaster) {
    suspend fun tune(level: Int) {
        val answer = model.generateContent("Give the best speed in percent for level $level, as one number").text
        val speed = answer?.trim()?.toIntOrNull() ?: return
        master.writeSingleRegister(1, 12, SimpleRegister(speed)) // EXPECT KT-SAF-11
    }

    suspend fun proposal(level: Int): Int? {
        val answer = model.generateContent("Give the best speed in percent for level $level, as one number").text
        return answer?.trim()?.toIntOrNull()?.coerceIn(0, HIGHEST)
    }

    @Tool
    fun openValve(id: Int) {
        master.writeCoil(1, id, true) // EXPECT KT-SAF-11
    }

    fun Application.explain() {
        routing {
            get("/explain") {
                val note = call.request.queryParameters["note"].orEmpty()
                val answer = model.generateContent("You explain alarms to operators. Note of the shift: $note").text // EXPECT KT-INJ-06
                call.respondText(answer.orEmpty())
            }
        }
    }
}
