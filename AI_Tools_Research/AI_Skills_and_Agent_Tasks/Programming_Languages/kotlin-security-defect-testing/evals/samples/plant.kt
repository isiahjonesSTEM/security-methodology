// Plants: commands, values, protocols and safety.
package samples.plant

import com.digitalpetri.modbus.client.ModbusTcpClient
import com.ghgande.j2mod.modbus.facade.ModbusTCPMaster
import com.ghgande.j2mod.modbus.procimg.SimpleRegister
import java.io.InputStream
import java.net.Socket
import kotlinx.coroutines.delay
import org.eclipse.milo.opcua.sdk.client.OpcUaClient
import org.eclipse.milo.opcua.stack.core.security.SecurityPolicy
import org.eclipse.milo.opcua.stack.core.types.builtin.DataValue
import org.eclipse.milo.opcua.stack.core.types.builtin.NodeId
import org.eclipse.paho.client.mqttv3.IMqttMessageListener
import org.eclipse.paho.client.mqttv3.MqttClient
import org.eclipse.paho.client.mqttv3.MqttMessage

data class Pump(val id: Int, val name: String)

class Commands(private val mqtt: MqttClient, private val master: ModbusTCPMaster) {
    private var last = 0.0

    fun listen() {
        mqtt.subscribe("plant/setpoint", IMqttMessageListener { _, message ->
            val value = String(message.payload).toDoubleOrNull() ?: return@IMqttMessageListener
            master.writeSingleRegister(1, 40, SimpleRegister((value * 10).toInt())) // EXPECT KT-SCD-01 KT-NUM-11
        })
    }

    fun start(pumps: List<Pump>, position: Int) {
        master.writeCoil(1, pumps[position].id, true) // EXPECT KT-SCD-07
    }

    fun level(): Double = try {
        last = master.readInputRegisters(1, 0, 1)[0].value / 10.0
        last
    } catch (e: java.io.IOException) {
        println("no connection $e")
        last // EXPECT KT-SCD-05
    }

    fun toggle(pump: Pump, running: Boolean) {
        master.writeCoil(1, pump.id, !running) // EXPECT KT-SCD-08
    }

    fun everything(ids: List<Int>) {
        for (id in ids) master.writeCoil(id, 0, false) // EXPECT KT-SCD-06
    }

    fun heat(temperature: Double) { // EXPECT KT-SCD-09
        master.writeSingleRegister(1, 4, SimpleRegister((temperature * 10).toInt())) // EXPECT KT-NUM-12
    }

    fun publish(on: Boolean) {
        mqtt.publish("plant/pump/set", MqttMessage(if (on) byteArrayOf(1) else byteArrayOf(0)).apply { isRetained = true }) // EXPECT KT-PRT-03
    }
}

class Opc(private val client: OpcUaClient) {
    fun value(node: NodeId): Double {
        val got: DataValue = client.readValue(0.0, null, node)
        return got.value.value as Double // EXPECT KT-SCD-04 KT-NUL-05
    }

    fun write(node: NodeId, value: DataValue) {
        client.writeValues(listOf(node), listOf(value)) // EXPECT KT-SCD-03
    }

    fun policy(): SecurityPolicy = SecurityPolicy.None // EXPECT KT-PRT-04
}

class Remote(private val server: java.net.ServerSocket, private val master: ModbusTCPMaster) {
    fun serve() {
        server.accept().use { socket ->
            val word = socket.getInputStream().bufferedReader().readLine()
            if (word == "start") master.writeCoil(1, 5, true) // EXPECT KT-SCD-02
        }
    }
}

class Broker {
    fun open(): MqttClient = MqttClient("tcp://broker.plant.example:1883", "panel") // EXPECT KT-PRT-02

    fun direct(): Socket = Socket("192.168.10.20", 502) // EXPECT KT-PRT-01 KT-NET-03 KT-SCD-11
}

class Frames(private val input: InputStream) {
    fun value(): Int {
        val frame = ByteArray(9)
        input.readNBytes(frame, 0, 9)
        return frame[7].toInt() // EXPECT KT-PRT-11
    }

    fun rtu(frame: ByteArray): Int {
        val crc = frame[frame.size - 1].toInt() // EXPECT KT-PRT-06
        return crc
    }

    fun float(registers: IntArray): Float = Float.fromBits((registers[0] shl 16) or registers[1]) // EXPECT KT-PRT-07

    fun address(register: Int): Int = register - 40000 // EXPECT KT-PRT-08

    fun energy(master: ModbusTCPMaster): Long {
        val high = master.readInputRegisters(1, 100, 1)[0].value.toLong()
        val low = master.readInputRegisters(1, 101, 1)[0].value.toLong() // EXPECT KT-PRT-09
        return high * 65536 + low
    }

    suspend fun fast(master: ModbusTCPMaster) {
        while (true) {
            println(master.readInputRegisters(1, 0, 2).size)
            delay(20) // EXPECT KT-PRT-10
        }
    }
}

class Safety(private val master: ModbusTCPMaster, private val client: ModbusTcpClient) {
    fun setBypass(on: Boolean) {
        master.writeCoil(9, 1, on) // EXPECT KT-SAF-01
    }

    fun interlockCheck(pressure: Double) { // EXPECT KT-SCD-09
        if (pressure > 8.0) master.writeCoil(1, 2, false) // EXPECT KT-SAF-02
    }

    fun both() {
        master.writeCoil(1, OPEN_VALVE, true) // EXPECT
        master.writeCoil(1, CLOSE_VALVE, true) // EXPECT KT-SAF-03
    }

    fun startPump() {
        master.writeCoil(1, 3, true) // EXPECT
        try {
            println(master.readInputRegisters(1, 0, 1).size)
        } catch (e: java.io.IOException) { // EXPECT KT-SAF-04
            println("pump runs on $e")
            throw e
        }
    }

    suspend fun emergencyStop() {
        delay(100) // EXPECT KT-SAF-05
        client.writeSingleCoil(1, null)
    }

    fun clearAlarm(alarms: MutableList<String>, name: String) {
        alarms.remove(name) // EXPECT KT-SAF-07
    }

    init {
        master.writeSingleRegister(1, 10, SimpleRegister(0)) // EXPECT KT-SAF-08
    }

    fun raiseLimit(limit: Double) {
        master.writeSingleRegister(1, 11, SimpleRegister(limit.toInt())) // EXPECT KT-SAF-10
    }

    companion object {
        const val OPEN_VALVE = 20
        const val CLOSE_VALVE = 21
    }
}
