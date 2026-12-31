// Storage on the device, keys, Bluetooth, NFC, USB and serial.
package samples.device

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.content.Context
import android.nfc.NdefMessage
import android.os.Environment
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricPrompt
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import java.io.File
import java.util.UUID
import kotlin.system.exitProcess

abstract class PlantDatabase : RoomDatabase()

interface Outputs {
    fun openValve(id: String)
}

class Store(private val context: Context) {
    fun login(password: String) {
        val prefs = context.getSharedPreferences("login", Context.MODE_PRIVATE)
        prefs.edit().putString("password", password).apply() // EXPECT KT-STO-01
    }

    fun export(rows: String) {
        val folder = Environment.getExternalStorageDirectory() // EXPECT KT-OLD-06
        File(folder, "trend.csv").writeText(rows) // EXPECT KT-STO-02
    }

    fun key(): KeyGenParameterSpec =
        KeyGenParameterSpec.Builder("commands", KeyProperties.PURPOSE_SIGN) // EXPECT KT-STO-05
            .setDigests(KeyProperties.DIGEST_SHA256)
            .build()

    fun unlock(prompt: BiometricPrompt, info: BiometricPrompt.PromptInfo) {
        prompt.authenticate(info) // EXPECT KT-STO-06
    }

    fun count(value: Int) {
        context.getSharedPreferences("count", Context.MODE_PRIVATE).edit().putInt("n", value).apply() // EXPECT KT-STO-07
        exitProcess(0) // EXPECT KT-EXC-12
    }

    fun database(): PlantDatabase =
        Room.databaseBuilder(context, PlantDatabase::class.java, "plant")
            .fallbackToDestructiveMigration() // EXPECT KT-STO-08
            .build()

    fun secret(key: MasterKey) = EncryptedSharedPreferences.create( // EXPECT KT-STO-09
        context, "secret", key, EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV, EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
    )

    fun logout() { // EXPECT KT-STO-10
        println("bye")
    }
}

class Valves(private val context: Context, private val outputs: Outputs) : BluetoothGattCallback() {
    private var gatt: BluetoothGatt? = null
    private val command = UUID.fromString("0000ff01-0000-1000-8000-00805f9b34fb")

    fun connect(device: BluetoothDevice) {
        if (device.name == "VALVE-04") { // EXPECT KT-BLE-02
            gatt = device.connectGatt(context, false, this) // EXPECT KT-BLE-05
        }
    }

    override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) { // EXPECT KT-BLE-03
        if (newState == BluetoothProfile.STATE_CONNECTED) gatt.requestMtu(100) // EXPECT KT-EXC-15
    }

    override fun onCharacteristicChanged(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic, value: ByteArray) {
        println(value[3]) // EXPECT KT-BLE-06
    }

    fun openValve(gatt: BluetoothGatt, target: BluetoothGattCharacteristic) {
        target.writeType = BluetoothGattCharacteristic.WRITE_TYPE_NO_RESPONSE // EXPECT KT-BLE-07
        gatt.writeCharacteristic(target, byteArrayOf(1), 1) // EXPECT KT-BLE-01
        gatt.writeCharacteristic(target, byteArrayOf(2), 1) // EXPECT KT-BLE-04
    }

    fun tag(message: NdefMessage) {
        val id = String(message.records[0].payload)
        outputs.openValve(id) // EXPECT KT-BLE-08
    }

    fun handle(gatt: BluetoothGatt): ByteArray? = gatt.services[2].characteristics[1].value // EXPECT KT-BLE-09

    fun search(scanner: BluetoothLeScanner, callback: ScanCallback) {
        scanner.startScan(callback) // EXPECT KT-BLE-10
    }

    fun services(device: BluetoothDevice): Int = device.uuids.size // EXPECT KT-NUL-02

    fun adapter(): BluetoothAdapter? = null
}
