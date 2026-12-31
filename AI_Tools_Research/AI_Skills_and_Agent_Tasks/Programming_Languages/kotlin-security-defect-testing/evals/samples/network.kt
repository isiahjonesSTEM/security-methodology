// Network, certificates, cryptography, secrets and logs.
package samples.network

import io.ktor.client.HttpClient
import io.ktor.client.request.get
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.ServerSocket
import java.net.Socket
import java.net.URL
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.cert.X509Certificate
import java.util.Random
import java.util.zip.CRC32
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.X509TrustManager
import com.jcraft.jsch.JSch
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.logging.HttpLoggingInterceptor
import org.slf4j.LoggerFactory

private val log = LoggerFactory.getLogger("network")

interface Pumps {
    fun setPump(id: Int, on: Boolean)
}

class Link(private val pumps: Pumps) {
    private val client = OkHttpClient()

    suspend fun load(http: HttpClient) {
        http.get("http://gateway.plant.example/levels") // EXPECT KT-NET-01
    }

    fun serve() {
        embeddedServer(Netty, port = 8080, host = "0.0.0.0") { println("up") }.start() // EXPECT KT-NET-02
    }

    fun connect(host: String): Socket = Socket(host, 502) // EXPECT KT-NET-03 KT-PRT-01

    fun frame(input: InputStream): ByteArray {
        val buffer = ByteArray(12)
        input.read(buffer) // EXPECT KT-NET-04
        return buffer
    }

    fun discovery(socket: DatagramSocket) {
        val packet = DatagramPacket(ByteArray(64), 64)
        socket.receive(packet)
        pumps.setPump(packet.data[0].toInt(), true) // EXPECT KT-NET-05
    }

    fun level(): String {
        val request = Request.Builder().url("https://plant.example.com/level").build()
        return client.newCall(request).execute().use { it.body!!.string() } // EXPECT KT-NET-06
    }

    fun allowed(server: ServerSocket): Boolean {
        val from = server.accept()
        return from.inetAddress.hostAddress == "10.0.0.5" // EXPECT KT-NET-07
    }
}

class TrustAll : X509TrustManager { // EXPECT KT-TLS-01
    override fun checkClientTrusted(chain: Array<X509Certificate>, type: String) = Unit
    override fun checkServerTrusted(chain: Array<X509Certificate>, type: String) = Unit
    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
}

class Secure {
    val anyName = HostnameVerifier { _, _ -> true } // EXPECT KT-TLS-02

    fun context(): SSLContext = SSLContext.getInstance("TLSv1") // EXPECT KT-TLS-03

    fun shell(ssh: JSch, host: String) {
        val session = ssh.getSession("operator", host)
        session.setConfig("StrictHostKeyChecking", "no") // EXPECT KT-TLS-05
        session.connect(5000)
    }

    fun sum(text: ByteArray): ByteArray = MessageDigest.getInstance("MD5").digest(text) // EXPECT KT-CRY-01

    fun block(key: SecretKey): Cipher = Cipher.getInstance("AES").apply { init(Cipher.ENCRYPT_MODE, key) } // EXPECT KT-CRY-02

    fun fixed(key: SecretKey): Cipher {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(ByteArray(16))) // EXPECT KT-CRY-03
        return cipher
    }

    fun key(): SecretKeySpec = SecretKeySpec("k9f2-plant-7731x".toByteArray(), "AES") // EXPECT KT-CRY-04

    fun token(): String = Random().nextLong().toString(16) // EXPECT KT-CRY-05

    fun small(): KeyPairGenerator = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) } // EXPECT KT-CRY-07

    fun rounds(password: CharArray, salt: ByteArray) = PBEKeySpec(password, salt, 1000, 256) // EXPECT KT-CRY-07

    fun check(signature: Signature, value: ByteArray) {
        signature.verify(value) // EXPECT KT-CRY-08
    }

    fun signCommand(command: ByteArray): Long = CRC32().apply { update(command) }.value // EXPECT KT-CRY-09
}

class Settings {
    private val password = "Pl4nt-Hist0rian!" // EXPECT KT-SEC-01

    fun login(connection: HttpURLConnection) {
        val token = System.getenv("TOKEN")
        log.info("login with $token") // EXPECT KT-SEC-04
        connection.setRequestProperty("X-Client", "panel")
    }

    fun address(apiKey: String): URL = URL("https://plant.example.com/levels?api_key=$apiKey") // EXPECT KT-SEC-05

    fun first(): Pair<String, String> {
        val user = "admin"
        val pass = "admin" // EXPECT KT-SEC-06
        return user to pass
    }

    fun visitor() {
        val name = readln()
        log.warn("unknown user $name") // EXPECT KT-LOG-01
    }

    fun client(): OkHttpClient {
        val all = HttpLoggingInterceptor().setLevel(HttpLoggingInterceptor.Level.BODY) // EXPECT KT-LOG-02
        return OkHttpClient.Builder().addInterceptor(all).build()
    }

    fun read(path: String): Int = try {
        java.io.File(path).readText().length
    } catch (e: java.io.IOException) {
        e.printStackTrace() // EXPECT KT-LOG-03
        throw e
    }

    fun quiet(path: String) {
        try {
            java.io.File(path).readText()
        } catch (e: java.io.IOException) {
            log.error("failed") // EXPECT KT-LOG-04
        }
    }

    fun server(debugMode: Boolean): String = if (debugMode) "https://test.plant.example" else "https://plant.example"

    companion object {
        const val DEBUG_SKIP_LOGIN = true // EXPECT KT-LOG-05
    }
}

class Plain {
    fun socket(host: String): Socket = SSLSocketFactory.getDefault().createSocket(host, 8883) // EXPECT KT-TLS-06

    fun chained(): Cipher = Cipher.getInstance("AES/CBC/PKCS5Padding") // EXPECT KT-CRY-06
}
