// Files, commands, databases, web servers and logins.
package samples.server

import io.ktor.http.ContentType
import io.ktor.http.Cookie
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.PartData
import io.ktor.server.application.Application
import io.ktor.server.application.install
import io.ktor.server.auth.authenticate
import io.ktor.server.html.respondHtml
import io.ktor.server.http.content.staticFiles
import io.ktor.server.plugins.cors.routing.CORS
import io.ktor.server.request.receive
import io.ktor.server.request.receiveText
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.response.respondFile
import io.ktor.server.response.respondRedirect
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.server.websocket.webSocket
import io.ktor.websocket.Frame
import io.ktor.websocket.readText
import java.io.File
import java.io.InputStream
import java.net.URL
import java.security.MessageDigest
import java.sql.Connection
import java.util.zip.GZIPInputStream
import java.util.zip.ZipInputStream
import com.auth0.jwt.JWT
import freemarker.template.Configuration
import freemarker.template.Template
import kotlinx.html.body
import kotlinx.html.unsafe
import org.jetbrains.exposed.v1.jdbc.transactions.TransactionManager
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.multipart.MultipartFile

interface Plant {
    fun setPump(id: Int, on: Boolean)
    fun report(owner: String, id: Int): String
}

data class Login(val name: String, val code: String)

data class User(val name: String, val storedCode: String)

interface Users {
    fun find(name: String): User?
    fun token(name: String): String
}

class Reports(private val folder: File, private val db: Connection) {
    fun Application.reports(plant: Plant) {
        routing {
            get("/report") {
                val name = call.request.queryParameters["name"] ?: return@get
                call.respondFile(File(folder, name)) // EXPECT KT-FIL-01
            }
            get("/ping") {
                val host = call.request.queryParameters["host"].orEmpty()
                val process = Runtime.getRuntime().exec("ping -c 1 $host") // EXPECT KT-CMD-01
                call.respondText(process.inputStream.bufferedReader().readLine())
            }
            get("/pack") {
                val file = call.request.queryParameters["file"].orEmpty()
                val process = ProcessBuilder("tar", "cf", "all.tar", file).start() // EXPECT KT-CMD-02
                process.waitFor() // EXPECT KT-CMD-03 KT-CMD-04
                call.respond(HttpStatusCode.OK)
            }
            get("/tags") {
                val unit = call.request.queryParameters["unit"].orEmpty()
                val order = call.request.queryParameters["order"].orEmpty()
                db.createStatement().use { s ->
                    s.executeQuery("select name from tags where unit = '$unit' limit 50") // EXPECT KT-SQL-01
                    s.executeQuery("select name from tags order by $order limit 50") // EXPECT KT-SQL-02
                }
                db.prepareStatement("select name from tags where name like ? limit 50").use { s ->
                    s.setString(1, "%$unit%") // EXPECT KT-SQL-04
                }
                call.respondText("<h1>$unit</h1>", ContentType.Text.Html) // EXPECT KT-INJ-01
            }
            get("/next") {
                val next = call.request.queryParameters["next"].orEmpty()
                call.response.headers.append("Content-Disposition", "attachment; filename=\"$next\"") // EXPECT KT-INJ-02
                call.respondRedirect(next) // EXPECT KT-WEB-06
            }
            get("/fetch") {
                val url = call.request.queryParameters["url"].orEmpty()
                call.respondText(URL(url).readText()) // EXPECT KT-WEB-05 KT-JSN-09
            }
            get("/pump/{id}/on") { // EXPECT KT-WEB-10
                val id = call.parameters["id"]!!.toInt() // EXPECT KT-WEB-12
                plant.setPump(id, true) // EXPECT KT-WEB-01 KT-SCD-01 KT-ACC-09
                call.respond(HttpStatusCode.OK)
            }
            get("/page") {
                val title = call.request.queryParameters["title"].orEmpty()
                call.respondHtml { body { unsafe { +title } } } // EXPECT KT-INJ-01
            }
            post("/template") {
                val text = call.receiveText()
                val template = Template("mail", text, Configuration(Configuration.VERSION_2_3_32)) // EXPECT KT-INJ-05
                call.respondText(template.name)
            }
            webSocket("/live") { // EXPECT KT-WEB-13
                for (frame in incoming) {
                    if (frame is Frame.Text) plant.setPump(1, frame.readText() == "on")
                }
            }
            staticFiles("/files", File(".")) // EXPECT KT-WEB-11
        }
        install(CORS) {
            anyHost() // EXPECT KT-WEB-04
        }
    }

    fun Application.accounts(users: Users, plant: Plant) {
        routing {
            post("/login") { // EXPECT KT-ACC-05
                val login = call.receive<Login>()
                if (login.code == "service-4711") return@post call.respondText(users.token("admin")) // EXPECT KT-ACC-01
                val user = users.find(login.name) ?: return@post call.respond(HttpStatusCode.Unauthorized)
                if (user.storedCode != login.code) return@post call.respond(HttpStatusCode.Unauthorized) // EXPECT KT-ACC-02
                call.response.cookies.append(Cookie("session", users.token(user.name))) // EXPECT KT-WEB-09
                call.respond(HttpStatusCode.OK)
            }
            authenticate("token") {
                get("/users/{name}/report/{id}") {
                    val owner = call.parameters["name"].orEmpty()
                    val id = call.parameters["id"]?.toIntOrNull() ?: return@get
                    call.respondText(plant.report(owner, id)) // EXPECT KT-WEB-02
                }
                get("/broken") {
                    try {
                        call.respondText(plant.report("a", 1))
                    } catch (e: IllegalStateException) {
                        call.respondText(e.stackTraceToString()) // EXPECT KT-WEB-07
                    }
                }
            }
        }
    }

    fun unpack(stream: InputStream) {
        ZipInputStream(stream).use { zip ->
            var entry = zip.nextEntry
            while (entry != null) {
                val file = File(folder, entry.name)
                file.outputStream().use { zip.copyTo(it) } // EXPECT KT-FIL-02 KT-FIL-03
                entry = zip.nextEntry
            }
        }
    }

    fun load(upload: MultipartFile) {
        val name = upload.originalFilename.orEmpty()
        upload.transferTo(File("uploads", name)) // EXPECT KT-FIL-04
    }

    fun part(part: PartData.FileItem): ByteArray = GZIPInputStream(File("x.gz").inputStream()).use { it.readBytes() } // EXPECT KT-FIL-03

    fun scratch() {
        File("/tmp/report.csv").writeText("a") // EXPECT KT-FIL-05
    }

    fun once(file: File) {
        if (!file.exists()) { // EXPECT KT-FIL-06
            file.writeText("first")
        }
        file.setWritable(true, false) // EXPECT KT-FIL-07 KT-EXC-15
    }

    fun restart() {
        Runtime.getRuntime().exec(arrayOf("su", "-c", "reboot")) // EXPECT KT-CMD-05
    }

    fun names(ids: List<Int>): List<String> = ids.map { id ->
        db.prepareStatement("select name from tags where id = ?").use { s -> // EXPECT KT-SQL-05
            s.setInt(1, id)
            s.executeQuery().use { r -> if (r.next()) r.getString(1) else "" }
        }
    }

    fun rename(table: String, to: String) {
        db.createStatement().use { it.executeUpdate("update $table set name = '$to' where id = 7") } // EXPECT KT-SQL-03
    }

    fun all() {
        db.createStatement().use { it.executeUpdate("delete from alarms") } // EXPECT KT-SQL-09
        db.createStatement().use { it.executeQuery("select * from history") } // EXPECT KT-SQL-07
    }

    fun raw(name: String) {
        TransactionManager.current().exec("update tags set name = '$name' where id = 1") // EXPECT KT-SQL-03
    }

    fun code(password: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(password.toByteArray()) // EXPECT KT-ACC-03
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun who(token: String): String = JWT.decode(token).subject // EXPECT KT-ACC-04

    @GetMapping("/admin/{unit}")
    fun admin(@RequestHeader("X-Role") role: String, @PathVariable unit: String): String {
        if (role != "admin") return "no" // EXPECT KT-ACC-08
        return unit
    }

    @GetMapping("/csv")
    fun csv(@RequestParam title: String): String = "name;value\n$title;1\n" // EXPECT KT-INJ-04
}
