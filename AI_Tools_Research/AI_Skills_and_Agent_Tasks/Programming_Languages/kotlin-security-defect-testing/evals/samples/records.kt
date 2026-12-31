// Records, tokens and names from elsewhere, and a start from far away.
package samples.records

import android.content.ContentResolver
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.net.Uri
import android.provider.OpenableColumns
import androidx.sqlite.db.SimpleSQLiteQuery
import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.ghgande.j2mod.modbus.facade.ModbusTCPMaster
import io.ktor.server.application.Application
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import java.io.File
import java.net.Socket
import javax.naming.directory.DirContext
import javax.naming.directory.SearchControls
import org.springframework.security.config.annotation.web.builders.HttpSecurity

class Tokens(private val key: Algorithm) {
    fun make(user: String): String = JWT.create().withSubject(user).sign(key) // EXPECT KT-ACC-07
}

class Imports(private val context: Context) {
    fun take(uri: Uri) {
        val name = nameOf(context.contentResolver, uri) ?: return
        File(context.filesDir, name).writeText("") // EXPECT KT-FIL-08
    }

    fun copy(uri: Uri) {
        context.contentResolver.query(uri, null, null, null, null)?.use { c ->
            if (!c.moveToFirst()) return
            val name = c.getString(c.getColumnIndexOrThrow(OpenableColumns.DISPLAY_NAME))
            File(context.filesDir, name).writeText("") // EXPECT KT-FIL-08
        }
    }

    private fun nameOf(resolver: ContentResolver, uri: Uri): String? =
        resolver.query(uri, null, null, null, null)?.use { c -> if (c.moveToFirst()) c.getString(c.getColumnIndexOrThrow(OpenableColumns.DISPLAY_NAME)) else null }
}

fun Application.people(ldap: DirContext) {
    routing {
        get("/person") {
            val name = call.request.queryParameters["name"].orEmpty()
            val found = ldap.search("ou=people", "(uid=$name)", SearchControls()) // EXPECT KT-INJ-03
            call.respondText(if (found.hasMore()) "yes" else "no")
        }
    }
}

class Meter {
    fun value(s: Socket): Int {
        s.soTimeout = 1_000
        val b = s.getInputStream().readNBytes(64)
        return b[3].toInt() and 0xFF // EXPECT KT-PRT-05
    }
}

class Pumps(private val master: ModbusTCPMaster) {
    fun remoteStart(id: Int) {
        master.writeCoil(1, id, true) // EXPECT KT-SAF-09
    }
}

class Recipes(private val db: SQLiteDatabase) {
    fun move(from: Int, to: Int) {
        db.execSQL("update recipe set active = 0 where id = ?", arrayOf<Any>(from))
        db.execSQL("update recipe set active = 1 where id = ?", arrayOf<Any>(to)) // EXPECT KT-SQL-06
    }

    fun sorted(column: String) = SimpleSQLiteQuery("select * from recipe order by $column limit 50") // EXPECT KT-SQL-08
}

class Rules {
    fun pages(http: HttpSecurity) {
        http.formLogin { it.loginPage("/login") }
        http.csrf { it.disable() } // EXPECT KT-WEB-03
    }
}
