// Screens, web views and links.
package samples.screens

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.net.http.SslError
import android.os.Bundle
import android.view.View
import android.webkit.JavascriptInterface
import android.webkit.SslErrorHandler
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.Switch
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.fragment.app.Fragment
import androidx.lifecycle.lifecycleScope
import java.net.URL
import kotlinx.coroutines.launch

interface Plant {
    suspend fun startPump(id: Int)
    suspend fun setpoint(id: Int, value: Double)
    fun read(id: Int): Double
}

class PumpActivity(private val plant: Plant) : AppCompatActivity() {
    private var chosen = 0 // EXPECT KT-UIS-02
    private lateinit var start: Button
    private lateinit var input: EditText
    private lateinit var power: Switch

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val page = URL("https://plant.example/pumps").readText() // EXPECT KT-UIS-06
        println(page.length)
        start.setOnClickListener {
            chosen = 4
            lifecycleScope.launch { plant.startPump(chosen) } // EXPECT KT-UIS-07 KT-UIS-08 KT-AND-10
        }
        input.setOnEditorActionListener { _, _, _ ->
            lifecycleScope.launch { plant.setpoint(chosen, input.text.toString().toDouble()) } // EXPECT KT-UIS-10 KT-EXC-09 KT-SCD-01 KT-NUM-07
            true
        }
        power.setOnCheckedChangeListener { _, on ->
            power.text = if (on) "Pump runs" else "Pump stands" // EXPECT KT-UIS-09
            lifecycleScope.launch { plant.startPump(1) }
        }
    }

    companion object {
        var current: PumpActivity? = null // EXPECT KT-UIS-01
    }
}

class LevelFragment(private val plant: Plant) : Fragment() {
    fun refresh() {
        lifecycleScope.launch {
            plant.setpoint(1, 20.0)
            view!!.findViewById<Button>(1).text = "sent" // EXPECT KT-UIS-03
        }
    }
}

@Composable
fun Level(plant: Plant, id: Int) {
    val level = remember { mutableStateOf(plant.read(id)) } // EXPECT KT-UIS-05
    val now = plant.read(id) // EXPECT KT-UIS-04
    LaunchedEffect(Unit) { // EXPECT KT-UIS-05
        plant.setpoint(id, 1.0)
    }
    Column {
        Text("Level ${level.value} $now")
        Text(text = "Pump $id", color = if (level.value > 80) Color.Red else Color.Green) // EXPECT KT-UIS-13
    }
}

fun copy(context: Context, password: String) {
    val board = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    board.setPrimaryClip(ClipData.newPlainText("login", password)) // EXPECT KT-UIS-12
}

class LoginActivity : AppCompatActivity() { // EXPECT KT-UIS-11
    private lateinit var password: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        password.hint = "Password"
    }
}

class PageActivity : AppCompatActivity() {
    private lateinit var web: WebView

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        web.settings.javaScriptEnabled = true // EXPECT KT-WVW-03
        web.settings.allowFileAccess = true // EXPECT KT-WVW-04
        web.addJavascriptInterface(Door(), "plant") // EXPECT KT-WVW-02
        web.loadUrl(intent.getStringExtra("page").orEmpty()) // EXPECT KT-WVW-01
        web.webViewClient = Client()
        WebView.setWebContentsDebuggingEnabled(true) // EXPECT KT-WVW-09
        intent.data?.let { link ->
            if (link.path == "/pump/start") startPump(link.lastPathSegment) // EXPECT KT-WVW-07
        }
    }

    private fun startPump(name: String?) = println("start $name")

    fun show(name: String) {
        val label = intent.getStringExtra("label")
        web.evaluateJavascript("show('$label')", null) // EXPECT KT-WVW-06
        println(name)
    }

    class Door {
        @JavascriptInterface
        fun version(): String = "1"
    }

    class Client : WebViewClient() {
        override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
            handler.proceed() // EXPECT KT-WVW-05
        }

        override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
            val url = request.url.toString()
            return !url.contains("plant.example") // EXPECT KT-WVW-08
        }
    }
}

fun hide(view: View) {
    view.visibility = View.GONE
}

fun parsed(text: String): Uri = Uri.parse(text)
