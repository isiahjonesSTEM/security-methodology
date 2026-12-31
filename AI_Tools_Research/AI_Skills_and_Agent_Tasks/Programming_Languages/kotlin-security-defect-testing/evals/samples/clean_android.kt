// Parts of an app that are done in the right way.
package samples.cleanandroid

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Bundle
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.material3.Button
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

private const val HOST = "help.plant.example"

data class Screen(val level: String = "-", val live: Boolean = false)

interface Tank {
    suspend fun levels(): List<String>
}

class TankViewModel(private val tank: Tank) : ViewModel() {
    private val inner = MutableStateFlow(Screen())
    val screen: StateFlow<Screen> = inner.asStateFlow()

    fun load() {
        viewModelScope.launch {
            val levels = tank.levels()
            inner.value = Screen(levels.firstOrNull() ?: "-", levels.isNotEmpty())
        }
    }
}

class TankActivity : AppCompatActivity() {
    private val refresh = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action == ACTION) recreate()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { Help() }
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) { println("started") }
        }
    }

    override fun onStart() {
        super.onStart()
        ContextCompat.registerReceiver(this, refresh, IntentFilter(ACTION), ContextCompat.RECEIVER_NOT_EXPORTED)
    }

    override fun onStop() {
        unregisterReceiver(refresh)
        super.onStop()
    }

    fun open(): PendingIntent =
        PendingIntent.getActivity(this, 0, Intent(this, TankActivity::class.java), PendingIntent.FLAG_IMMUTABLE)

    companion object {
        const val ACTION = "plant.app.REFRESH"
    }
}

class HelpClient : WebViewClient() {
    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean =
        !(request.url.scheme == "https" && request.url.host == HOST)
}

@Composable
fun Help() {
    Text("Help")
}

@Composable
fun TankScreen(model: TankViewModel) {
    val screen by model.screen.collectAsStateWithLifecycle()
    var asked by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { model.load() }
    Text(if (screen.live) screen.level else "no live value")
    Button(onClick = { asked = true }) { Text(if (asked) "asked" else "ask") }
}
