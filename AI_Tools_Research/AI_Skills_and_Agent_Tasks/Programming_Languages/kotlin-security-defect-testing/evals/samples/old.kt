@file:Suppress("DEPRECATION") // EXPECT KT-QLT-09

// Kotlin and Android from years ago.
package samples.old

import android.app.Activity
import android.app.IntentService // EXPECT KT-OLD-06
import android.content.Intent
import android.os.AsyncTask // EXPECT KT-OLD-06
import android.os.Bundle
import android.os.Handler
import com.google.android.gms.gcm.GoogleCloudMessaging // EXPECT KT-OLD-08
import kotlinx.android.synthetic.main.activity_main.start // EXPECT KT-OLD-04
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.experimental.launch // EXPECT KT-OLD-05

class OldActivity : Activity() {
    private val handler = Handler() // EXPECT KT-OLD-06
    private val commands = Channel<Int>(4)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        title = "Pump".toUpperCase() // EXPECT KT-OLD-03
        commands.offer(1) // EXPECT KT-OLD-05
        startActivityForResult(Intent(this, OldActivity::class.java), 1) // EXPECT KT-OLD-06
        handler.post { println("up") }
    }

    override fun onBackPressed() { // EXPECT KT-OLD-06
        finish()
    }
}

inline class Bar(val value: Double) // EXPECT KT-OLD-03
