// Open parts of an app for Android, messages and rights.
package samples.app

import android.Manifest
import android.app.Activity
import android.app.Notification
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.database.Cursor
import android.net.Uri
import android.os.Binder
import android.os.Bundle
import android.os.IBinder
import android.os.ParcelFileDescriptor
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.app.NotificationCompat
import java.io.File

interface Drives {
    fun setSpeed(drive: Int, value: Double)
}

class ControlActivity(private val drives: Drives) : AppCompatActivity() {
    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            println(intent.action?.length)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val speed = intent.getDoubleExtra("speed", 0.0)
        drives.setSpeed(1, speed) // EXPECT KT-AND-02 KT-NUM-07 KT-SAF-08
        val next = intent.getParcelableExtra<Intent>("next")
        startActivity(next) // EXPECT KT-AND-03
        registerReceiver(receiver, IntentFilter("plant.REFRESH")) // EXPECT KT-AND-06
    }

    override fun onDestroy() {
        unregisterReceiver(receiver)
        super.onDestroy()
    }

    fun later(context: Context): PendingIntent {
        val open = Intent("plant.OPEN")
        return PendingIntent.getActivity(context, 0, open, PendingIntent.FLAG_MUTABLE) // EXPECT KT-AND-04
    }

    fun tell(token: String) {
        sendBroadcast(Intent("plant.LOGIN").putExtra("token", token)) // EXPECT KT-AND-05
    }

    fun ask() {
        ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.BLUETOOTH_CONNECT), 7) // EXPECT KT-AND-08
    }
}

class ReportProvider : ContentProvider() {
    override fun onCreate(): Boolean = true

    override fun openFile(uri: Uri, mode: String): ParcelFileDescriptor? {
        val file = File(context!!.filesDir, uri.lastPathSegment.orEmpty())
        return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY) // EXPECT KT-AND-09
    }

    override fun query(uri: Uri, projection: Array<String>?, selection: String?, args: Array<String>?, order: String?): Cursor? = null

    override fun getType(uri: Uri): String? = null

    override fun insert(uri: Uri, values: ContentValues?): Uri? = null

    override fun delete(uri: Uri, selection: String?, args: Array<String>?): Int = 0

    override fun update(uri: Uri, values: ContentValues?, selection: String?, args: Array<String>?): Int = 0
}

class DriveService(private val drives: Drives) : Service() {
    inner class Door : Binder() { // EXPECT KT-AND-11
        fun start(drive: Int) = drives.setSpeed(drive, 50.0)
    }

    override fun onBind(intent: Intent): IBinder = Door()
}

fun alarmNote(context: Context, open: PendingIntent): Notification =
    NotificationCompat.Builder(context, "alarms")
        .setContentTitle("Pump 4")
        .addAction(0, "Stop pump", open) // EXPECT KT-AND-16
        .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
        .build()

fun result(activity: Activity) {
    activity.finish()
}
