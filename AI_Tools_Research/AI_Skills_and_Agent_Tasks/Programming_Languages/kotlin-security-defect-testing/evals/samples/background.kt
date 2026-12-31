// Work in the background, and lost connections.
package samples.background

import android.app.NotificationManager
import android.app.Service
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.os.IBinder
import androidx.core.app.NotificationCompat
import androidx.work.CoroutineWorker
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import java.io.IOException
import java.util.concurrent.TimeUnit

interface Remote {
    suspend fun openValve(id: Int)
    suspend fun upload(rows: List<String>)
    suspend fun pending(): List<Command>
}

data class Command(val valve: Int, val open: Boolean)

interface Outbox {
    suspend fun insert(command: Command)
}

class ValveWorker(context: Context, params: WorkerParameters, private val remote: Remote) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        val id = inputData.getInt("valve", 0)
        return try {
            remote.openValve(id) // EXPECT KT-BGW-04
            Result.success()
        } catch (e: IOException) {
            Result.retry()
        }
    }
}

class UploadWorker(context: Context, params: WorkerParameters, private val remote: Remote) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        try {
            remote.upload(listOf("a"))
        } catch (e: IOException) {
            println("upload failed $e")
            return Result.success() // EXPECT KT-BGW-05
        }
        return Result.success()
    }
}

class AlarmWorker(context: Context, params: WorkerParameters) : CoroutineWorker(context, params) {
    override suspend fun doWork(): Result {
        println("look for alarms")
        return Result.success()
    }
}

class Background(private val context: Context, private val outbox: Outbox) {
    fun watch() {
        val alarms = PeriodicWorkRequestBuilder<AlarmWorker>(15, TimeUnit.MINUTES).build() // EXPECT KT-BGW-01
        WorkManager.getInstance(context).enqueue(alarms) // EXPECT KT-BGW-06
    }

    fun alarm(text: String) {
        val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        manager.notify(1, NotificationCompat.Builder(context, "alarm").setContentText(text).build()) // EXPECT KT-BGW-02
    }

    suspend fun command(command: Command, online: Boolean) {
        if (!online) {
            outbox.insert(command) // EXPECT KT-BGW-03
        }
    }

    fun online(manager: ConnectivityManager): Boolean = manager.activeNetworkInfo?.isConnected == true // EXPECT KT-BGW-07

    fun upload() {
        val once = OneTimeWorkRequestBuilder<UploadWorker>().build()
        println(once.id)
    }
}

class PollService : Service() {
    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val address = intent!!.getStringExtra("address") // EXPECT KT-BGW-09
        println(address?.length)
        startService(Intent(this, PollService::class.java)) // EXPECT KT-BGW-08
        return START_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? = null
}
