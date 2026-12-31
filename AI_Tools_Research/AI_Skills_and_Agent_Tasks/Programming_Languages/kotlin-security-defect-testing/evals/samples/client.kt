// The app beside the service: the right is asked only here.
package samples.client

import retrofit2.Response
import retrofit2.http.POST
import retrofit2.http.Path

data class Session(val isAdmin: Boolean)

interface PumpApi {
    @POST("pumps/{id}/start")
    suspend fun startPump(@Path("id") id: Int): Response<Unit>
}

class Remote(private val api: PumpApi, private val session: Session) {
    suspend fun start(id: Int): Boolean {
        if (!session.isAdmin) return false // EXPECT KT-ACC-06
        return api.startPump(id).isSuccessful
    }
}
