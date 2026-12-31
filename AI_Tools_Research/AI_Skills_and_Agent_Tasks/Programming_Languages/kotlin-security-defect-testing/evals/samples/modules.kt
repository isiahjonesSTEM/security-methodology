// A module of a SCADA platform.
package samples.modules

import com.inductiveautomation.ignition.gateway.dataroutes.RequestContext
import com.inductiveautomation.ignition.gateway.dataroutes.RouteGroup
import com.inductiveautomation.ignition.gateway.model.GatewayContext

interface Tags {
    fun writeTag(path: String, value: Any)
}

class Routes(private val context: GatewayContext, private val tags: Tags) {
    fun mount(routes: RouteGroup) {
        routes.newRoute("/write").handler { request: RequestContext, _ -> // EXPECT KT-SCD-10
            tags.writeTag(request.getParameter("path"), request.getParameter("value"))
        }.mount()
    }
}
