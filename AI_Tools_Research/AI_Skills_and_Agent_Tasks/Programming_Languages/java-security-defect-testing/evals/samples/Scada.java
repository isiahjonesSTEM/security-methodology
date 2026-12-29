package plant.samples;

import com.inductiveautomation.ignition.common.model.values.QualifiedValue;
import com.inductiveautomation.ignition.common.script.ScriptManager;
import com.inductiveautomation.ignition.common.script.hints.ScriptFunction;
import com.inductiveautomation.ignition.common.tags.paths.TagPath;
import com.inductiveautomation.ignition.gateway.dataroutes.RouteGroup;
import com.inductiveautomation.ignition.gateway.model.AbstractGatewayModuleHook;
import com.inductiveautomation.ignition.gateway.model.GatewayContext;
import com.inductiveautomation.ignition.gateway.tags.model.GatewayTagManager;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.util.List;
import javax.servlet.http.HttpServletRequest;

class TankScripts {
    private GatewayTagManager tagManager;

    @ScriptFunction
    public void write(TagPath path, Object value) {                       // EXPECT JAVA-SCD-01
        tagManager.writeAsync(List.of(path), List.of(value));             // EXPECT JAVA-SCD-05 JAVA-SAF-13 JAVA-SAF-14
    }

    double level(QualifiedValue v) {
        Object x = v.getValue();                                          // EXPECT JAVA-SCD-05
        return ((Number) x).doubleValue();
    }

    void tagChanged(TagPath path) throws InterruptedException {
        Thread.sleep(5000);                                               // EXPECT JAVA-SCD-06
        path.hashCode();
    }

    Object formula(ScriptManager scripts, HttpServletRequest request) {
        return scripts.runCode(request.getParameter("formula"));          // EXPECT JAVA-SCD-07
    }

    void kiosk(ClientSettings settings) {
        settings.setAutoLogin(true);                                      // EXPECT JAVA-SCD-08
    }

    Object load(ObjectInputStream in) throws IOException, ClassNotFoundException {
        return in.readObject();                                           // EXPECT JAVA-SCD-10
    }

    void change(HttpServletRequest request, TagPath path) {
        Object r = tagManager.writeAsync(List.of(path), request.getParameter("value"));      // EXPECT JAVA-SCD-04 JAVA-SAF-13 JAVA-SAF-14
        r.hashCode();                                                     // EXPECT JAVA-QLT-12
    }

    interface ClientSettings {
        void setAutoLogin(boolean on);
    }
}

class Hook extends AbstractGatewayModuleHook {
    private GatewayContext context;

    public void mountRouteHandlers(RouteGroup routes) {
        routes.newRoute("/tanks").handler((request, response) -> context.toString()).mount();      // EXPECT JAVA-SCD-02
    }

    public void startup(String license) {
        context.getTagManager().subscribeAsync(license);                  // EXPECT JAVA-SCD-09
    }
}
