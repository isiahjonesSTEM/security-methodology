package plant.samples;

import com.digitalpetri.modbus.master.ModbusTcpMaster;
import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import org.owasp.encoder.Encode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/** Web, database and control done right, with the libraries that plants use. No check may say anything about this file. */
final class CleanPlant {
    private static final Logger LOG = LoggerFactory.getLogger(CleanPlant.class);
    private static final double HIGH = 90;
    private static final double DEAD_BAND = 2;
    private static final int SETPOINT_REGISTER = 12;

    private final Relay pumpRelay;
    private final Sensor levelSensor;
    private final ModbusTcpMaster master;
    private boolean running;

    CleanPlant(Relay pumpRelay, Sensor levelSensor, ModbusTcpMaster master) {
        this.pumpRelay = pumpRelay;
        this.levelSensor = levelSensor;
        this.master = master;
    }

    void page(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setContentType("text/html;charset=UTF-8");
        response.getWriter().println("<b>" + Encode.forHtml(request.getParameter("tank")) + "</b>");
    }

    void language(HttpServletResponse response) {
        Cookie c = new Cookie("lang", "en");
        c.setSecure(true);
        c.setHttpOnly(true);
        response.addCookie(c);
    }

    void only(HttpServletRequest request, HttpServletResponse response, Runnable work) throws IOException {
        if (!request.isUserInRole("operator")) {
            response.sendRedirect("/login");
            return;
        }
        work.run();
    }

    double level(Connection c, String name) throws SQLException {
        try (PreparedStatement s = c.prepareStatement("select level from tank where name = ?")) {
            s.setQueryTimeout(5);
            s.setString(1, name);
            try (ResultSet r = s.executeQuery()) {
                return r.next() ? r.getDouble(1) : Double.NaN;
            }
        }
    }

    void dose(Runnable measure) {
        pumpRelay.on();
        try {
            measure.run();
        } finally {
            pumpRelay.off();
        }
    }

    void control(long now) {
        Reading reading = levelSensor.read();
        if (!reading.isValid(now)) {
            pumpRelay.off();
            running = false;
            LOG.warn("no usable level, pump off");
            return;
        }
        if (running && reading.value() > HIGH) {
            pumpRelay.off();
            running = false;
        } else if (!running && reading.value() < HIGH - DEAD_BAND) {
            pumpRelay.on();
            running = true;
        }
    }

    void setpoint(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (!request.isUserInRole("operator")) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN);
            return;
        }
        int value;
        try {
            value = Integer.parseInt(request.getParameter("sp"));
        } catch (NumberFormatException e) {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST);
            return;
        }
        if (value < 0 || value > 100) {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST);
            return;
        }
        LOG.info("setpoint {} by {}", value, request.getRemoteUser());
        master.writeSingleRegister(SETPOINT_REGISTER, value);
    }

    interface Relay {
        void on();

        void off();
    }

    interface Sensor {
        Reading read();
    }

    interface Reading {
        boolean isValid(long now);

        double value();
    }
}
