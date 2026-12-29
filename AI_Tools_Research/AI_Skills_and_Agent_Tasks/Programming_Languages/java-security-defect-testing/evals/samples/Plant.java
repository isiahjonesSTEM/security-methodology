package plant.samples;

import com.digitalpetri.modbus.master.ModbusTcpMaster;
import java.io.DataInputStream;
import java.io.IOException;
import java.util.Properties;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import javax.servlet.http.HttpServletRequest;
import net.wimpi.modbus.io.ModbusTCPTransaction;
import org.eclipse.milo.opcua.stack.core.security.SecurityPolicy;
import org.eclipse.paho.client.mqttv3.IMqttMessageListener;
import org.eclipse.paho.client.mqttv3.MqttClient;
import org.eclipse.paho.client.mqttv3.MqttException;
import org.eclipse.paho.client.mqttv3.MqttMessage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

class Protocols {
    SecurityPolicy policy() {
        return SecurityPolicy.None;                                       // EXPECT JAVA-PRT-01
    }

    MqttClient broker() throws MqttException {
        return new MqttClient("tcp://broker.plant.example:1883", "hmi");  // EXPECT JAVA-PRT-02
    }

    void any(ModbusTcpMaster master, HttpServletRequest request) {
        try {
            int address = Integer.parseInt(request.getParameter("address"));
            master.writeSingleRegister(address, 1);                       // EXPECT JAVA-PRT-03 JAVA-SAF-13 JAVA-SAF-14
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("address", e);
        }
    }

    Object read(ModbusTCPTransaction transaction) {
        return transaction.getResponse();                                 // EXPECT JAVA-PRT-04
    }

    byte[] decodeRequest(DataInputStream in, byte[][] coils) throws IOException {
        int quantity = in.readUnsignedShort();                            // EXPECT JAVA-PRT-05
        return coils[quantity];
    }

    int counter(short[] registers) {
        return (registers[1] << 16) | registers[0];                       // EXPECT JAVA-PRT-06
    }
}

class Commands implements IMqttMessageListener {
    private static final Logger LOG = LoggerFactory.getLogger(Commands.class);
    private ModbusTcpMaster master;

    @Override
    public void messageArrived(String topic, MqttMessage message) {
        LOG.info("command");
        master.writeSingleRegister(40, message.getPayload()[0]);          // EXPECT JAVA-PRT-07 JAVA-PRT-08 JAVA-SAF-02
    }
}

class Reader implements Runnable {
    private DataInputStream in;
    private volatile boolean stopped;

    @Override
    public void run() {
        try {
            while (!stopped) {
                handleFrame(in.readUnsignedByte());                       // EXPECT JAVA-PRT-09
            }
        } catch (IOException e) {
            stopped = true;
        }
    }

    private void handleFrame(int type) {
        if (type > 6) {
            throw new IllegalStateException("type");
        }
    }
}

class PumpControl {
    private static final Logger LOG = LoggerFactory.getLogger(PumpControl.class);
    private Relay pumpRelay;
    private Relay inletValve;
    private Relay outletValve;
    private Sensor levelSensor;
    private double lastLevel;
    private boolean bypassInterlock;
    private double highLimitBar = 6;

    void dose(Runnable measure) {
        pumpRelay.on();                                                   // EXPECT JAVA-SAF-01
        measure.run();
        pumpRelay.off();
    }

    void setpoint(HttpServletRequest request, ModbusTcpMaster master) {
        LOG.info("setpoint");
        if (request.isUserInRole("operator")) {
            try {
                master.writeSingleRegister(12, Integer.parseInt(request.getParameter("sp")));        // EXPECT JAVA-SAF-02
            } catch (NumberFormatException e) {
                throw new IllegalArgumentException("sp", e);
            }
        }
    }

    void level() {
        double level = levelSensor.read();
        if (level > 90) {                                                 // EXPECT JAVA-SAF-03 JAVA-SAF-11
            pumpRelay.off();
        } else {
            pumpRelay.on();
        }
    }

    double read() {
        try {
            lastLevel = levelSensor.ask();
            return lastLevel;
        } catch (IOException e) {
            LOG.warn("no answer", e);
            return lastLevel;                                             // EXPECT JAVA-SAF-04
        }
    }

    void guard(ScheduledExecutorService timer, Watchdog watchdog) {
        timer.scheduleAtFixedRate(() -> watchdog.feed(), 0, 1, TimeUnit.SECONDS);        // EXPECT JAVA-SAF-05 JAVA-CON-24
    }

    void start(boolean interlockOk) {
        if (interlockOk || bypassInterlock) {                             // EXPECT JAVA-SAF-06
            pumpRelay.on();
        }
    }

    void cycle() throws InterruptedException {
        while (!Thread.currentThread().isInterrupted()) {
            inletValve.on();
            Thread.sleep(200);                                            // EXPECT JAVA-SAF-07
        }
    }

    boolean over(double pressurePsi) {
        return pressurePsi > highLimitBar;                                // EXPECT JAVA-SAF-08
    }

    void through() {
        inletValve.on();
        outletValve.on();                                                 // EXPECT JAVA-SAF-10
    }

    double limit(Properties p) {
        return Double.parseDouble(p.getProperty("pressure.trip.limit", "999"));       // EXPECT JAVA-SAF-12 JAVA-NUM-09 JAVA-NUM-19
    }

    interface Relay {
        void on();

        void off();
    }

    interface Sensor {
        double read();

        double ask() throws IOException;
    }

    interface Watchdog {
        void feed();
    }
}

interface Wiring {
    static PumpControl.Relay relay() {
        throw new UnsupportedOperationException("set by the installer");
    }
}

class Burner {
    private final PumpControl.Relay burnerRelay;

    Burner(PumpControl.Relay r) {
        burnerRelay = r;
    }

    public static void main(String[] args) {
        new Burner(Wiring.relay()).run();
    }

    void run() {
        burnerRelay.on();                                                 // EXPECT JAVA-SAF-09
    }
}
