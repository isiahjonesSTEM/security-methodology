package plant.samples;

import com.fazecast.jSerialComm.SerialPort;
import com.pi4j.io.gpio.GpioPinDigitalOutput;
import java.util.Hashtable;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.Util;
import javax.microedition.rms.RecordStore;
import javax.microedition.rms.RecordStoreException;
import javax.realtime.NoHeapRealtimeThread;
import javax.servlet.http.HttpServletRequest;
import org.osgi.framework.BundleActivator;
import org.osgi.framework.BundleContext;
import org.osgi.framework.BundleException;
import org.osgi.service.http.HttpService;

class Bundle implements BundleActivator {
    private Object store;

    @Override
    public void start(BundleContext context) {
        context.getBundle().open();                                       // EXPECT JAVA-EMB-03
        store = context.getService(null);                                 // EXPECT JAVA-EMB-05
    }

    @Override
    public void stop(BundleContext context) {
        store = null;
    }

    void web(HttpService http, javax.servlet.Servlet s) throws Exception {        // EXPECT JAVA-EXC-03
        http.registerServlet("/config", s, null, null);                   // EXPECT JAVA-EMB-02
    }

    void update(BundleContext context) throws BundleException {
        context.installBundle("http://updates.plant.example/driver.jar"); // EXPECT JAVA-EMB-04
    }

    Object store() {
        return store;
    }
}

class Phone {
    RecordStore open() throws RecordStoreException {
        return RecordStore.openRecordStore("settings", true, RecordStore.AUTHMODE_ANY, true);      // EXPECT JAVA-EMB-06
    }
}

class Card extends Applet {
    private byte[] pin = new byte[4];

    @Override
    public void process(APDU apdu) {
        byte[] b = apdu.getBuffer();
        if (Util.arrayCompare(b, (short) 0, pin, (short) 0, (short) 4) == 0) {          // EXPECT JAVA-EMB-07
            byte[] answer = new byte[8];                                  // EXPECT JAVA-EMB-08
            apdu.setOutgoingLength((short) answer.length);
        }
    }
}

class Cycle extends NoHeapRealtimeThread {
    private Object last;

    @Override
    public void run() {
        last = new Object();                                              // EXPECT JAVA-EMB-09
        last.notifyAll();                                                 // EXPECT JAVA-CON-14
    }
}

class Pins {
    private GpioPinDigitalOutput relayPin;

    void set(HttpServletRequest request) {
        relayPin.setState(Boolean.parseBoolean(request.getParameter("on")));      // EXPECT JAVA-EMB-10 JAVA-SAF-13 JAVA-SAF-14
    }
}

class Line {
    int read(SerialPort serialPort, byte[] room) {
        return serialPort.readBytes(room, room.length);                   // EXPECT JAVA-NET-09
    }
}

class Phases {
    Hashtable<String, String> names;                                      // EXPECT JAVA-OLD-03
}
