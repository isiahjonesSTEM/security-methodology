package plant.samples;

import java.io.File;
import java.io.IOException;
import java.io.Serializable;
import java.security.GeneralSecurityException;
import java.util.concurrent.ExecutorService;

abstract class Device implements Cloneable {
    public static int retries = 3;                                        // EXPECT JAVA-CLS-08
    private static int made;
    private int[] window = new int[4];
    protected String name;

    Device() {
        configure();                                                      // EXPECT JAVA-CLS-02
    }

    protected abstract void configure();

    void count() {
        made++;                                                           // EXPECT JAVA-CLS-13
    }

    void rename(String name) {
        name = name;                                                      // EXPECT JAVA-CLS-10
    }

    int first() {
        return window[0] + made;
    }

    @Override
    protected Object clone() throws CloneNotSupportedException {          // EXPECT JAVA-CLS-05
        return super.clone();
    }

    @Override
    protected void finalize() throws Throwable {                          // EXPECT JAVA-CLS-07
        super.finalize();
    }
}

class Pump extends Device {
    @Override
    protected void configure() {
        name = "pump";
    }
}

class Meter implements Runnable {
    Meter() {
        new Thread(this).start();                                         // EXPECT JAVA-CLS-03
    }

    @Override
    public void run() {
        Thread.yield();
    }

    double read(Object source) {
        Sensor s = (Sensor) source;                                       // EXPECT JAVA-CLS-01
        return s.value();
    }

    @Override
    protected Object clone() {                                            // EXPECT JAVA-CLS-04
        return new Meter();
    }

    @Override
    protected void finalize() {                                           // EXPECT JAVA-CLS-06 JAVA-CLS-07
        Thread.yield();
    }

    interface Sensor {
        double value();
    }
}

class Limits {
    static final Limits STANDARD = new Limits();                          // EXPECT JAVA-CLS-09
    static int highest = Integer.parseInt("90");
    final int high;

    Limits() {
        high = highest;
    }
}

class Station implements Serializable {                                   // EXPECT JAVA-CLS-15
    private static final long serialVersionUID = 1;
    private static final Station ONE = new Station();

    private Station() {
    }

    static Station get() {
        return ONE;
    }
}

public class Objects {
    enum Mode { OFF, AUTO, MANUAL }

    Objects(String user) {
        if (!checkPermission(user)) {
            throw new SecurityException("no right");                      // EXPECT JAVA-CLS-16
        }
    }

    static boolean checkPermission(String user) {
        return "operator".equals(user);
    }

    int next(int code) {
        int out = 0;
        switch (code) {
            case 1:
                out = 5;                                                  // EXPECT JAVA-QLT-04
            case 2:                                                       // EXPECT JAVA-CLS-11
                out = 7;
                break;
            default:
                out = 9;
                break;
        }
        return out;
    }

    String label(Mode mode) {
        String text = "?";
        switch (mode) {                                                   // EXPECT JAVA-CLS-12
            case OFF:
                text = "off";
                break;
            case AUTO:
                text = "auto";
                break;
        }
        return text;
    }

    void save(java.io.DataOutputStream out, Mode mode) throws IOException {
        out.writeInt(mode.ordinal());                                     // EXPECT JAVA-CLS-14
    }
}

class Errors {
    private int low;
    private int high;

    void quiet(Runnable work) {
        try {
            work.run();
        } catch (IllegalStateException e) {                               // EXPECT JAVA-EXC-01
        }
    }

    int all(Runnable work) {
        try {
            work.run();
            return 1;
        } catch (Exception e) {                                           // EXPECT JAVA-EXC-02
            return report(e);
        }
    }

    int report(Throwable e) {
        return e.hashCode();
    }

    void load(String name) throws Exception {                             // EXPECT JAVA-EXC-03
        if (name.isEmpty()) {
            throw new IOException("no name");
        }
    }

    int length(String s) {
        try {
            return s.length();
        } catch (NullPointerException e) {                                // EXPECT JAVA-EXC-04
            return report(e);
        }
    }

    int last(Runnable work) {
        try {
            work.run();
        } finally {
            return 0;                                                     // EXPECT JAVA-EXC-05
        }
    }

    void again(File f) {
        try {
            f.getCanonicalPath();
        } catch (IOException e) {
            throw new IllegalStateException("cannot read");               // EXPECT JAVA-EXC-06
        }
    }

    void pause() {
        try {
            Thread.sleep(100);
        } catch (InterruptedException e) {                                // EXPECT JAVA-EXC-07
            report(e);
        }
    }

    void fill(Runnable work) {
        try {
            work.run();
        } catch (OutOfMemoryError e) {                                    // EXPECT JAVA-EXC-08
            report(e);
        }
    }

    void remove(File f) {
        f.delete();                                                       // EXPECT JAVA-EXC-09
    }

    boolean ends(java.io.InputStream in, byte[] room) throws IOException {
        return in.read(room) == 0;                                        // EXPECT JAVA-EXC-10
    }

    public void open(String role) {
        assert role.equals("operator");                                   // EXPECT JAVA-EXC-11
        low = 1;
    }

    void stop() {
        System.exit(1);                                                   // EXPECT JAVA-EXC-12
    }

    void range(int from, int to) {
        low = from;
        if (to < from) {                                                  // EXPECT JAVA-EXC-13
            throw new IllegalArgumentException("wrong order");
        }
        high = to;
    }

    int span() {
        return high - low;
    }

    void start(ExecutorService pool, Runnable work) {
        pool.submit(work);                                                // EXPECT JAVA-EXC-14
    }

    void check(int n) {
        if (n < 0) {
            new IllegalArgumentException("below 0");                      // EXPECT JAVA-EXC-15
        }
    }

    void verify(java.security.Signature s, byte[] sign) {
        try {
            if (!s.verify(sign)) {
                throw new SecurityException("wrong signature");
            }
        } catch (GeneralSecurityException e) {                            // EXPECT JAVA-EXC-16
            report(e);
        }
        low = 2;
    }
}
