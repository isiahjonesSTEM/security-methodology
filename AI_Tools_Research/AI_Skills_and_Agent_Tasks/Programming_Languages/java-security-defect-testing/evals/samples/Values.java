package plant.samples;

import java.io.BufferedReader;
import java.io.IOException;
import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import javax.servlet.http.HttpServletRequest;

class Values {
    private final Map<String, Integer> counts = new HashMap<>();
    private String unit;

    int always() {
        String tag = null;
        return tag.length();                                              // EXPECT JAVA-NUL-01
    }

    int port(BufferedReader in) throws IOException {
        String line = in.readLine();
        return line.length();                                             // EXPECT JAVA-NUL-02
    }

    void show(String name, Display d) {
        if (name != null) {
            d.title(name);
        }
        d.line(name.trim());                                              // EXPECT JAVA-NUL-03
    }

    int late(String name) {
        int n = name.length();
        if (name == null) {                                               // EXPECT JAVA-NUL-04
            return 0;
        }
        return n;
    }

    boolean empty(String s) {
        return s != null || s.isEmpty();                                  // EXPECT JAVA-NUL-05
    }

    double first(List<Double> all) {
        return all.stream().findFirst().get();                            // EXPECT JAVA-NUL-06
    }

    Optional<String> unit(int id) {
        if (id < 0) {
            return null;                                                  // EXPECT JAVA-NUL-07
        }
        return Optional.of("bar");
    }

    int count(String key) {
        int n = counts.get(key);                                          // EXPECT JAVA-NUL-08
        return n;
    }

    List<String> names(boolean ready) {
        if (!ready) {
            return null;                                                  // EXPECT JAVA-NUL-09
        }
        return new ArrayList<>();
    }

    boolean isOpen(HttpServletRequest request) {
        return request.getParameter("state").equals("open");              // EXPECT JAVA-NUL-10
    }

    int total(HttpServletRequest request) {
        try {
            int n = Integer.parseInt(request.getParameter("n"));
            return n * 1000;                                              // EXPECT JAVA-NUM-01
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    int below(HttpServletRequest request) {
        try {
            int n = Integer.parseInt(request.getParameter("n"));
            return n - 100;                                               // EXPECT JAVA-NUM-02
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    long volume(int height, int area) {
        long v = height * area;                                           // EXPECT JAVA-NUM-03
        return v;
    }

    short register(HttpServletRequest request) {
        try {
            int n = Integer.parseInt(request.getParameter("n"));
            return (short) n;                                             // EXPECT JAVA-NUM-04
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    int share(HttpServletRequest request) {
        try {
            int parts = Integer.parseInt(request.getParameter("parts"));
            return 100 / parts;                                           // EXPECT JAVA-NUM-05
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    double ratio(int part, int whole) {
        double r = part / whole;                                          // EXPECT JAVA-NUM-06
        return r;
    }

    boolean reached(double level, double limit) {
        return level == limit;                                            // EXPECT JAVA-NUM-07
    }

    boolean broken(double level) {
        return level == Double.NaN;                                       // EXPECT JAVA-NUM-08
    }

    double setpoint(HttpServletRequest request) {
        try {
            return Double.parseDouble(request.getParameter("sp"));        // EXPECT JAVA-NUM-09
        } catch (NumberFormatException e) {
            return 20;
        }
    }

    BigDecimal price() {
        return new BigDecimal(0.1);                                       // EXPECT JAVA-NUM-10
    }

    int slot(Object key, int n) {
        return Math.abs(key.hashCode()) % n;                              // EXPECT JAVA-NUM-11
    }

    int high(int word) {
        return word << 32;                                                // EXPECT JAVA-NUM-12
    }

    int station() {
        int station = 010;                                                // EXPECT JAVA-NUM-13
        return station;
    }

    int word(byte[] frame) {
        return (frame[0] << 8) | frame[1];                                // EXPECT JAVA-NUM-14
    }

    double sum() {
        double s = 0;
        for (float x = 0; x < 1; x += 0.1f) {                             // EXPECT JAVA-NUM-15
            s = s + x;
        }
        return s;
    }

    float pulses(long pulseCount) {
        float shown = pulseCount;                                         // EXPECT JAVA-NUM-16
        return shown;
    }

    short add(short level, int step) {
        level += step;                                                    // EXPECT JAVA-NUM-17
        return level;
    }

    int middle(int low, int high) {
        return (low + high) / 2;                                          // EXPECT JAVA-NUM-18
    }

    int address(HttpServletRequest request) {
        return Integer.parseInt(request.getParameter("address"));         // EXPECT JAVA-NUM-19
    }

    BigDecimal split(BigDecimal amount, BigDecimal parts) {
        return amount.divide(parts);                                      // EXPECT JAVA-NUM-20
    }

    BigDecimal with(BigDecimal amount, BigDecimal extra) {
        amount.add(extra);                                                // EXPECT JAVA-NUM-21
        return amount;
    }

    int address(int high, int low) {
        return high << 8 + low;                                           // EXPECT JAVA-NUM-22
    }

    interface Display {
        void title(String s);

        void line(String s);
    }
}
