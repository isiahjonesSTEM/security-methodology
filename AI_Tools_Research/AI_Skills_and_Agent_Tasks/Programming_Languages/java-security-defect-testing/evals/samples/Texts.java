package plant.samples;

import java.net.URLDecoder;
import java.text.Normalizer;
import java.text.SimpleDateFormat;
import java.time.LocalDateTime;
import java.util.Date;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.servlet.http.HttpServletRequest;

class Texts {
    private static final SimpleDateFormat STAMP = new SimpleDateFormat("yyyy-MM-dd HH:mm");      // EXPECT JAVA-TIM-01
    private static final Pattern NAME = Pattern.compile("[a-z]+");

    String stamp(Date d) {
        return STAMP.format(d);
    }

    long took(Runnable work) {
        long begin = System.currentTimeMillis();
        work.run();
        return System.currentTimeMillis() - begin;                        // EXPECT JAVA-TIM-02
    }

    boolean over(long end) {
        return System.nanoTime() > end;                                   // EXPECT JAVA-TIM-03
    }

    SimpleDateFormat day() {
        return new SimpleDateFormat("YYYY-MM-dd");                        // EXPECT JAVA-TIM-04
    }

    boolean expired(LocalDateTime validUntil) {
        return LocalDateTime.now().isAfter(validUntil);                   // EXPECT JAVA-TIM-05
    }

    Date newYear() {
        return new Date(126, 12, 1);                                      // EXPECT JAVA-TIM-06 JAVA-OLD-01
    }

    long inDays(int days) {
        long millis = days * 24 * 3600 * 1000;                            // EXPECT JAVA-TIM-07
        return millis;
    }

    byte[] frame(String text) {
        return text.getBytes();                                           // EXPECT JAVA-TXT-01
    }

    boolean isAdminTag(String tag) {
        return tag.toLowerCase().equals("admin");                         // EXPECT JAVA-TXT-02
    }

    String clean(String text) {
        if (text.contains("<script")) {
            return "";
        }
        return Normalizer.normalize(text, Normalizer.Form.NFKC);          // EXPECT JAVA-TXT-03
    }

    String message(HttpServletRequest request) {
        return String.format(request.getParameter("format"), 1);          // EXPECT JAVA-TXT-04
    }

    String two(int level) {
        return String.format("%d of %d", level);                          // EXPECT JAVA-TXT-05
    }

    boolean slow(String text) {
        return Pattern.matches("(a+)+b", text);                           // EXPECT JAVA-TXT-06
    }

    boolean find(HttpServletRequest request, String text) {
        return text.matches(request.getParameter("filter"));              // EXPECT JAVA-TXT-07
    }

    boolean isValidName(String name) {
        Matcher m = NAME.matcher(name);
        return m.find();                                                  // EXPECT JAVA-TXT-08
    }

    String[] parts(String address) {
        return address.split(".");                                        // EXPECT JAVA-TXT-09
    }

    String list(List<String> tags) {
        String all = "";
        for (String t : tags) {
            all += t;                                                     // EXPECT JAVA-TXT-10
        }
        return all;
    }

    boolean has(String line) {
        return line.indexOf("ALARM") > 0;                                 // EXPECT JAVA-TXT-11
    }

    String tidy(String line) {
        line.trim();                                                      // EXPECT JAVA-TXT-12
        return line;
    }

    String shorten(String name) {
        return name.length() > 20 ? name.substring(0, 20) : name;         // EXPECT JAVA-TXT-13
    }
}

class Same {
    int id;
    String name;

    boolean isRunning(String state) {
        return state == "running";                                        // EXPECT JAVA-EQL-01
    }

    boolean equalCount(Integer a, Integer b) {
        return a == b;                                                    // EXPECT JAVA-EQL-02
    }

    boolean isOne(Long number) {
        return number.equals("1");                                        // EXPECT JAVA-EQL-05
    }

    boolean sameFrame(byte[] a, byte[] b) {
        return a.equals(b);                                               // EXPECT JAVA-EQL-06
    }

    boolean isPump(Object device) {
        return device.getClass().getName().equals("plant.Pump");          // EXPECT JAVA-EQL-09
    }

    boolean valid(int level) {
        return level == level;                                            // EXPECT JAVA-EQL-10
    }
}

class Halfway {
    int id;

    @Override
    public boolean equals(Object o) {                                     // EXPECT JAVA-EQL-03
        return o instanceof Halfway && ((Halfway) o).id == id;
    }
}

class OwnEquals {
    int id;

    public boolean equals(OwnEquals o) {                                  // EXPECT JAVA-EQL-04
        return o != null && o.id == id;
    }
}

class Point implements Comparable<Point> {
    private int address;
    static final java.util.Set<Point> KNOWN = java.util.Collections.unmodifiableSet(new java.util.HashSet<Point>());

    public void setAddress(int address) {
        this.address = address;
    }

    @Override
    public boolean equals(Object o) {                                     // EXPECT JAVA-EQL-12
        Point p = (Point) o;
        return p.address == address;
    }

    @Override
    public int hashCode() {                                               // EXPECT JAVA-EQL-08
        return address;
    }

    @Override
    public int compareTo(Point other) {
        return address - other.address;                                   // EXPECT JAVA-EQL-07
    }
}

class BySize implements java.util.Comparator<String> {
    @Override
    public int compare(String a, String b) {                              // EXPECT JAVA-EQL-11
        return a.length() > b.length() ? 1 : -1;
    }
}
