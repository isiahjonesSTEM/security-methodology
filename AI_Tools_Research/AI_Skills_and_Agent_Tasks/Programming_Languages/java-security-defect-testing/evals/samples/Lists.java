package plant.samples;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Service;

class Lists {
    public static final String[] UNITS = {"bar", "psi"};                  // EXPECT JAVA-COL-09
    private static final Map<String, byte[]> CACHE = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Integer> hits = new ConcurrentHashMap<>();
    private final int[] limits = {10, 90};

    int pick(HttpServletRequest request, int[] values) {
        try {
            int i = Integer.parseInt(request.getParameter("i"));
            return values[i];                                             // EXPECT JAVA-COL-01
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    int sum(int[] values) {
        int s = 0;
        for (int i = 0; i <= values.length; i++) {                        // EXPECT JAVA-COL-02
            s = s + values[i];
        }
        return s;
    }

    void drop(List<String> tags) {
        for (String t : tags) {
            if (t.isEmpty()) {
                tags.remove(t);                                           // EXPECT JAVA-COL-03
            }
        }
    }

    boolean known(List<Long> ids, int id) {
        return ids.contains(id);                                          // EXPECT JAVA-COL-04
    }

    void hit(String tag) {
        if (!hits.containsKey(tag)) {                                     // EXPECT JAVA-COL-06
            hits.put(tag, 1);
        }
    }

    public int[] getLimits() {
        return limits;                                                    // EXPECT JAVA-COL-07
    }

    byte[] room(HttpServletRequest request) {
        try {
            return new byte[Integer.parseInt(request.getParameter("size"))];      // EXPECT JAVA-COL-08
        } catch (NumberFormatException e) {
            return new byte[0];
        }
    }

    List<String> more() {
        List<String> units = Arrays.asList("bar", "psi");
        units.add("kPa");                                                 // EXPECT JAVA-COL-10
        return units;
    }

    boolean allowed(int[] codes, int code) {
        return Arrays.asList(codes).contains(code);                       // EXPECT JAVA-COL-11
    }

    void keep(String name, byte[] data) {
        CACHE.put(name, data);                                            // EXPECT JAVA-COL-12
    }

    void pairs(Iterator<String> it, Map<String, String> out) {
        while (it.hasNext()) {
            out.put(it.next(), it.next());                                // EXPECT JAVA-COL-13
        }
    }

    long twice(List<String> tags) {
        Stream<String> s = tags.stream();
        long n = s.count();
        return n + s.filter(String::isEmpty).count();                     // EXPECT JAVA-STM-01
    }

    List<String> together(List<String> tags) {
        List<String> out = new ArrayList<>();
        tags.parallelStream().forEach(t -> out.add(t));                   // EXPECT JAVA-STM-02
        return out;
    }

    void nothing(List<String> tags) {
        tags.stream().map(String::trim);                                  // EXPECT JAVA-STM-03
    }

    long lines(Path file) throws IOException {
        return Files.lines(file).count();                                 // EXPECT JAVA-STM-04
    }

    Map<String, String> byName(List<String> tags) {
        return tags.stream().collect(Collectors.toMap(t -> t.trim(), t -> t));      // EXPECT JAVA-STM-05
    }

    List<Integer> numbers() {
        return Stream.iterate(1, n -> n + 1).collect(Collectors.toList());          // EXPECT JAVA-STM-06
    }

    void grow(List<String> tags) {
        tags.forEach(t -> tags.add(t + "_old"));                          // EXPECT JAVA-STM-07
    }

    long mark(List<String> tags, List<String> seen) {
        return tags.stream().peek(t -> seen.add(t)).count();              // EXPECT JAVA-STM-08
    }
}

@Service
class Registry {
    private final Map<String, String> owners = new HashMap<>();

    void put(String tag, String owner) {
        owners.put(tag, owner);                                           // EXPECT JAVA-COL-05
    }

    void drop(String tag) {
        owners.remove(tag);
    }
}

class Codes {
    private static final String[] NAMES = {"run", "stop", "trip"};

    String name(java.net.Socket line) throws java.io.IOException {
        byte[] frame = new byte[64];
        line.setSoTimeout(1000);
        if (line.getInputStream().read(frame) < frame.length) {
            throw new java.io.IOException("short");
        }
        return NAMES[frame[2] & 0xFF];                                    // EXPECT JAVA-COL-01
    }
}
