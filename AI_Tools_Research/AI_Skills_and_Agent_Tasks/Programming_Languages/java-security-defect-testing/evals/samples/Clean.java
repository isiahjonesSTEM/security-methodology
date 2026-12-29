package plant.samples;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.OutputStream;
import java.math.BigDecimal;
import java.math.RoundingMode;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;

/** The same jobs as in the other samples, done right. No check may say anything about this file. */
final class Clean {
    private static final Logger LOG = Logger.getLogger(Clean.class.getName());
    private static final DateTimeFormatter STAMP = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm", Locale.ROOT);
    private static final int MAX_FRAME = 260;
    private static final double TOLERANCE = 1e-6;
    private static final List<String> UNITS = List.of("bar", "psi");

    private final Map<String, Integer> hits = new ConcurrentHashMap<>();
    private final AtomicInteger count = new AtomicInteger();
    private final Lock lock = new ReentrantLock();
    private final int[] limits = {10, 90};
    private double level;

    int port(BufferedReader in) throws IOException {
        String line = in.readLine();
        return line == null ? 0 : line.length();
    }

    boolean empty(String s) {
        return s == null || s.isEmpty();
    }

    OptionalDouble first(List<Double> all) {
        return all.stream().mapToDouble(Double::doubleValue).findFirst();
    }

    Optional<String> unit(int id) {
        return id < 0 || id >= UNITS.size() ? Optional.empty() : Optional.of(UNITS.get(id));
    }

    int count(String key) {
        return hits.getOrDefault(key, 0);
    }

    long volume(int height, int area) {
        return Math.multiplyExact((long) height, area);
    }

    double ratio(int part, int whole) {
        if (whole == 0) {
            throw new IllegalArgumentException("whole is 0");
        }
        return (double) part / whole;
    }

    boolean reached(double value, double limit) {
        return Math.abs(value - limit) < TOLERANCE;
    }

    double setpoint(String text) {
        double v;
        try {
            v = Double.parseDouble(text);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("setpoint", e);
        }
        if (Double.isNaN(v) || v < 0 || v > 100) {
            throw new IllegalArgumentException("setpoint outside 0 to 100");
        }
        return v;
    }

    BigDecimal split(BigDecimal amount, int parts) {
        return amount.divide(BigDecimal.valueOf(parts), 2, RoundingMode.HALF_UP);
    }

    int word(byte[] frame) {
        if (frame.length < 2) {
            throw new IllegalArgumentException("short frame");
        }
        return (frame[0] & 0xFF) << 8 | frame[1] & 0xFF;
    }

    int middle(int low, int high) {
        return low + (high - low) / 2;
    }

    String stamp(java.time.ZonedDateTime t) {
        return STAMP.format(t);
    }

    Duration took(Runnable work) {
        long begin = System.nanoTime();
        work.run();
        return Duration.ofNanos(System.nanoTime() - begin);
    }

    boolean expired(Instant validUntil) {
        return Instant.now().isAfter(validUntil);
    }

    byte[] frame(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    boolean isAdminTag(String tag) {
        return "admin".equals(tag.toLowerCase(Locale.ROOT));
    }

    String[] parts(String address) {
        return address.split("\\.");
    }

    String list(List<String> tags) {
        return String.join(",", tags);
    }

    String two(int now, int all) {
        return String.format(Locale.ROOT, "%d of %d", now, all);
    }

    int sum(int[] values) {
        int s = 0;
        for (int v : values) {
            s = Math.addExact(s, v);
        }
        return s;
    }

    List<String> filled(List<String> tags) {
        return tags.stream().filter(t -> !t.isEmpty()).collect(Collectors.toList());
    }

    void hit(String tag) {
        hits.merge(tag, 1, Integer::sum);
        if (hits.size() > 1000) {
            hits.clear();
        }
    }

    int[] getLimits() {
        return limits.clone();
    }

    long lines(Path file) throws IOException {
        try (Stream<String> all = Files.lines(file)) {
            return all.count();
        }
    }

    int next() {
        return count.incrementAndGet();
    }

    void set(double v) {
        lock.lock();
        try {
            level = v;
        } finally {
            lock.unlock();
        }
    }

    double level() {
        lock.lock();
        try {
            return level;
        } finally {
            lock.unlock();
        }
    }

    int result(Future<Integer> f) throws ExecutionException, InterruptedException, TimeoutException {
        return f.get(5, TimeUnit.SECONDS);
    }

    void poll(ScheduledExecutorService timer, Runnable read) {
        timer.scheduleAtFixedRate(() -> {
            try {
                read.run();
            } catch (IllegalStateException e) {
                LOG.log(Level.WARNING, "reading failed", e);
            } catch (RuntimeException e) {
                LOG.log(Level.SEVERE, "reading failed", e);
                throw e;
            }
        }, 0, 1, TimeUnit.SECONDS);
    }

    byte[] read(File f) throws IOException {
        try (InputStream in = Files.newInputStream(f.toPath())) {
            return in.readNBytes(MAX_FRAME);
        }
    }

    Path recipe(Path folder, String name) throws IOException {
        if (!name.matches("[A-Za-z0-9_]{1,40}")) {
            throw new IllegalArgumentException("name of a recipe");
        }
        Path p = folder.resolve(name).toRealPath();
        if (!p.startsWith(folder.toRealPath())) {
            throw new IllegalArgumentException("outside the folder");
        }
        return p;
    }

    int backup() throws IOException, InterruptedException {
        Process p = new ProcessBuilder("/plant/bin/backup", "--all").redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        if (!p.waitFor(10, TimeUnit.MINUTES)) {
            p.destroyForcibly();
            throw new IOException("backup takes too long");
        }
        return p.exitValue();
    }

    DocumentBuilder parser() throws ParserConfigurationException {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
        f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
        return f.newDocumentBuilder();
    }

    Object load(InputStream from) throws IOException, ClassNotFoundException {
        try (ObjectInputStream in = new ObjectInputStream(from)) {
            in.setObjectInputFilter(ObjectInputFilter.Config.createFilter("plant.samples.Tank;maxdepth=3;!*"));
            return in.readObject();
        }
    }

    byte[] seal(SecretKey key, byte[] data) throws GeneralSecurityException {
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
        byte[] text = c.doFinal(data);
        byte[] all = Arrays.copyOf(nonce, nonce.length + text.length);
        System.arraycopy(text, 0, all, nonce.length, text.length);
        return all;
    }

    byte[] stretch(char[] typed, byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(typed, salt, 600000, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    boolean genuine(Mac mac, byte[] message, byte[] sent) {
        return MessageDigest.isEqual(mac.doFinal(message), sent);
    }

    void verify(Signature s, byte[] message, byte[] sign) throws GeneralSecurityException {
        s.update(message);
        if (!s.verify(sign)) {
            throw new GeneralSecurityException("wrong signature");
        }
    }

    KeyPairGenerator keys() throws GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(3072);
        return g;
    }

    String ticket() {
        byte[] b = new byte[16];
        new SecureRandom().nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    SSLSocket connect(String host) throws IOException, GeneralSecurityException {
        SSLContext c = SSLContext.getInstance("TLSv1.3");
        c.init(null, null, null);
        SSLSocket s = (SSLSocket) c.getSocketFactory().createSocket(host, 8883);
        SSLParameters p = s.getSSLParameters();
        p.setEndpointIdentificationAlgorithm("HTTPS");
        s.setSSLParameters(p);
        s.setSoTimeout(5000);
        return s;
    }

    ServerSocket listen(InetAddress address) throws IOException {
        ServerSocket s = new ServerSocket(5020, 5, address);
        s.setSoTimeout(1000);
        return s;
    }

    byte[] message(Socket s) throws IOException {
        s.setSoTimeout(1000);
        int n = s.getInputStream().read();
        if (n < 0 || n > MAX_FRAME) {
            throw new IOException("length " + n);
        }
        return s.getInputStream().readNBytes(n);
    }

    boolean known(InetSocketAddress peer, List<InetAddress> allowed) {
        return allowed.contains(peer.getAddress());
    }

    void send(OutputStream out, byte[] frame) throws IOException {
        out.write(Objects.requireNonNull(frame, "frame"));
        out.flush();
    }

    static final class Tank implements Comparable<Tank> {
        private final String name;
        private final int address;

        Tank(String name, int address) {
            this.name = Objects.requireNonNull(name, "name");
            this.address = address;
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof Tank t && t.address == address && t.name.equals(name);
        }

        @Override
        public int hashCode() {
            return Objects.hash(name, address);
        }

        @Override
        public int compareTo(Tank other) {
            return Integer.compare(address, other.address);
        }
    }

    enum Mode {
        OFF, AUTO, MANUAL;

        String label() {
            return switch (this) {
                case OFF -> "off";
                case AUTO -> "auto";
                case MANUAL -> "manual";
            };
        }
    }

    List<Mode> modes() {
        return new ArrayList<>(List.of(Mode.values()));
    }
}
