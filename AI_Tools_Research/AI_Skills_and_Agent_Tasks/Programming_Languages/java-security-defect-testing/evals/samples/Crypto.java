package plant.samples;

import java.io.FileWriter;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.util.Properties;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.X509TrustManager;
import javax.servlet.http.Cookie;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

class Crypto {
    private static final byte[] SALT = {1, 2, 3, 4, 5, 6, 7, 8};

    Cipher weak() throws GeneralSecurityException {
        return Cipher.getInstance("DES/GCM/NoPadding");                   // EXPECT JAVA-CRY-01
    }

    byte[] sum(byte[] file) throws GeneralSecurityException {
        return MessageDigest.getInstance("MD5").digest(file);             // EXPECT JAVA-CRY-02
    }

    String token() {
        return Long.toHexString(new Random().nextLong());                 // EXPECT JAVA-CRY-03
    }

    SecretKey key() {
        return new SecretKeySpec("0123456789abcdef".getBytes(StandardCharsets.UTF_8), "AES");      // EXPECT JAVA-CRY-04
    }

    Cipher blocks() throws GeneralSecurityException {
        return Cipher.getInstance("AES");                                 // EXPECT JAVA-CRY-05
    }

    IvParameterSpec start() {
        return new IvParameterSpec(new byte[16]);                         // EXPECT JAVA-CRY-06
    }

    Cipher open() throws GeneralSecurityException {
        return Cipher.getInstance("AES/CBC/PKCS5Padding");                // EXPECT JAVA-CRY-07
    }

    void small() throws GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(1024);                                               // EXPECT JAVA-CRY-08
        g.generateKeyPair();
    }

    byte[] store(String password) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(password.getBytes(StandardCharsets.UTF_8));      // EXPECT JAVA-CRY-09
    }

    PBEKeySpec salted(char[] secret) {
        return new PBEKeySpec(secret, SALT, 600000, 256);                 // EXPECT JAVA-CRY-10
    }

    void seed(SecureRandom r) {
        r.setSeed(42);                                                    // EXPECT JAVA-CRY-11
    }

    void look(Signature s, byte[] sign) throws GeneralSecurityException {
        s.verify(sign);                                                   // EXPECT JAVA-CRY-12
    }

    Cipher wrap() throws GeneralSecurityException {
        return Cipher.getInstance("RSA/ECB/PKCS1Padding");                // EXPECT JAVA-CRY-13
    }

    String typed(javax.swing.JPasswordField f) {
        return new String(f.getPassword());                               // EXPECT JAVA-CRY-14
    }

    byte[] nothing() throws GeneralSecurityException {
        MessageDigest d = MessageDigest.getInstance("SHA-256");
        return d.digest();                                                // EXPECT JAVA-CRY-15
    }

    byte[] encrypt(byte[] data) {
        for (int i = 0; i < data.length; i++) {
            data[i] ^= 0x5A;                                              // EXPECT JAVA-CRY-16
        }
        return data;
    }

    Cipher fixed() throws GeneralSecurityException {
        return Cipher.getInstance("AES/GCM/NoPadding", "BC");             // EXPECT JAVA-CRY-17
    }
}

class Everybody implements X509TrustManager {
    @Override
    public void checkClientTrusted(X509Certificate[] chain, String type) {
        chain.clone();
    }

    @Override
    public void checkServerTrusted(X509Certificate[] chain, String type) {      // EXPECT JAVA-TLS-01
        chain.clone();
    }

    @Override
    public X509Certificate[] getAcceptedIssuers() {
        return new X509Certificate[0];
    }
}

class Tls {
    void anyName(HttpsURLConnection c) {
        c.setHostnameVerifier((name, session) -> true);                   // EXPECT JAVA-TLS-02
    }

    SSLContext old() throws GeneralSecurityException {
        return SSLContext.getInstance("TLSv1");                           // EXPECT JAVA-TLS-03
    }

    void revoked(java.security.cert.PKIXParameters p) {
        p.setRevocationEnabled(false);                                    // EXPECT JAVA-TLS-04
    }

    URL readings() throws IOException {
        return new URL("http://historian.plant.example/readings");        // EXPECT JAVA-TLS-05
    }

    void anyway(HttpsURLConnection c, HttpsURLConnection other) throws IOException {
        try {
            c.connect();
        } catch (SSLHandshakeException e) {                               // EXPECT JAVA-TLS-06
            other.connect();
        }
    }
}

class Secrets {
    private static final Logger LOG = LoggerFactory.getLogger(Secrets.class);
    private static final String DB_PASSWORD = "Pl4nt-History";            // EXPECT JAVA-SEC-01

    String db() {
        return DB_PASSWORD;
    }

    void save(String password) throws IOException {
        try (FileWriter w = new FileWriter("/plant/user.txt", StandardCharsets.UTF_8)) {
            w.write(password);                                            // EXPECT JAVA-SEC-02
        }
    }

    Cookie remember(String password) {
        Cookie c = new Cookie("login", password);                         // EXPECT JAVA-SEC-03
        c.setSecure(true);
        c.setHttpOnly(true);
        return c;
    }

    void tell(String apiToken) {
        LOG.info("connected with {}", apiToken);                          // EXPECT JAVA-SEC-04
    }

    void properties(String password) {
        System.setProperty("javax.net.ssl.keyStorePassword", password);   // EXPECT JAVA-SEC-05
    }

    void debug(Runnable work) {
        try {
            work.run();
        } catch (IllegalStateException e) {
            e.printStackTrace();                                          // EXPECT JAVA-LOG-03
        }
    }

    // TODO check the certificate of the historian                        // EXPECT JAVA-LOG-07
    void later() throws IOException {
        java.time.LocalDate today = java.time.LocalDate.now();
        if (today.isAfter(java.time.LocalDate.of(2027, 3, 1))) {          // EXPECT JAVA-LOG-08
            Runtime.getRuntime().exec("/plant/clean");
        }
    }
}

class Network {
    ServerSocket open() throws IOException {
        return new ServerSocket(502);                                     // EXPECT JAVA-NET-01
    }

    Socket call(String host) throws IOException {
        return new Socket(host, 502);                                     // EXPECT JAVA-NET-02
    }

    String line(Socket s) throws IOException {
        s.setSoTimeout(1000);
        java.io.BufferedReader in = new java.io.BufferedReader(new java.io.InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
        return in.readLine();                                             // EXPECT JAVA-NET-03
    }

    byte[] message(java.io.DataInputStream in) throws IOException {
        byte[] b = new byte[in.readInt()];                                // EXPECT JAVA-NET-04
        in.readFully(b);
        return b;
    }

    void mail(Properties p) {
        p.put("mail.smtp.auth", "true");                                  // EXPECT JAVA-NET-05
    }

    void two(ServerSocket a, ServerSocket b) throws IOException {
        a.bind(new InetSocketAddress("127.0.0.1", 5020));
        b.bind(new InetSocketAddress("127.0.0.1", 5020));                 // EXPECT JAVA-NET-07
    }

    byte[] answer(DatagramSocket s) throws IOException {
        s.setSoTimeout(500);
        DatagramPacket p = new DatagramPacket(new byte[512], 512);
        s.receive(p);                                                     // EXPECT JAVA-NET-08
        return p.getData();
    }
}
