package plant.samples;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileWriter;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import javax.servlet.http.HttpServletRequest;

class Resources {
    int first(File f) throws IOException {
        FileInputStream in = new FileInputStream(f);                      // EXPECT JAVA-RES-01
        return in.read();
    }

    Path report(String text) throws IOException {
        Path p = Files.createTempFile("report", ".txt");                  // EXPECT JAVA-RES-02
        Files.write(p, text.getBytes(StandardCharsets.UTF_8));
        return Path.of("done");
    }

    File shared() {
        return new File("/tmp/plant-report.txt");                         // EXPECT JAVA-RES-03
    }

    boolean open(File f) {
        return f.setWritable(true, false);                                // EXPECT JAVA-RES-04
    }

    byte[] frame(InputStream in) throws IOException {
        byte[] room = new byte[12];
        in.read(room);                                                    // EXPECT JAVA-RES-05
        return room;
    }

    int length(InputStream in) throws IOException {
        int n = 0;
        byte b = (byte) in.read();                                        // EXPECT JAVA-RES-06
        while (b != -1) {
            n++;
            b = (byte) in.read();                                         // EXPECT JAVA-RES-06
        }
        return n;
    }

    byte[] everything(Socket s) throws IOException {
        s.setSoTimeout(1000);
        return s.getInputStream().readAllBytes();                         // EXPECT JAVA-RES-07
    }

    void move(File f, File to) throws IOException {
        if (f.exists()) {                                                 // EXPECT JAVA-RES-08
            Files.copy(f.toPath(), to.toPath());
        }
    }

    void both(InputStream in, OutputStream out) throws IOException {
        try {
            out.write(in.read());
        } finally {
            in.close();
            out.close();                                                  // EXPECT JAVA-RES-10
        }
    }

    String ask() throws IOException {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        String line = in.readLine();
        in.close();                                                       // EXPECT JAVA-RES-11
        return line;
    }

    void rotate(File part, File done, BufferedWriter out) throws IOException {
        out.write("end");
        Files.move(part.toPath(), done.toPath());
        Runtime.getRuntime().halt(0);                                     // EXPECT JAVA-RES-12 JAVA-EXC-12
    }

    void unpack(ZipInputStream zip, Path folder) throws IOException {
        ZipEntry e = zip.getNextEntry();
        while (e != null) {
            Files.copy(zip, folder.resolve(e.getName()));                 // EXPECT JAVA-FIL-02
            e = zip.getNextEntry();                                       // EXPECT JAVA-FIL-03
        }
    }

    InputStream recipe(HttpServletRequest request) throws IOException {
        return Files.newInputStream(Path.of("/plant/recipes", request.getParameter("name")));      // EXPECT JAVA-FIL-01
    }

    boolean inside(File f, File folder) throws IOException {
        return f.getCanonicalPath().startsWith(folder.getCanonicalPath());         // EXPECT JAVA-FIL-05
    }

    void walk(Path folder) throws IOException {
        Files.walkFileTree(folder, java.util.EnumSet.of(java.nio.file.FileVisitOption.FOLLOW_LINKS), 5,      // EXPECT JAVA-FIL-06
                new java.nio.file.SimpleFileVisitor<Path>());
    }
}

class Keeper {
    Keeper(Bus bus) {
        bus.addListener(this::changed);                                   // EXPECT JAVA-RES-09 JAVA-CLS-03
    }

    void changed(String tag) {
        tag.length();
    }

    interface Bus {
        void addListener(java.util.function.Consumer<String> c);
    }
}

class Uploads {
    void store(org.springframework.web.multipart.MultipartFile file) throws IOException {
        file.transferTo(new File("/plant/uploads", file.getOriginalFilename()));       // EXPECT JAVA-FIL-04
    }
}

class Programs {
    void ping(HttpServletRequest request) throws IOException {
        Runtime.getRuntime().exec("/bin/ping " + request.getParameter("host"));        // EXPECT JAVA-CMD-01
    }

    void trace(HttpServletRequest request) throws IOException {
        new ProcessBuilder("/usr/bin/traceroute", request.getParameter("host")).start();      // EXPECT JAVA-CMD-02
    }

    Process list() throws IOException {
        return new ProcessBuilder("netstat").start();                     // EXPECT JAVA-CMD-03
    }

    int backup() throws IOException, InterruptedException {
        Process p = new ProcessBuilder("/plant/backup").start();          // EXPECT JAVA-CMD-04
        return p.waitFor();                                               // EXPECT JAVA-CMD-05
    }

    void zone(HttpServletRequest request) {
        System.setProperty("user.timezone", request.getParameter("zone"));             // EXPECT JAVA-CMD-06
    }
}
