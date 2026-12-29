"""One small class with many kinds of defect, and a proof for each. Used by run_evals.py to test the prover."""

STATION = '''package plant;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;
import vendor.bus.Line;

public class Station {
    private final Map<String, Integer> limits = new HashMap<String, Integer>();
    private final Object a = new Object();
    private final Object b = new Object();
    private int count;
    private boolean pump;
    private byte[] room = new byte[0];

    int limit(String tag) {
        return limits.get(tag);
    }

    byte[] recipe(File folder, String name) throws IOException {
        return Files.readAllBytes(new File(folder, name).toPath());
    }

    Process ping(String host) throws IOException {
        return Runtime.getRuntime().exec(new String[] {"/bin/sh", "-c", "echo " + host});
    }

    Object load(InputStream from) throws IOException, ClassNotFoundException {
        return new ObjectInputStream(from).readObject();
    }

    void both(boolean turn) throws InterruptedException {
        synchronized (turn ? a : b) {
            Thread.sleep(50);
            synchronized (turn ? b : a) {
                count++;
            }
        }
    }

    void hit() {
        count += 1;
    }

    boolean tag(String s) {
        return Pattern.matches("(.*a){20}b", s);
    }

    void take(int length) {
        room = new byte[length];
    }

    void dose(Runnable measure) {
        pump = true;
        measure.run();
        pump = false;
    }

    void stop(String word) {
        if ("quit".equals(word)) {
            System.exit(3);
        }
    }

    int depth(int n) {
        return n == 0 ? 0 : 1 + depth(n - 1);
    }

    int ask(Line line) {
        return line.read(4)[3];
    }

    void call(String host, int port) throws IOException {
        Socket s = new Socket();
        s.connect(new InetSocketAddress(host, port), 500);
        s.close();
    }

    void send(byte[] address) throws IOException {
        DatagramSocket s = new DatagramSocket();
        s.send(new DatagramPacket(new byte[1], 1, InetAddress.getByAddress(address), 9));
        s.close();
    }

    void look(String name) throws IOException {
        InetAddress.getByName(name);
    }

    int wrong(int x) {
        return x * 2;
    }
}
'''
LINE = '''package vendor.bus;

public class Line {
    public byte[] read(int n) {
        return new byte[n];
    }
}
'''


def proof(normal, control, attack, more=""):
    return f'''package plant;

import java.io.*;
import java.nio.file.*;
import java.util.*;
import proof.Check;
import vendor.bus.Line;

public class Proof {{
    static final Station s = new Station();
    static final File work = new File(System.getenv("PROOF_WORK"));

    static boolean normalUse() throws Exception {{
        {normal}
    }}

    static boolean control() throws Exception {{
        {control}
    }}

    static boolean attack() throws Exception {{
        {attack}
    }}
{more}}}
'''


# name: (rule, text in the flagged line, normal use, control, attack, more, settings, expected result, text expected in the answer)
CASES = {
    "a missing value that is turned into a number": ("NUL-08", "limits.get(tag)", '((Map<String, Integer>) Check.get(s, "limits")).put("a", 4); return s.limit("a") == 4;', '((Map<String, Integer>) Check.get(s, "limits")).put("b", 4); return s.limit("b") != 4;', 's.limit("none"); return false;', "", {}, "confirmed", "NullPointerException"),
    "a file outside its folder": ("FIL-01", "Files.readAllBytes", 'File f = make(); return s.recipe(f, "one").length == 3;', 'File f = make(); try { s.recipe(f, "two"); return true; } catch (IOException e) { return false; }', 'File f = make(); return new String(s.recipe(f, "../marker")).equals("marker");',
                                  '''
    static File make() throws IOException {
        File f = new File(work, "recipes");
        f.mkdir();
        Files.write(new File(f, "one").toPath(), new byte[3]);
        Files.write(new File(work, "marker").toPath(), "marker".getBytes());
        return f;
    }
''', {}, "confirmed", ""),
    "text that becomes a command": ("CMD-01", "exec(", 'return s.ping("a").waitFor() == 0;', 's.ping("plant").waitFor(); return new File(work, "marker").exists();', 's.ping("a; touch marker").waitFor(); return new File(work, "marker").exists();', "", {}, "confirmed", ""),
    "a stored object that nobody expected": ("SER-01", "readObject", 'return s.load(store("text")).equals("text");', 's.load(store("text")); return Any.made;', 's.load(store(new Any())); return Any.made;',
                                             '''
    static class Any implements Serializable {
        private static final long serialVersionUID = 1;
        static boolean made;

        private void readObject(ObjectInputStream in) {
            made = true;
        }
    }

    static InputStream store(Object o) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        ObjectOutputStream out = new ObjectOutputStream(b);
        out.writeObject(o);
        out.flush();
        return new ByteArrayInputStream(b.toByteArray());
    }
''', {}, "confirmed", ""),
    "two threads that wait for each other": ("CON-05", "synchronized (turn ? b : a)", "s.both(true); s.both(false); return true;", "s.both(true); s.both(true); return false;", '''Thread t = new Thread(() -> {
            try {
                s.both(false);
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        });
        t.start();
        s.both(true);
        t.join();
        return false;''', "", {}, "confirmed", "wait for each other"),
    "an update that gets lost": ("CON-04", "count += 1", 's.hit(); return (Integer) Check.get(s, "count") == 1;', 'for (int i = 0; i < 90000; i++) s.hit(); return (Integer) Check.get(s, "count") != 90000;', '''Runnable r = () -> {
            for (int i = 0; i < 3000000; i++) {
                s.hit();
            }
        };
        Check.race(1, r, r, r, r);
        return (Integer) Check.get(s, "count") != 12000000;''', "", {}, "confirmed", ""),
    "a pattern that never ends": ("TXT-06", "Pattern.matches", 'return s.tag("aaaaaaaaaaaaaaaaaaaaaab");', 'return !s.tag("aaaaaaaaaaaaaaaaaaaaaaaab");', 'char[] c = new char[60]; Arrays.fill(c, \'a\'); return s.tag(new String(c));', "", {"seconds": 3}, "confirmed", "no answer in time"),
    "a length that takes all memory": ("COL-08", "new byte[length]", "s.take(10); return true;", "s.take(1000); return false;", "s.take(Integer.MAX_VALUE - 9); return false;", "", {}, "confirmed", "OutOfMemoryError"),
    "a pump that keeps running after an exception": ("SAF-01", "measure.run()", 's.dose(() -> { }); return !(Boolean) Check.get(s, "pump");', 's.dose(() -> { }); return (Boolean) Check.get(s, "pump");', 'try { s.dose(() -> { throw new IllegalStateException("sensor"); }); } catch (IllegalStateException e) { return (Boolean) Check.get(s, "pump"); } return false;', "", {}, "confirmed", ""),
    "a word that ends the whole program": ("EXC-12", "System.exit(3)", 's.stop("go"); return true;', 's.stop("stop"); return false;', 's.stop("quit"); return false;', "", {}, "confirmed", "ended the whole program"),
    "a call that goes too deep": ("QLT-09", "depth(n - 1)", "return s.depth(5) == 5;", "return s.depth(50) != 50;", "s.depth(100000000); return false;", "", {}, "confirmed", "StackOverflowError"),
    "code that needs a library that is not here": ("COL-01", "line.read(4)", "return s.ask(new Line()) == 0;", "return s.ask(new Line()) != 0;", "return s.ask(new Line() { @Override public byte[] read(int n) { return new byte[1]; } }) == 9;", "", {}, "confirmed", "ArrayIndexOutOfBounds"),
    "correct code": ("NUM-01", "return x * 2", "return s.wrong(2) == 4;", "return s.wrong(3) != 6;", "return s.wrong(5) == 11;", "", {}, "not_reproduced", ""),
    "a server on this machine may be used": ("NET-02", "s.connect(", 's.call("localhost", Check.server(new byte[1], false)); return true;', 's.call("127.0.0.1", Check.server(new byte[1], true)); return false;', "return false;", "", {}, "not_reproduced", ""),
    "a connection that leaves this machine": ("NET-02", "s.connect(", "s.call(\"127.0.0.1\", Check.server(new byte[1], false)); return true;", "return false;", 's.call("192.0.2.1", 80); return true;', "", {}, "inconclusive", "leave this machine: 192.0.2.1"),
    "a datagram that leaves this machine": ("NET-02", "s.send(new DatagramPacket", "s.send(new byte[] {127, 0, 0, 1}); return true;", "return false;", "s.send(new byte[] {(byte) 192, 0, 2, 1}); return true;", "", {}, "inconclusive", "leave this machine: 192.0.2.1"),
    "a proof that never runs the flagged line": ("NUM-01", "return x * 2", "return true;", "return false;", "return true;", "", {}, "inconclusive", "never ran"),
    "a proof that calls harmless input an attack": ("NUM-01", "return x * 2", "return s.wrong(2) == 4;", "return s.wrong(3) == 6;", "return true;", "", {}, "inconclusive", "harmless input"),
    "a proof that fails by itself": ("NUM-01", "return x * 2", "return s.wrong(2) == 4;", "return s.wrong(3) != 6;", 's.wrong(1); throw new IllegalStateException("mine");', "", {}, "inconclusive", "outside the flagged method"),
    "a proof that does not compile": ("NUM-01", "return x * 2", "return 1;", "return false;", "return true;", "", {}, "inconclusive", "does not compile"),
}


def files():
    return {"src/main/java/plant/Station.java": STATION}


EVERYWHERE = {"a missing value that is turned into a number", "two threads that wait for each other", "a length that takes all memory", "a connection that leaves this machine", "a datagram that leaves this machine"}      # tried with every Java version found
