import java.lang.management.ManagementFactory;
import java.lang.management.ThreadInfo;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.Map;

/** Runs one step of a proof in its own virtual machine and says how it ended. Works from Java 8 on. */
public final class ProofMain {
    private static volatile boolean done;

    private ProofMain() {
    }

    public static void main(String[] args) throws Exception {
        final int seconds = Integer.parseInt(args[2]);
        Thread.setDefaultUncaughtExceptionHandler(new Thread.UncaughtExceptionHandler() {
            @Override
            public void uncaughtException(Thread t, Throwable e) {
                say("PROOF: a thread was ended by " + e);
                frames(e.getStackTrace());
            }
        });
        Thread late = new Thread(new Runnable() {
            @Override
            public void run() {
                watch(seconds);
            }
        }, "proof-watch");
        late.setDaemon(true);
        late.start();
        Runtime.getRuntime().addShutdownHook(new Thread(new Runnable() {
            @Override
            public void run() {
                if (!done) {
                    say("PROOF: the code ended the whole program");
                }
            }
        }));
        Method m = Class.forName(args[0]).getDeclaredMethod(args[1]);
        m.setAccessible(true);
        try {
            Object r = m.invoke(null);
            done = true;
            say("PROOF: returned " + r);
        } catch (InvocationTargetException e) {
            done = true;
            Throwable t = e.getCause();
            say("PROOF: ended by " + t);
            for (int depth = 0; t != null && depth < 5; depth++) {
                frames(t.getStackTrace());
                t = t.getCause();
            }
        }
        System.out.flush();
        Runtime.getRuntime().halt(0);
    }

    static void watch(int seconds) {
        long begin = System.nanoTime();
        while (System.nanoTime() - begin < seconds * 1000000000L) {
            try {
                Thread.sleep(300);
            } catch (InterruptedException e) {
                return;
            }
            long[] ids = ManagementFactory.getThreadMXBean().findDeadlockedThreads();
            if (ids != null) {
                say("PROOF: threads wait for each other for ever");
                for (ThreadInfo i : ManagementFactory.getThreadMXBean().getThreadInfo(ids, 60)) {
                    if (i != null) {
                        frames(i.getStackTrace());
                    }
                }
                Runtime.getRuntime().halt(94);
            }
        }
        say("PROOF: no answer in time");
        for (Map.Entry<Thread, StackTraceElement[]> e : Thread.getAllStackTraces().entrySet()) {
            if (!"proof-watch".equals(e.getKey().getName())) {
                frames(e.getValue());
            }
        }
        Runtime.getRuntime().halt(93);
    }

    static void frames(StackTraceElement[] all) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < all.length && i < 400; i++) {
            if (all[i].getFileName() != null && all[i].getLineNumber() > 0) {
                b.append("PROOF-AT ").append(all[i].getClassName()).append(' ').append(all[i].getFileName()).append(' ').append(all[i].getLineNumber()).append('\n');
            }
        }
        System.err.print(b);
        System.err.flush();
    }

    static void say(String s) {
        System.err.println("\n" + (s.length() > 400 ? s.substring(0, 400) : s).replace('\n', ' '));
        System.err.flush();
    }
}
