package proof;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.lang.management.ManagementFactory;
import java.lang.management.OperatingSystemMXBean;
import java.lang.reflect.AccessibleObject;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.CountDownLatch;

/** Helpers for proofs. Everything stays on this machine and in the folder of the step. */
public final class Check {
    private Check() {
    }

    /** Runs all jobs at the same moment, many times, to show a race. Returns the first failure, or null. */
    public static Throwable race(int rounds, final Runnable... jobs) throws InterruptedException {
        final Throwable[] first = new Throwable[1];
        for (int n = 0; n < rounds && first[0] == null; n++) {
            final CountDownLatch go = new CountDownLatch(1);
            Thread[] all = new Thread[jobs.length];
            for (int i = 0; i < jobs.length; i++) {
                final Runnable job = jobs[i];
                all[i] = new Thread(new Runnable() {
                    @Override
                    public void run() {
                        try {
                            go.await();
                            job.run();
                        } catch (Throwable t) {
                            synchronized (first) {
                                if (first[0] == null) {
                                    first[0] = t;
                                }
                            }
                        }
                    }
                });
                all[i].start();
            }
            go.countDown();
            for (Thread t : all) {
                t.join();
            }
        }
        return first[0];
    }

    /** Files and connections this process holds open, or -1 where the system does not tell. */
    public static long openFiles() {
        String[] fds = new File("/proc/self/fd").list();
        if (fds != null) {
            return fds.length;
        }
        OperatingSystemMXBean os = ManagementFactory.getOperatingSystemMXBean();
        try {
            Method m = Class.forName("com.sun.management.UnixOperatingSystemMXBean").getMethod("getOpenFileDescriptorCount");
            return ((Long) m.invoke(os)).longValue();
        } catch (ReflectiveOperationException e) {
            return -1;
        }
    }

    /** Bytes of memory still held after a cleanup. */
    public static long heldMemory() throws InterruptedException {
        for (int i = 0; i < 4; i++) {
            System.gc();
            Thread.sleep(30);
        }
        return Runtime.getRuntime().totalMemory() - Runtime.getRuntime().freeMemory();
    }

    /** Milliseconds a job takes. */
    public static long millis(Runnable job) {
        long begin = System.nanoTime();
        job.run();
        return (System.nanoTime() - begin) / 1000000L;
    }

    /** A server on this machine that sends one answer to each connection. Returns the port. silent = accepts and never answers. */
    public static int server(final byte[] answer, final boolean silent) throws IOException {
        final ServerSocket s = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        Thread t = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    while (true) {
                        Socket c = s.accept();
                        if (!silent) {
                            c.getOutputStream().write(answer);
                            c.getOutputStream().flush();
                            c.shutdownOutput();
                        }
                    }
                } catch (IOException e) {
                    System.err.println("the test server stopped: " + e);
                }
            }
        }, "proof-server");
        t.setDaemon(true);
        t.start();
        return s.getLocalPort();
    }

    /** Reads or writes a private field. The object can be a class for a static field. */
    public static Object get(Object of, String field) throws ReflectiveOperationException {
        return field(of, field).get(of instanceof Class ? null : of);
    }

    public static void set(Object of, String field, Object value) throws ReflectiveOperationException {
        field(of, field).set(of instanceof Class ? null : of, value);
    }

    private static Field field(Object of, String name) throws NoSuchFieldException {
        for (Class<?> c = of instanceof Class ? (Class<?>) of : of.getClass(); c != null; c = c.getSuperclass()) {
            for (Field f : c.getDeclaredFields()) {
                if (f.getName().equals(name)) {
                    f.setAccessible(true);
                    return f;
                }
            }
        }
        throw new NoSuchFieldException(name);
    }

    /** Calls a private method, or a constructor with the name "new". Exceptions of the code pass through as they are. */
    public static Object call(Object of, String name, Object... args) throws Exception {
        for (Class<?> c = of instanceof Class ? (Class<?>) of : of.getClass(); c != null; c = c.getSuperclass()) {
            for (AccessibleObject m : "new".equals(name) ? (AccessibleObject[]) c.getDeclaredConstructors() : c.getDeclaredMethods()) {
                Class<?>[] want = m instanceof Method ? ((Method) m).getParameterTypes() : ((Constructor<?>) m).getParameterTypes();
                if (m instanceof Method && !((Method) m).getName().equals(name) || !fits(want, args)) {
                    continue;
                }
                m.setAccessible(true);
                try {
                    return m instanceof Constructor ? ((Constructor<?>) m).newInstance(args) : ((Method) m).invoke(Modifier.isStatic(((Method) m).getModifiers()) ? null : of, args);
                } catch (InvocationTargetException e) {
                    if (e.getCause() instanceof Exception) {
                        throw (Exception) e.getCause();
                    }
                    throw (Error) e.getCause();
                }
            }
        }
        throw new NoSuchMethodException(name);
    }

    private static boolean fits(Class<?>[] want, Object[] args) {
        if (want.length != args.length) {
            return false;
        }
        for (int i = 0; i < want.length; i++) {
            Class<?> w = want[i];
            Object a = args[i];
            if (a == null ? w.isPrimitive() : w.isPrimitive() ? !java.lang.reflect.Array.get(java.lang.reflect.Array.newInstance(w, 1), 0).getClass().isInstance(a) : !w.isInstance(a)) {
                return false;
            }
        }
        return true;
    }

    /** Everything a stream gives, up to a limit. */
    public static byte[] read(InputStream in, int limit) throws IOException {
        byte[] all = new byte[limit];
        int n = 0;
        int k;
        while (n < limit && (k = in.read(all, n, limit - n)) > 0) {
            n += k;
        }
        return java.util.Arrays.copyOf(all, n);
    }
}
