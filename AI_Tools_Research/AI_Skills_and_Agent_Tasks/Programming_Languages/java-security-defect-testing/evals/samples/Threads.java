package plant.samples;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Timer;
import java.util.TimerTask;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

class Threads {
    private static Threads instance;
    private static final ThreadLocal<String> USER = new ThreadLocal<>();
    private final ExecutorService pool = Executors.newFixedThreadPool(2);          // EXPECT JAVA-CON-21
    private final Lock lock = new ReentrantLock();
    private final Object left = new Object();
    private final Object right = new Object();
    private final Deque<String> queue = new ArrayDeque<>();
    private Object gate = new Object();
    private volatile int count;
    private double level;

    Future<?> go(Runnable work) {
        return pool.submit(work);
    }

    void begin(Thread worker) {
        worker.run();                                                     // EXPECT JAVA-CON-01
    }

    static Threads get() {
        if (instance == null) {                                           // EXPECT JAVA-CON-02
            synchronized (Threads.class) {
                if (instance == null) {
                    instance = new Threads();
                }
            }
        }
        return instance;
    }

    void one() {
        count++;                                                          // EXPECT JAVA-CON-04
    }

    int counted() {
        return count;
    }

    void leftRight() {
        synchronized (left) {
            synchronized (right) {                                        // EXPECT JAVA-CON-05
                level = 1;
            }
        }
    }

    void rightLeft() {
        synchronized (right) {
            synchronized (left) {                                         // EXPECT JAVA-CON-05
                level = 2;
            }
        }
    }

    void locked(Runnable work) {
        lock.lock();                                                      // EXPECT JAVA-CON-06
        work.run();
        lock.unlock();
    }

    synchronized String take() throws InterruptedException {
        if (queue.isEmpty()) {
            wait();                                                       // EXPECT JAVA-CON-07
        }
        return queue.poll();
    }

    synchronized void put(String s) {
        queue.add(s);
        notify();                                                         // EXPECT JAVA-CON-08
    }

    void onText(Runnable work) {
        synchronized ("plant") {                                          // EXPECT JAVA-CON-09
            work.run();
        }
    }

    void onGate(Runnable work) {
        synchronized (gate) {                                             // EXPECT JAVA-CON-10
            work.run();
        }
        gate = new Object();
    }

    void slow() throws InterruptedException {
        synchronized (left) {
            Thread.sleep(500);                                            // EXPECT JAVA-CON-11
        }
    }

    void end(Thread worker) {
        worker.stop();                                                    // EXPECT JAVA-CON-12 JAVA-OLD-01
    }

    void free() {
        lock.unlock();                                                    // EXPECT JAVA-CON-14
    }

    void nested(ExecutorService own) {
        own.submit(() -> {
            Future<Integer> f = own.submit(() -> 1);
            return f.get();                                               // EXPECT JAVA-CON-15 JAVA-CON-17
        }).isDone();
    }

    void as(String user) {
        USER.set(user);                                                   // EXPECT JAVA-CON-16
    }

    String who() {
        return USER.get();
    }

    int result(Future<Integer> f) throws ExecutionException, InterruptedException {
        return f.get();                                                   // EXPECT JAVA-CON-17
    }

    void hope(Thread worker) throws InterruptedException {
        worker.start();
        Thread.sleep(1000);                                               // EXPECT JAVA-CON-18
    }

    void barrier() {
        synchronized (left) {                                             // EXPECT JAVA-CON-19
        }
    }

    void poll(ScheduledExecutorService timer, Runnable read) {
        timer.scheduleAtFixedRate(() -> read.run(), 0, 1, TimeUnit.SECONDS);        // EXPECT JAVA-CON-24
    }

    double level() {
        return level;                                                     // EXPECT JAVA-CON-03
    }
}

class Single {
    private static Single one;

    static Single get() {
        if (one == null) {                                                // EXPECT JAVA-CON-20
            one = new Single();
        }
        return one;
    }
}

class Pair {
    private int value;

    synchronized void setValue(int v) {
        value = v;
    }

    int getValue() {
        return value;                                                     // EXPECT JAVA-CON-23
    }
}

class Light {
    private final Object key = new Object();

    void begin() {
        Thread.ofVirtual().start(this::work);
    }

    private void work() {
        synchronized (key) {
            try {
                Thread.sleep(100);                                        // EXPECT JAVA-CON-11 JAVA-CON-22
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }
}

class Front extends HttpServlet {
    private static final long serialVersionUID = 1;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) {
        new Thread(() -> response.setStatus(200)).start();                // EXPECT JAVA-CON-25
    }
}

class Listener {
    void serve(java.net.ServerSocket server, Runnable work) throws java.io.IOException {
        while (!server.isClosed()) {
            server.accept();                                              // EXPECT JAVA-NET-02
            new Thread(work).start();                                     // EXPECT JAVA-CON-13
        }
    }
}
