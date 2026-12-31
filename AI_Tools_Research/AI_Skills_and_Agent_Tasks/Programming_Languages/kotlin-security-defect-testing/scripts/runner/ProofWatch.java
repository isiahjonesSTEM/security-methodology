import com.sun.jdi.AbsentInformationException;
import com.sun.jdi.Bootstrap;
import com.sun.jdi.IncompatibleThreadStateException;
import com.sun.jdi.InvocationException;
import com.sun.jdi.Location;
import com.sun.jdi.Method;
import com.sun.jdi.ObjectReference;
import com.sun.jdi.PrimitiveValue;
import com.sun.jdi.ReferenceType;
import com.sun.jdi.StringReference;
import com.sun.jdi.ThreadReference;
import com.sun.jdi.VMDisconnectedException;
import com.sun.jdi.Value;
import com.sun.jdi.VirtualMachine;
import com.sun.jdi.connect.Connector;
import com.sun.jdi.connect.ListeningConnector;
import com.sun.jdi.event.BreakpointEvent;
import com.sun.jdi.event.ClassPrepareEvent;
import com.sun.jdi.event.Event;
import com.sun.jdi.event.EventSet;
import com.sun.jdi.event.VMDisconnectEvent;
import com.sun.jdi.request.BreakpointRequest;
import com.sun.jdi.request.ClassPrepareRequest;
import com.sun.jdi.request.EventRequest;
import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Starts the virtual machine with the proof and watches it from outside, so the code under test is not changed.
 * Notes which lines of one file ran, and which line called a piece of inline code (the compiler gives that code line numbers behind the end of the file), and ends the run when a connection, datagram or name lookup would leave this machine.
 * Arguments: source file name, start of the class names, folder for the output, allowed host names, then the java command.
 */
public final class ProofWatch {
    private static final String[] GUARDED = {"sun.nio.ch.Net", "java.net.AbstractPlainSocketImpl", "java.net.AbstractPlainDatagramSocketImpl", "java.net.DatagramSocket", "java.net.MulticastSocket", "sun.nio.ch.DatagramChannelImpl", "java.net.InetAddress"};
    private static final Set<String> STOPS = new HashSet<>(Arrays.asList("connect", "connect0", "connectToAddress", "send", "getAddressesFromNameService"));

    private ProofWatch() {
    }

    public static void main(String[] args) throws Exception {
        String source = args[0];
        String prefix = args[1];
        File out = new File(args[2]);
        Set<String> names = new HashSet<>(Arrays.asList(args[3].split(",")));
        ListeningConnector door = null;
        for (ListeningConnector c : Bootstrap.virtualMachineManager().listeningConnectors()) {
            if (c.name().equals("com.sun.jdi.SocketListen")) {
                door = c;
            }
        }
        Map<String, Connector.Argument> how = door.defaultArguments();
        how.get("localAddress").setValue("127.0.0.1");
        how.get("port").setValue("0");
        how.get("timeout").setValue("30000");
        String at = door.startListening(how);
        List<String> command = new ArrayList<>(Arrays.asList(args).subList(4, args.length));
        command.add(1, "-agentlib:jdwp=transport=dt_socket,server=n,suspend=y,address=127.0.0.1:" + at.substring(at.lastIndexOf(':') + 1));
        Process p = new ProcessBuilder(command).redirectOutput(new File(out, "stdout.txt")).redirectError(new File(out, "stderr.txt")).start();
        Set<Integer> ran = new TreeSet<>();
        String left = null;
        try {
            VirtualMachine vm = door.accept(how);
            left = follow(vm, source, prefix, names, ran, p);
        } catch (com.sun.jdi.connect.TransportTimeoutException e) {
            System.out.println("NOT STARTED");
        } finally {
            door.stopListening(how);
        }
        if (left != null) {
            p.destroyForcibly();
            System.out.println("LEFT " + left);
        }
        System.out.println("EXIT " + p.waitFor());
        StringBuilder b = new StringBuilder("RAN");
        for (int n : ran) {
            b.append(' ').append(n);
        }
        System.out.println(b);
    }

    private static String follow(VirtualMachine vm, String source, String prefix, Set<String> names, Set<Integer> ran, Process p) throws InterruptedException {
        ClassPrepareRequest mine = vm.eventRequestManager().createClassPrepareRequest();
        mine.addSourceNameFilter(source);
        mine.setSuspendPolicy(EventRequest.SUSPEND_ALL);
        mine.enable();
        for (String g : GUARDED) {
            ClassPrepareRequest r = vm.eventRequestManager().createClassPrepareRequest();
            r.addClassFilter(g);
            r.setSuspendPolicy(EventRequest.SUSPEND_ALL);
            r.enable();
            for (ReferenceType t : vm.classesByName(g)) {
                guard(vm, t);
            }
        }
        while (true) {
            EventSet set;
            try {
                set = vm.eventQueue().remove();
                for (Event e : set) {
                    if (e instanceof ClassPrepareEvent) {
                        ReferenceType t = ((ClassPrepareEvent) e).referenceType();
                        if (Arrays.asList(GUARDED).contains(t.name())) {
                            guard(vm, t);
                        } else {
                            mark(vm, t, source, prefix);
                        }
                    } else if (e instanceof BreakpointEvent) {
                        BreakpointEvent b = (BreakpointEvent) e;
                        if (b.request().getProperty("guard") != null) {
                            String away = away(b.thread(), names);
                            if (away != null) {
                                return away;
                            }
                        } else {
                            ran.add(b.location().lineNumber());
                        }
                    } else if (e instanceof VMDisconnectEvent) {
                        return null;
                    }
                }
                set.resume();
            } catch (VMDisconnectedException e) {
                return null;
            }
        }
    }

    private static void mark(VirtualMachine vm, ReferenceType t, String source, String prefix) {
        try {
            if (t.name().startsWith(prefix)) {
                calls(t);
            }
            for (Location l : t.allLineLocations()) {
                String path = l.sourcePath().replace(File.separatorChar, '.').replace('/', '.');
                if (!source.equals(l.sourceName()) || !t.name().startsWith(prefix) && !path.startsWith(prefix)) {
                    continue;                       // code of another file that was put in here
                }
                BreakpointRequest r = vm.eventRequestManager().createBreakpointRequest(l);
                r.setSuspendPolicy(EventRequest.SUSPEND_NONE);
                r.addCountFilter(1);
                r.enable();
            }
        } catch (AbsentInformationException e) {
            System.out.println("NO LINES " + t.name());
        }
    }

    /** For each line number that inline code got, the line in the file that asked for it. Compilers before 1.5 wrote this list in a way of their own. */
    private static void calls(ReferenceType t) {
        String all;
        try {
            all = t.sourceDebugExtension();
        } catch (AbsentInformationException | UnsupportedOperationException e) {
            return;                                 // no inline code in this class
        }
        int at = all.indexOf("*S KotlinDebug");
        if (at < 0) {
            return;
        }
        boolean old = all.lastIndexOf("*E", at) >= 0;
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?m)^(\\d+)(?:#\\d+)?(?:,(\\d+))?:(\\d+)(?:,(\\d+))?$").matcher(all.substring(at));
        while (m.find()) {
            int line = Integer.parseInt(m.group(1));
            int times = m.group(2) == null ? 1 : Integer.parseInt(m.group(2));
            int raw = Integer.parseInt(m.group(3));
            int wide = m.group(4) == null ? 1 : Integer.parseInt(m.group(4));
            for (int k = 0; k < times; k++) {
                for (int w = 0; w < wide; w++) {
                    System.out.println("MAP " + t.name() + " " + (raw + k * wide + w) + " " + (old ? line : line + k));
                }
            }
        }
    }

    private static void guard(VirtualMachine vm, ReferenceType t) {
        for (Method m : t.methods()) {
            if (STOPS.contains(m.name()) && !m.isNative() && !m.isAbstract() && m.location() != null) {
                BreakpointRequest r = vm.eventRequestManager().createBreakpointRequest(m.location());
                r.setSuspendPolicy(EventRequest.SUSPEND_EVENT_THREAD);
                r.putProperty("guard", "yes");
                r.enable();
            }
        }
    }

    /** The address, when it is not on this machine. */
    private static String away(ThreadReference thread, Set<String> names) {
        List<Value> all;
        try {
            all = thread.frame(0).getArgumentValues();
        } catch (IncompatibleThreadStateException | RuntimeException e) {
            return "an address that could not be read: " + e;
        }
        for (Value v : new ArrayList<>(all)) {
            if (v instanceof StringReference) {
                String host = ((StringReference) v).value();
                if (!names.contains("*") && !names.contains(host.toLowerCase(java.util.Locale.ROOT))) {
                    return "name lookup of " + host;
                }
            } else if (v instanceof ObjectReference) {
                String type = ((ObjectReference) v).referenceType().name();
                if (type.equals("java.net.InetSocketAddress") || type.equals("java.net.DatagramPacket")) {
                    v = ask(thread, (ObjectReference) v, "getAddress");
                    type = v == null ? "" : ((ObjectReference) v).referenceType().name();
                }
                if (type.startsWith("java.net.Inet") && type.endsWith("Address")) {
                    ObjectReference a = (ObjectReference) v;
                    if (!yes(ask(thread, a, "isLoopbackAddress")) && !yes(ask(thread, a, "isAnyLocalAddress"))) {
                        Value text = ask(thread, a, "getHostAddress");
                        return text == null ? "an address" : ((StringReference) text).value();
                    }
                }
            }
        }
        return null;
    }

    private static boolean yes(Value v) {
        return v instanceof PrimitiveValue && ((PrimitiveValue) v).booleanValue();
    }

    private static Value ask(ThreadReference thread, ObjectReference o, String method) {
        for (Method m : o.referenceType().methodsByName(method)) {
            if (m.argumentTypeNames().isEmpty()) {
                try {
                    return o.invokeMethod(thread, m, Collections.<Value>emptyList(), ObjectReference.INVOKE_SINGLE_THREADED);
                } catch (InvocationException | com.sun.jdi.InvalidTypeException | com.sun.jdi.ClassNotLoadedException | IncompatibleThreadStateException e) {
                    return null;
                }
            }
        }
        return null;
    }
}
