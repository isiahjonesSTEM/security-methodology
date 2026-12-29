package plant.samples;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.beans.XMLDecoder;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.io.Serializable;
import java.lang.instrument.Instrumentation;
import java.lang.management.ManagementFactory;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.rmi.Remote;
import java.rmi.RemoteException;
import java.rmi.registry.LocateRegistry;
import java.util.Date;
import javax.management.remote.JMXConnectorServer;
import javax.management.remote.JMXConnectorServerFactory;
import javax.management.remote.JMXServiceURL;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.script.ScriptEngine;
import javax.script.ScriptException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import javax.tools.ToolProvider;
import org.apache.commons.beanutils.BeanUtils;
import org.graalvm.polyglot.Context;
import org.springframework.expression.spel.standard.SpelExpressionParser;

class Loading {
    Object driver(HttpServletRequest request) throws ReflectiveOperationException {
        return Class.forName(request.getParameter("driver")).getDeclaredConstructor().newInstance();      // EXPECT JAVA-RFL-01
    }

    Object call(Object target, HttpServletRequest request) throws ReflectiveOperationException {
        Method m = target.getClass().getMethod(request.getParameter("action"));                           // EXPECT JAVA-RFL-02
        return m.invoke(target);
    }

    ClassLoader plugins() throws IOException {
        return new URLClassLoader(new URL[] {new URL("http://updates.plant.example/plugins.jar")});       // EXPECT JAVA-RFL-03 JAVA-TLS-05
    }

    void open(Field f) {
        f.setAccessible(true);                                            // EXPECT JAVA-RFL-04
    }

    int compile(HttpServletRequest request) {
        return ToolProvider.getSystemJavaCompiler().run(null, null, null, request.getParameter("file"));  // EXPECT JAVA-RFL-05
    }

    public static void premain(String args, Instrumentation inst) {       // EXPECT JAVA-RFL-06
        inst.getAllLoadedClasses();
    }

    void fill(Object user, HttpServletRequest request) throws ReflectiveOperationException {
        BeanUtils.populate(user, request.getParameterMap());              // EXPECT JAVA-RFL-07
    }
}

class Native {
    native int send(String frame);

    int forward(HttpServletRequest request) {
        return send(request.getParameter("frame"));                       // EXPECT JAVA-NAT-01
    }

    void driver() {
        System.loadLibrary("fieldbus");                                   // EXPECT JAVA-NAT-02
    }

    void poke(sun.misc.Unsafe unsafe, long address) {
        unsafe.putByte(address, (byte) 1);                                // EXPECT JAVA-NAT-03
    }

    java.lang.foreign.MemorySegment view(java.lang.foreign.MemorySegment s) {
        return s.reinterpret(4096);                                       // EXPECT JAVA-NAT-04
    }
}

class Stored implements Serializable {                                    // EXPECT JAVA-SER-06
    private String password;                                              // EXPECT JAVA-SER-04
    private java.net.Socket line;                                         // EXPECT JAVA-SER-07
    private Date since;

    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {       // EXPECT JAVA-SER-05
        in.defaultReadObject();
    }

    String state() {
        return password + line + since;
    }
}

class Reading {
    Object order(HttpServletRequest request) throws IOException, ClassNotFoundException {
        ObjectInputStream in = new ObjectInputStream(request.getInputStream());
        return in.readObject();                                           // EXPECT JAVA-SER-01
    }

    Object layout(HttpServletRequest request) throws IOException {
        return new XMLDecoder(request.getInputStream()).readObject();     // EXPECT JAVA-SER-02
    }

    ObjectMapper mapper() {
        ObjectMapper m = new ObjectMapper();
        m.enableDefaultTyping();                                          // EXPECT JAVA-SER-03
        return m;
    }

    void keep(HttpSession session) {
        session.setAttribute("reader", new Reading());                    // EXPECT JAVA-SER-07
    }

    ObjectInputFilter filter() {
        return ObjectInputFilter.Config.createFilter("!org.example.Gadget;*");      // EXPECT JAVA-SER-08
    }

    Object project(File f) throws IOException, ClassNotFoundException {
        try (ObjectInputStream in = new ObjectInputStream(new FileInputStream(f))) {      // EXPECT JAVA-SER-09
            return in.readObject();                                       // EXPECT JAVA-SER-01
        }
    }
}

interface Control extends Remote {
    void set(Object value) throws RemoteException;                        // EXPECT JAVA-RMI-05
}

class Remotes {
    void registry() throws RemoteException {
        LocateRegistry.createRegistry(1099);                              // EXPECT JAVA-RMI-01
    }

    JMXConnectorServer manage(JMXServiceURL url) throws IOException {
        return JMXConnectorServerFactory.newJMXConnectorServer(url, null, ManagementFactory.getPlatformMBeanServer());     // EXPECT JAVA-RMI-02
    }

    Object find(HttpServletRequest request) throws NamingException {
        return new InitialContext().lookup(request.getParameter("name"));           // EXPECT JAVA-RMI-03 JAVA-RES-01
    }

    void trust() {
        System.setProperty("com.sun.jndi.ldap.object.trustURLCodebase", "true");    // EXPECT JAVA-RMI-04
    }
}

class Expressions {
    Object script(ScriptEngine engine, HttpServletRequest request) throws ScriptException {
        return engine.eval(request.getParameter("formula"));              // EXPECT JAVA-EXP-01
    }

    Object spel(HttpServletRequest request) {
        return new SpelExpressionParser().parseExpression(request.getParameter("formula")).getValue();     // EXPECT JAVA-EXP-02
    }

    void template(org.apache.velocity.app.VelocityEngine engine, org.apache.velocity.VelocityContext c, java.io.Writer out, HttpServletRequest request) {
        engine.evaluate(c, out, "page", request.getParameter("template"));          // EXPECT JAVA-EXP-03
    }

    Context context() {
        return Context.newBuilder("js").allowAllAccess(true).build();     // EXPECT JAVA-EXP-04
    }
}
