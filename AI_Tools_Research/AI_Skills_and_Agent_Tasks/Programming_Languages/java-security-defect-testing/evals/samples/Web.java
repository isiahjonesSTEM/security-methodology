package plant.samples;

import io.jsonwebtoken.Jwts;
import java.io.IOException;
import java.net.InetAddress;
import java.net.URL;
import java.security.AccessController;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.persistence.Entity;
import javax.servlet.ServletException;
import javax.servlet.annotation.WebServlet;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import javax.validation.constraints.Max;
import javax.websocket.server.ServerEndpoint;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

@WebServlet("/page")
class Page extends HttpServlet {
    private static final long serialVersionUID = 1;
    private static final Logger LOG = LoggerFactory.getLogger(Page.class);
    private String last;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.getWriter().println("<b>" + request.getParameter("tank") + "</b>");       // EXPECT JAVA-WEB-01
        last = request.getParameter("tank");                              // EXPECT JAVA-WEB-16
        LOG.info("asked for {}", request.getParameter("tank"));           // EXPECT JAVA-INJ-03
        response.setHeader("X-Tank", request.getParameter("tank"));       // EXPECT JAVA-WEB-02
    }

    void go(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.sendRedirect(request.getParameter("next"));              // EXPECT JAVA-WEB-03
    }

    Object fetch(HttpServletRequest request) throws IOException {
        return new URL(request.getParameter("source")).getContent();      // EXPECT JAVA-WEB-04
    }

    void language(HttpServletResponse response) {
        Cookie c = new Cookie("lang", "en");                              // EXPECT JAVA-WEB-06
        c.setHttpOnly(true);
        response.addCookie(c);
    }

    void trust(HttpServletRequest request, HttpSession session) {
        session.setAttribute("unit", request.getParameter("unit"));       // EXPECT JAVA-WEB-09
    }

    void wrong(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.sendError(400, "unknown tank " + request.getParameter("tank"));             // EXPECT JAVA-WEB-10
    }

    void page(HttpServletRequest request, HttpServletResponse response) throws IOException, ServletException {
        request.getRequestDispatcher(request.getParameter("page")).forward(request, response);       // EXPECT JAVA-WEB-11
    }

    void only(HttpServletRequest request, HttpServletResponse response, Runnable work) throws IOException {
        if (request.getUserPrincipal() == null) {
            response.sendRedirect("/login");                              // EXPECT JAVA-WEB-12
        }
        work.run();
    }

    @Override
    protected void doPut(HttpServletRequest request, HttpServletResponse response) throws IOException {      // EXPECT JAVA-ACC-01
        InetAddress a = InetAddress.getByName(request.getParameter("device"));                               // EXPECT JAVA-WEB-13
        response.setStatus(a.isLoopbackAddress() ? 200 : 404);
    }

    String link(String token) {
        return "https://plant.example/reset?token=" + token;              // EXPECT JAVA-WEB-14
    }

    String shown() {
        return last;
    }

    void form(HttpServletResponse response) throws IOException {
        response.getWriter().println("<!-- db user plant, server 10.0.0.5 -->");             // EXPECT JAVA-LOG-05
        response.getWriter().println("Password: <input name='password' type='text'>");       // EXPECT JAVA-GUI-03
    }

    void failed(HttpServletResponse response, Runnable work) throws IOException {
        try {
            work.run();
        } catch (IllegalStateException e) {
            response.getWriter().println(e.getMessage());                 // EXPECT JAVA-LOG-01
        }
    }

    void about(HttpServletResponse response) throws IOException {
        response.getWriter().println(System.getProperty("java.version"));      // EXPECT JAVA-LOG-02
    }
}

class Rights {
    private static final Logger LOG = LoggerFactory.getLogger(Rights.class);
    private int tries;

    boolean service(String password) {
        return "Pl4nt-Service".equals(password);                          // EXPECT JAVA-ACC-02
    }

    void login(HttpServletRequest request, HttpSession session, Users users) {
        tries++;
        if (users.right(request.getParameter("name"), request.getParameter("password"), tries)) {
            session.setAttribute("user", users);                          // EXPECT JAVA-ACC-03
        }
        LOG.info("login");
    }

    void forever(HttpSession session) {
        session.setMaxInactiveInterval(-1);                               // EXPECT JAVA-ACC-04
    }

    boolean same(byte[] hmac, byte[] sent) {
        return Arrays.equals(hmac, sent);                                 // EXPECT JAVA-ACC-05
    }

    boolean local(HttpServletRequest request) {
        return request.getRemoteAddr().equals("10.0.0.5");                // EXPECT JAVA-ACC-06
    }

    boolean named(InetAddress peer) {
        return peer.getHostName().equals("ews.plant.example");            // EXPECT JAVA-NET-06
    }

    Object claims(String token) {
        return Jwts.parser().parse(token).getBody();                      // EXPECT JAVA-ACC-07
    }

    void all(HttpSecurity http) throws Exception {                        // EXPECT JAVA-EXC-03
        http.csrf().disable();                                            // EXPECT JAVA-WEB-05
        http.headers().disable();                                         // EXPECT JAVA-WEB-08
        http.authorizeRequests().antMatchers("/admin").hasRole("ADMIN");  // EXPECT JAVA-ACC-09
        http.authorizeRequests().antMatchers("/api/**").permitAll();      // EXPECT JAVA-FRM-04
    }

    void privileged() {
        AccessController.doPrivileged(new Reload());                      // EXPECT JAVA-ACC-11
    }

    PasswordEncoder encoder() {
        return NoOpPasswordEncoder.getInstance();                         // EXPECT JAVA-FRM-10
    }

    static class Reload implements java.security.PrivilegedAction<Void> {
        @Override
        public Void run() {
            return null;
        }
    }

    interface Users {
        boolean right(String name, String password, int tries);
    }
}

class Desk {
    void login(HttpServletRequest request, HttpServletResponse response, Rights.Users users) {      // EXPECT JAVA-ACC-08 JAVA-LOG-06
        response.setStatus(users.right(request.getParameter("name"), request.getParameter("password"), 0) ? 200 : 401);
        if (response.isCommitted()) {
            return;
        }
        response.setContentLength(0);
    }
}

@Entity
class Tank {
    String name;
    String passwordHash;
}

class Limits2 {
    @Max(100)
    public double high;
}

@CrossOrigin                                                              // EXPECT JAVA-WEB-07
@RestController
class Api {
    private Store store;

    @PostMapping("/tank/form")
    void form(@ModelAttribute Tank tank) {                                // EXPECT JAVA-FRM-02 JAVA-ACC-01
        store.keep(tank);
    }

    @PostMapping("/tank/limits")
    double limits(@RequestBody Limits2 limits) {                          // EXPECT JAVA-FRM-06 JAVA-ACC-01
        return limits.high;
    }

    @GetMapping("/tank")
    Tank tank() {                                                         // EXPECT JAVA-FRM-07
        return store.first();
    }

    @Transactional
    private void move() {                                                 // EXPECT JAVA-FRM-05
        store.keep(store.first());
    }

    void run() {
        move();
    }

    @Transactional
    public void load() throws IOException {                               // EXPECT JAVA-FRM-09
        store.read();
    }

    interface Store {
        void keep(Tank t);

        Tank first();

        void read() throws IOException;
    }
}

@ServerEndpoint("/live")                                                  // EXPECT JAVA-WEB-17
class Live {
    static byte[] hash(MessageDigest d, byte[] x) {
        return d.digest(x);
    }
}

class Other {
    Object person(javax.naming.directory.DirContext c, HttpServletRequest request) throws javax.naming.NamingException {
        return c.search("ou=people", "(uid=" + request.getParameter("name") + ")", null);      // EXPECT JAVA-INJ-01
    }

    void mail(javax.mail.internet.MimeMessage m, HttpServletRequest request) throws javax.mail.MessagingException {
        m.setSubject(request.getParameter("subject"));                    // EXPECT JAVA-INJ-02
    }

    Object database(HttpServletRequest request) throws java.sql.SQLException {
        return java.sql.DriverManager.getConnection("jdbc:postgresql://db/" + request.getParameter("db"));      // EXPECT JAVA-INJ-04
    }

    void ask(HttpServletRequest request, ChatModel chatModel) {
        chatModel.call("Summarize: " + request.getParameter("note"));     // EXPECT JAVA-INJ-05
    }

    interface ChatModel {
        String call(String prompt);
    }
}
