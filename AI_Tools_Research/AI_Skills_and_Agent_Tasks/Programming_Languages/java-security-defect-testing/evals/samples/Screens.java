package plant.samples;

import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.io.IOException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import javax.servlet.http.HttpServletRequest;
import javax.swing.JButton;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JTextField;

class Screens extends JFrame implements ActionListener {
    private static final long serialVersionUID = 1;
    private final JLabel level = new JLabel();
    private final JButton reset = new JButton();
    private final JTextField password = new JTextField();                 // EXPECT JAVA-GUI-03

    void watch() {
        new Thread(() -> level.setText("90")).start();                    // EXPECT JAVA-GUI-01
    }

    @Override
    public void actionPerformed(ActionEvent e) {
        try {
            level.setText(new String(new URL("https://plant.example/level").openStream().readAllBytes(), StandardCharsets.UTF_8));      // EXPECT JAVA-GUI-02 JAVA-GUI-04 JAVA-RES-01 JAVA-RES-07
        } catch (IOException x) {                                         // EXPECT JAVA-GUI-05
            reset.hashCode();
        }
    }

    void name(HttpServletRequest request) {
        level.setText("<html>" + request.getParameter("name"));           // EXPECT JAVA-GUI-04
    }

    void role(Session s) {
        reset.setEnabled(s.isAdmin());                                    // EXPECT JAVA-ACC-10
        password.setText("");
    }

    interface Session {
        boolean isAdmin();
    }
}

class Quality {
    @SuppressWarnings("all")                                              // EXPECT JAVA-QLT-13
    int code(int a, int b, int c, int d) {                                // EXPECT JAVA-QLT-01
        int n = 0;
        if (a > 1 && b > 1 || c > 1) { n++; }
        if (a > 2 && b > 2 || c > 2) { n++; }
        if (a > 3 && b > 3 || c > 3) { n++; }
        if (a > 4 && b > 4 || c > 4) { n++; }
        if (a > 5 && b > 5 || c > 5) { n++; }
        if (a > 6 && b > 6 || c > 6) { n++; }
        if (a > 7 && b > 7 || c > 7) { n++; }
        if (a > 8 && b > 8 || c > 8) { n++; }
        if (a > 9 && b > 9 || d > 9) { n++; }
        return n;
    }

    private void nobody() {                                               // EXPECT JAVA-QLT-03
        Thread.yield();
    }

    int unread(int a) {
        int b = a + 1;                                                    // EXPECT JAVA-QLT-04
        return a;
    }

    boolean always(int[] v) {
        if (v.length >= 0) {                                              // EXPECT JAVA-QLT-05
            return true;
        }
        return v[0] == 1;
    }

    int assign(boolean open) {
        if (open = true) {                                                // EXPECT JAVA-QLT-06
            return 1;
        }
        return 0;
    }

    int indent(int a) {
        int n = 0;
        if (a > 1)
            n = 1;
            n = n + 2;                                                    // EXPECT JAVA-QLT-07
        return n;
    }

    int endless(int a) {
        int n = 0;
        while (a > 0) {                                                   // EXPECT JAVA-QLT-08
            n++;
        }
        return n;
    }

    int deep(int a) {
        return deep(a - 1);                                               // EXPECT JAVA-QLT-09
    }

    int same(int a) {
        if (a > 1) {
            return 1;
        } else if (a > 1) {                                               // EXPECT JAVA-QLT-10
            return 2;
        }
        return 0;
    }

    boolean both(List<String> a) {
        if (a != null & a.isEmpty()) {                                    // EXPECT JAVA-QLT-11 JAVA-NUL-05
            return true;
        }
        return false;
    }

    long rounds(HttpServletRequest request) {
        long s = 0;
        try {
            int n = Integer.parseInt(request.getParameter("n"));
            for (int i = 0; i < n; i++) {                                 // EXPECT JAVA-QLT-14
                s = s ^ i;
            }
        } catch (NumberFormatException e) {
            s = -1;
        }
        return s;
    }

    void rest(HttpServletRequest request) throws InterruptedException {
        try {
            Thread.sleep(Long.parseLong(request.getParameter("ms")));     // EXPECT JAVA-QLT-15
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("ms", e);
        }
    }
}

class Old extends java.applet.Applet {                                    // EXPECT JAVA-OLD-02
    int width(String s) {
        return new Integer(s);                                            // EXPECT JAVA-OLD-01
    }

    List names() {
        List all = new ArrayList();                                       // EXPECT JAVA-OLD-09
        return all;
    }
}
