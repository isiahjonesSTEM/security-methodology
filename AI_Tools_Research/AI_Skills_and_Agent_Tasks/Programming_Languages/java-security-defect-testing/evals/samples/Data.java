package plant.samples;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintWriter;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import javax.persistence.EntityManager;
import javax.persistence.Entity;
import javax.servlet.http.HttpServletRequest;
import javax.xml.crypto.dsig.dom.DOMValidateContext;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.transform.TransformerException;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.stream.StreamSource;
import javax.xml.xpath.XPathExpressionException;
import javax.xml.xpath.XPathFactory;
import org.apache.ibatis.annotations.Select;
import org.bson.Document;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

class Xml {
    DocumentBuilder parser() throws ParserConfigurationException {
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();  // EXPECT JAVA-XML-01
        return f.newDocumentBuilder();
    }

    void unlimited(DocumentBuilderFactory f) {
        f.setAttribute("jdk.xml.entityExpansionLimit", "0");              // EXPECT JAVA-XML-02
    }

    String order(HttpServletRequest request) {
        return "<order><tank>" + request.getParameter("tank") + "</tank></order>";      // EXPECT JAVA-XML-04
    }

    String user(HttpServletRequest request, org.w3c.dom.Document d) throws XPathExpressionException {
        return XPathFactory.newInstance().newXPath().evaluate("//user[@name='" + request.getParameter("name") + "']", d);      // EXPECT JAVA-XML-05
    }

    DOMValidateContext check(java.security.Key key, org.w3c.dom.Node signature) {
        return new DOMValidateContext(key, signature);                    // EXPECT JAVA-XML-06
    }
}

class Style {
    void report(HttpServletRequest request) throws IOException, TransformerException {
        TransformerFactory f = TransformerFactory.newInstance();          // EXPECT JAVA-XML-01
        f.newTransformer(new StreamSource(request.getInputStream()));     // EXPECT JAVA-XML-03
    }
}

class Messages {
    private final ObjectMapper mapper = new ObjectMapper();

    JsonNode body(HttpServletRequest request) throws IOException {
        return mapper.readTree(request.getInputStream());                 // EXPECT JAVA-PAR-01
    }

    void onMessage(JsonNode node, Tank tank) {
        double level = node.get("level").asDouble();                      // EXPECT JAVA-PAR-02
        tank.level = level;
    }

    void csv(HttpServletRequest request, PrintWriter csv) {
        csv.println(request.getParameter("comment") + ";1");              // EXPECT JAVA-PAR-04
    }

    static class Tank {
        double level;
    }
}

@Entity
class Account {
    String name;
    String role;
}

@RestController
class Accounts {
    private EntityManager store;

    @PostMapping("/accounts")
    void add(@RequestBody Account account) {                              // EXPECT JAVA-PAR-03 JAVA-ACC-01
        store.persist(account);
    }
}

interface TankMapper {
    @Select("select level from tank order by ${column}")                  // EXPECT JAVA-SQL-03
    double level(String column);
}

class Sql {
    boolean user(Statement s, HttpServletRequest request) throws SQLException {
        try (ResultSet r = s.executeQuery("select 1 from users where name = '" + request.getParameter("name") + "'")) {       // EXPECT JAVA-SQL-01
            return r.next();
        }
    }

    Object owner(EntityManager m, HttpServletRequest request) {
        return m.createQuery("select u from User u where u.name = '" + request.getParameter("name") + "'").getSingleResult();      // EXPECT JAVA-SQL-02
    }

    PreparedStatement prepared(Connection c, HttpServletRequest request) throws SQLException {
        return c.prepareStatement("select * from tank where name = '" + request.getParameter("name") + "'");      // EXPECT JAVA-SQL-04
    }

    int invoice(PreparedStatement s, HttpServletRequest request) throws SQLException {
        String sql = "select total from invoice where id = ?";
        s.setString(1, request.getParameter("id"));                       // EXPECT JAVA-SQL-05
        return sql.length();
    }

    Object find(com.mongodb.client.MongoCollection<Document> users, HttpServletRequest request) {
        return users.find(Document.parse("{name: '" + request.getParameter("name") + "'}"));      // EXPECT JAVA-SQL-06
    }

    void transfer(PreparedStatement from, PreparedStatement to) throws SQLException {
        from.executeUpdate();
        to.executeUpdate();                                               // EXPECT JAVA-SQL-07
    }

    double level(Connection c) throws SQLException {
        Statement s = c.createStatement();                                // EXPECT JAVA-SQL-08
        ResultSet r = s.executeQuery("select level from tank where id = 1");      // EXPECT JAVA-SQL-08
        r.next();
        return r.getDouble(1);
    }

    void all(Statement s) throws SQLException {
        try (ResultSet r = s.executeQuery("select * from history")) {     // EXPECT JAVA-SQL-09
            r.next();
        }
    }

    static InputStream none() {
        return InputStream.nullInputStream();
    }
}
