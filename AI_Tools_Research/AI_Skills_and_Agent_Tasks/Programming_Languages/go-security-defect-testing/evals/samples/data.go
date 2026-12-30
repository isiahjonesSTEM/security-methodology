// Databases, pages and other places where outside text becomes a command.
package samples

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"log"
	"net/http"
	"net/smtp"
	"strings"
	"text/template"

	"github.com/go-ldap/ldap/v3"
	_ "github.com/lib/pq"
	"go.mongodb.org/mongo-driver/bson"
	"gorm.io/gorm"
)

func alarms(db *sql.DB, r *http.Request) (*sql.Rows, error) {
	return db.QueryContext(r.Context(), "SELECT * FROM alarms WHERE area = '"+r.FormValue("area")+"'") // EXPECT GO-SQL-01
}

func sorted(db *sql.DB, r *http.Request) (*sql.Rows, error) {
	return db.QueryContext(r.Context(), "SELECT * FROM alarms ORDER BY "+r.FormValue("by")) // EXPECT GO-SQL-02
}

type Tag struct{ Name string }

func tags(db *gorm.DB, r *http.Request) []Tag {
	var out []Tag
	db.Where(r.FormValue("filter")).Find(&out) // EXPECT GO-SQL-03
	return out
}

func mark(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "UPDATE alarms SET seen = 1 WHERE id = 1") // EXPECT GO-SQL-04
	if err != nil {
		return err
	}
	return rows.Close()
}

func owner(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	var name string
	err := db.QueryRowContext(r.Context(), "SELECT owner FROM tags WHERE id = $1", r.FormValue("id")).Scan(&name) // EXPECT GO-SQL-05
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func perCall(w http.ResponseWriter, r *http.Request) {
	db, err := sql.Open("postgres", "host=db.plant.example sslmode=disable") // EXPECT GO-SQL-06 GO-SQL-08
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer db.Close()
}

func highest(ctx context.Context, db *sql.DB) (float64, error) {
	var v float64
	err := db.QueryRowContext(ctx, "SELECT max(value) FROM samples").Scan(&v) // EXPECT GO-SQL-07
	return v, err
}

func clear(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, "DELETE FROM samples") // EXPECT GO-SQL-09
	return err
}

func deaf(ctx context.Context, db *sql.DB) error {
	_, err := db.Exec("DELETE FROM samples WHERE id = 1") // EXPECT GO-SQL-10
	return errors.Join(err, ctx.Err())
}

func draw(ctx context.Context, db *sql.DB, n int) error {
	var stock int
	if err := db.QueryRowContext(ctx, "SELECT stock FROM parts WHERE id = 1").Scan(&stock); err != nil {
		return err
	}
	_, err := db.ExecContext(ctx, "UPDATE parts SET stock = $1 WHERE id = 1", stock-n) // EXPECT GO-SQL-11
	return err
}

func greet(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "<h1>Hello %s</h1>", r.FormValue("name")) // EXPECT GO-INJ-01
}

func trusted(r *http.Request) htmltemplate.HTML {
	return htmltemplate.HTML(r.FormValue("note")) // EXPECT GO-INJ-02
}

func ownTemplate(r *http.Request) (*template.Template, error) {
	return template.New("mail").Parse("Dear " + r.FormValue("name")) // EXPECT GO-INJ-03
}

func person(r *http.Request) *ldap.SearchRequest {
	return ldap.NewSearchRequest("dc=plant", 2, 0, 1, 5, false, "(uid="+r.FormValue("user")+")", nil, nil) // EXPECT GO-INJ-04
}

type query struct {
	Name any `json:"name"`
}

func document(q any, r *http.Request) bson.M {
	var in struct{ Name any }
	in.Name = r.URL.Query()["name"]
	return bson.M{"name": in.Name} // EXPECT GO-INJ-05
}

func note(w http.ResponseWriter, r *http.Request) {
	log.Printf("login of %s", r.FormValue("user")) // EXPECT GO-INJ-06
	w.WriteHeader(http.StatusNoContent)
}

func mail(r *http.Request) error {
	body := "Subject: " + r.FormValue("subject") + "\r\n\r\nAn alarm came."
	return smtp.SendMail("mail.plant.example:587", nil, "plc@plant.example", []string{"shift@plant.example"}, []byte(body)) // EXPECT GO-INJ-07
}

func address(r *http.Request) string {
	return fmt.Sprintf("https://api.plant.example/tags/%s?full=1", r.FormValue("tag")) // EXPECT GO-INJ-08
}

var _ = strings.TrimSpace
