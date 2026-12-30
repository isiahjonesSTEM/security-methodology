// Web servers and logins.
package samples

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	_ "net/http/pprof" // EXPECT GO-WEB-09
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"
)

func start(db *sql.DB) {
	http.HandleFunc("/remove", func(w http.ResponseWriter, r *http.Request) { removeTag(db, w, r) })
	http.HandleFunc("/restart", restart)
	http.HandleFunc("GET /purge", purge)
	http.ListenAndServe(":8080", nil) // EXPECT GO-WEB-01 GO-WEB-17 GO-WEB-18 GO-NET-04
}

func removeTag(db *sql.DB, w http.ResponseWriter, r *http.Request) {}

func restart(w http.ResponseWriter, r *http.Request) {
	if err := os.Remove("/run/plant.lock"); err != nil { // EXPECT GO-WEB-16 GO-ACC-01
		w.WriteHeader(http.StatusInternalServerError)
	}
}

func purge(w http.ResponseWriter, r *http.Request) {
	if user, _, ok := r.BasicAuth(); !ok || user == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if err := os.RemoveAll("/var/cache/plant"); err != nil { // EXPECT GO-WEB-05
		w.WriteHeader(http.StatusInternalServerError)
	}
}

func body(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(r.Body) // EXPECT GO-WEB-02
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("X-Size", fmt.Sprint(len(b)))
}

func back(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, r.FormValue("next"), http.StatusSeeOther) // EXPECT GO-WEB-03
}

func share(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin")) // EXPECT GO-WEB-04
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}

func remember(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: id}) // EXPECT GO-WEB-06
}

func onlyPost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed) // EXPECT GO-WEB-07
	}
	fmt.Println("did it")
}

func tooLate(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintln(w, "stored")
	w.WriteHeader(http.StatusCreated) // EXPECT GO-WEB-08
}

var web = &http.Client{Timeout: time.Second}

func fetch(r *http.Request) (int, error) {
	resp, err := web.Get(r.FormValue("url")) // EXPECT GO-WEB-10
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

func caller(r *http.Request) string {
	return r.Header.Get("X-Forwarded-For") // EXPECT GO-WEB-11
}

func detail(w http.ResponseWriter, r *http.Request) {
	if _, err := os.Stat("/srv/state"); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError) // EXPECT GO-WEB-12
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true }, // EXPECT GO-WEB-13
}

func engine() *gin.Engine {
	gin.SetMode(gin.DebugMode) // EXPECT GO-WEB-14
	return gin.New()
}

func later(c *gin.Context) {
	go func() { // EXPECT GO-WEB-15
		fmt.Println(c.FullPath())
	}()
	c.Status(http.StatusAccepted)
}

func checkPassword(given, stored string) bool {
	return given == stored
}

func checkToken(token string, expected string) bool {
	return token == expected // EXPECT GO-ACC-02
}

func isDefault(password string) bool {
	return password == "Plant2019!" // EXPECT GO-ACC-03
}

func claims(token string) (*jwt.Token, error) {
	return jwt.Parse(token, func(t *jwt.Token) (any, error) { return os.ReadFile("/etc/plant/jwt") }) // EXPECT GO-ACC-04
}

func issue(name string) *jwt.Token {
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"sub": name}) // EXPECT GO-ACC-05
}

func session() string {
	sessionID := fmt.Sprintf("%x", rand.Int63()) // EXPECT GO-ACC-06
	return sessionID
}

func role(r *http.Request) string {
	return r.Header.Get("X-User-Role") // EXPECT GO-ACC-07
}

func checkAccess(ctx context.Context, user string) error { return ctx.Err() }

func open(ctx context.Context, user string) string {
	if err := checkAccess(ctx, user); err != nil { // EXPECT GO-ACC-08
		log.Println("access:", err)
	}
	return "opened"
}

func adminOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/admin") && r.Header.Get("Authorization") == "" { // EXPECT GO-ACC-10
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func login(w http.ResponseWriter, r *http.Request) {
	if subtle.ConstantTimeCompare([]byte(r.FormValue("password")), []byte(os.Getenv("OPERATOR"))) != 1 {
		w.WriteHeader(http.StatusUnauthorized) // EXPECT GO-LOG-03
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func sshConfig() (*ssh.ServerConfig, *string) {
	var who string
	c := &ssh.ServerConfig{
		PublicKeyCallback: func(m ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			who = ssh.FingerprintSHA256(key) // EXPECT GO-ACC-11
			return nil, nil
		},
	}
	return c, &who
}
