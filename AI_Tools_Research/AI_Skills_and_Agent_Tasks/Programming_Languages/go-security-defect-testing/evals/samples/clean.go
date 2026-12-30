// The same tasks done in the right way. Nothing in this file may be reported.
package samples

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrUnknown = errors.New("unknown tag")
	tagForm    = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	page       = template.Must(template.New("page").Parse(`<h1>{{.}}</h1>`))
	web        = &http.Client{Timeout: 10 * time.Second}
)

type tag struct {
	Name  string
	Value float64
	next  *tag
}

type tags struct {
	mu   sync.RWMutex
	rows map[string]*tag
	hits atomic.Int64
}

func newTags() *tags { return &tags{rows: make(map[string]*tag)} }

func (t *tags) find(name string) (*tag, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	v, ok := t.rows[name]
	if !ok {
		return nil, fmt.Errorf("%q: %w", name, ErrUnknown)
	}
	t.hits.Add(1)
	return v, nil
}

func (t *tags) put(v tag) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.rows[v.Name] = &v
}

func (t *tags) names() []string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]string, 0, len(t.rows))
	for k := range t.rows {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (t *tags) show(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if !tagForm.MatchString(name) {
		http.Error(w, "name", http.StatusBadRequest)
		return
	}
	v, err := t.find(name)
	if errors.Is(err, ErrUnknown) {
		http.Error(w, "not there", http.StatusNotFound)
		return
	}
	if err != nil {
		slog.Error("find", "err", err)
		http.Error(w, "try again", http.StatusInternalServerError)
		return
	}
	if err := page.Execute(w, v.Name); err != nil {
		slog.Error("page", "err", err)
	}
}

func last(list *tag) *tag {
	for list != nil && list.next != nil {
		list = list.next
	}
	return list
}

func readFile(path string) (out []string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		out = append(out, s.Text())
	}
	return out, s.Err()
}

func writeSafely(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func readReport(dir, name string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, 1<<20))
}

func report(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if !filepath.IsLocal(name) {
		http.Error(w, "name", http.StatusBadRequest)
		return
	}
	b, err := os.ReadFile(filepath.Join("/srv/reports", name))
	if err != nil {
		http.Error(w, "not there", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if _, err := w.Write(b); err != nil {
		slog.Warn("report", "err", err)
	}
}

func fetch(ctx context.Context, base string, id int) ([]byte, error) {
	u, err := url.JoinPath(base, "tags", strconv.Itoa(id))
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := web.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tag %d: %s", id, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func stock(ctx context.Context, db *sql.DB, id, n int) (err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "UPDATE parts SET stock = stock - $1 WHERE id = $2 AND stock >= $1", n, id)
	if err != nil {
		return err
	}
	if k, err := res.RowsAffected(); err != nil || k != 1 {
		return errors.Join(err, fmt.Errorf("part %d: not enough", id))
	}
	return tx.Commit()
}

func partNames(ctx context.Context, db *sql.DB, area string) ([]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT name FROM parts WHERE area = $1", area)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func frame(c net.Conn) ([]byte, error) {
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, err
	}
	head := make([]byte, 6)
	if _, err := io.ReadFull(c, head); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(head[4:]))
	if n < 2 || n > 254 {
		return nil, fmt.Errorf("length %d", n)
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, err
	}
	return body, nil
}

func register(text string) (uint16, error) {
	n, err := strconv.ParseUint(text, 10, 16)
	if err != nil {
		return 0, err
	}
	return uint16(n), nil
}

func finite(text string) (float64, error) {
	limit, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(limit) || math.IsInf(limit, 0) {
		return 0, errors.New("not a number")
	}
	return limit, nil
}

func average(v []float64) (float64, bool) {
	if len(v) == 0 {
		return 0, false
	}
	sum := 0.0
	for _, x := range v {
		sum += x
	}
	return sum / float64(len(v)), true
}

func pair(text string) (string, string, error) {
	k, v, ok := strings.Cut(text, "=")
	if !ok {
		return "", "", fmt.Errorf("%q has no =", text)
	}
	return k, v, nil
}

func work(ctx context.Context, jobs []string, do func(context.Context, string) error) error {
	var wg sync.WaitGroup
	todo, failed := make(chan string), make(chan error, len(jobs))
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range todo {
				if err := do(ctx, j); err != nil {
					failed <- fmt.Errorf("%s: %w", j, err)
				}
			}
		}()
	}
	for _, j := range jobs {
		select {
		case todo <- j:
		case <-ctx.Done():
			close(todo)
			wg.Wait()
			return ctx.Err()
		}
	}
	close(todo)
	wg.Wait()
	close(failed)
	var all error
	for err := range failed {
		all = errors.Join(all, err)
	}
	return all
}

func every(ctx context.Context, d time.Duration, do func(context.Context) error) error {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if err := do(ctx); err != nil {
				return err
			}
		}
	}
}

func ping(ctx context.Context, host string) (string, error) {
	addr := net.ParseIP(host)
	if addr == nil {
		return "", errors.New("not an address")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var errs bytes.Buffer
	c := exec.CommandContext(ctx, "/bin/ping", "-c", "1", "--", addr.String())
	c.Stderr = &errs
	out, err := c.Output()
	if err != nil {
		return "", fmt.Errorf("ping: %w: %s", err, errs.String())
	}
	return string(out), nil
}

func sessionToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func sameToken(given, expected string) bool {
	return subtle.ConstantTimeCompare([]byte(given), []byte(expected)) == 1
}

func seal(key, data []byte) ([]byte, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return g.Seal(nonce, nonce, data, nil), nil
}

func secureTLS(roots *x509.CertPool, name string) *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: name}
}

func newServer(h http.Handler) *http.Server {
	return &http.Server{Addr: "127.0.0.1:8443", Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute}
}

func serve(ctx context.Context, s *http.Server) error {
	stopped := make(chan error, 1)
	go func() { stopped <- s.ListenAndServe() }()
	select {
	case err := <-stopped:
		return err
	case <-ctx.Done():
	}
	end, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return s.Shutdown(end)
}

func remember(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{Name: "session", Value: id, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func strict(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Tag  string   `json:"tag"`
		High *float64 `json:"high"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		http.Error(w, "format", http.StatusBadRequest)
		return
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		http.Error(w, "one value only", http.StatusBadRequest)
		return
	}
	if in.High == nil || *in.High < 0 || *in.High > 100 || !tagForm.MatchString(in.Tag) {
		http.Error(w, "values", http.StatusBadRequest)
		return
	}
	slog.Info("limit", "tag", in.Tag, "high", *in.High)
	w.WriteHeader(http.StatusNoContent)
}

func without(list []string, bad string) []string {
	return slices.DeleteFunc(slices.Clone(list), func(s string) bool { return s == bad })
}

type counters struct {
	mu   sync.Mutex
	last map[string]int
	sum  float64
}

func (c *counters) set(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.last[name]++
	c.addLocked(1)
}

func (c *counters) drop(name string) {
	c.mu.Lock()
	delete(c.last, name)
	c.addLocked(-1)
	c.mu.Unlock()
}

func (c *counters) addLocked(by float64) { c.sum += by }

func (c *counters) all() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.last)
}

func (c *counters) follow(work <-chan int) {
	for n := range work {
		c.mu.Lock()
		if n < 0 {
			c.mu.Unlock()
			break
		}
		c.sum = 0
		c.mu.Unlock()
	}
}

func at(list []byte, i int) (byte, error) {
	if i < 0 || i >= len(list) {
		return 0, errors.New("too short")
	}
	return list[i], nil
}

func frames(c *net.UDPConn, out chan<- []byte) error {
	buf := make([]byte, 2048)
	n, _, err := c.ReadFromUDP(buf)
	if err != nil || n < 2 {
		return err
	}
	out <- bytes.Clone(buf[2:n])
	return nil
}

type sums struct {
	sync.RWMutex
	sum int
}

var shared = &sums{}

func setShared(sum int) {
	shared.Lock()
	defer shared.Unlock()
	shared.sum = sum
}

func readShared() int {
	shared.RLock()
	defer shared.RUnlock()
	sum := shared.sum
	return sum
}

func newSums(sum int) *sums {
	s := &sums{sum: sum}
	return s
}

func newEmpty() sums { return sums{} }

func guardedJob(job func()) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("job: %v", r)
		}
	}()
	job()
}

func countFiles(folder string) (n int) {
	filepath.WalkDir(folder, func(string, fs.DirEntry, error) error {
		n++
		return nil
	})
	return n
}

// ParseHead reads the head. The caller must hand over at least 8 bytes.
func ParseHead(frame []byte) byte { return frame[7] }

func inTransaction(do func() error) error { return do() }

type account struct{ Name string }

func (a *account) load() error { return nil }

// The value is set by the function inside.
func owner(find func() (*account, error)) (string, error) {
	var a *account
	err := inTransaction(func() error {
		var err error
		a, err = find()
		return err
	})
	if err != nil {
		return "", err
	}
	return a.Name, nil
}

func (c *counters) restart(fresh bool) {
	c.mu.Lock()
	if fresh {
		c.mu.Unlock()
		c.zero()
		return
	}
	c.sum--
	c.mu.Unlock()
}

func (c *counters) zero() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sum = 0
}

func (c *counters) settle(fresh bool) {
	c.mu.Lock()
	if fresh {
		c.mu.Unlock()
	} else {
		c.sum++
		c.mu.Unlock()
	}
	c.zero()
}

func put16(v uint16, b *bytes.Buffer) error { return b.WriteByte(byte(v >> 8)) }

func head(v uint16) []byte {
	var b bytes.Buffer
	put16(v, &b)
	return b.Bytes()
}

func fail(w http.ResponseWriter, text string) {
	w.WriteHeader(http.StatusBadRequest)
	json.NewEncoder(w).Encode(map[string]string{"error": text})
}

func remove(r io.Reader, total uint64) (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	size := binary.BigEndian.Uint64(b[:])
	if size > total {
		size = total
	}
	total -= size
	return total, nil
}

func pattern(i int) float64 {
	steps := []float64{1, 2.5, 4}
	return steps[i%len(steps)]
}

func pairs(text string) map[string]string {
	out := map[string]string{}
	for _, m := range pairRe.FindAllStringSubmatch(text, -1) {
		out[m[1]] = m[2]
	}
	return out
}

var pairRe = regexp.MustCompile(`(\w+)=(\w+)`)

type job struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func newJob() *job {
	ctx, cancel := context.WithCancel(context.Background())
	return &job{ctx: ctx, cancel: cancel}
}

func (j *job) stop() { j.cancel(); <-j.ctx.Done() }

func shortest(f float32) float64 {
	d, err := strconv.ParseFloat(strconv.FormatFloat(float64(f), 'g', -1, 32), 64)
	if err != nil || float32(d) != f {
		return float64(f)
	}
	return d
}

func newest(find func(string) (*account, error), name string) string {
	a, err := find(name)
	if ok, err := inUse(name); !ok || err != nil {
		return ""
	}
	if err != nil {
		return ""
	}
	return a.Name
}

func inUse(name string) (bool, error) { return name != "", nil }

func stamp(at time.Time) []byte { return []byte{byte(at.Hour()), byte(at.Minute()), byte(at.Day())} }

func fraction(b []byte) (int64, error) {
	if len(b) < 4 {
		return 0, errors.New("too short")
	}
	return int64(binary.BigEndian.Uint32(b)) * 1000000000 >> 32, nil
}

func (c *counters) name(text string) error { log.Print(text); return nil }

func (c *counters) both(a, b string) {
	c.name(a)
	c.name(b)
}

var runner = func(name string) error { return exec.Command("/usr/bin/true", "--", name).Run() }

func scaled(b []byte) (int16, error) {
	if len(b) != 2 {
		return 0, errors.New("wrong length")
	}
	return int16(binary.LittleEndian.Uint16(b)), nil
}

func boundary() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
