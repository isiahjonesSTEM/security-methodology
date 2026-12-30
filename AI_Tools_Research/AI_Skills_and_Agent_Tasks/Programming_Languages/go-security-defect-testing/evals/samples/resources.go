// Files, answers, rows and memory that nobody gives back.
package samples

import (
	"context"
	"database/sql"
	"io"
	"log"
	"net/http"
	"os"
	"plugin"
	"reflect"
	"runtime"
	"time"
	"unsafe"

	"github.com/dop251/goja"
)

var web = &http.Client{Timeout: 5 * time.Second}

func status(url string) (int, error) {
	resp, err := web.Get(url) // EXPECT GO-RES-01
	if err != nil {
		return 0, err
	}
	return resp.StatusCode, nil
}

func size(path string) (int64, error) {
	f, err := os.Open(path) // EXPECT GO-RES-02
	if err != nil {
		return 0, err
	}
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

func anyRow(ctx context.Context, db *sql.DB) (bool, error) {
	rows, err := db.QueryContext(ctx, "SELECT 1 FROM alarms") // EXPECT GO-RES-03
	if err != nil {
		return false, err
	}
	return rows.Next(), rows.Err()
}

func move(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE a SET n = n - 1 WHERE id = 1"); err != nil {
		return err // EXPECT GO-RES-04
	}
	return tx.Commit()
}

func firstDefer(url string) (string, error) {
	resp, err := web.Get(url)
	defer resp.Body.Close() // EXPECT GO-RES-05
	if err != nil {
		return "", err
	}
	return resp.Status, nil
}

func scratch() error {
	f, err := os.CreateTemp("", "scan") // EXPECT GO-RES-06
	if err != nil {
		return err
	}
	return f.Close()
}

func proxy(w http.ResponseWriter, r *http.Request) {
	c := &http.Client{Timeout: time.Second, Transport: &http.Transport{MaxIdleConns: 1}} // EXPECT GO-RES-07
	resp, err := c.Get("https://plant.example/state")
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.WriteHeader(resp.StatusCode)
}

type header struct{ first []byte }

func keep(path string) (header, error) {
	var h header
	b, err := os.ReadFile(path)
	if err != nil {
		return h, err
	}
	h.first = b[:16] // EXPECT GO-RES-08
	return h, nil
}

type valve struct{ open bool }

func newValve() *valve {
	v := &valve{open: true}
	runtime.SetFinalizer(v, func(v *valve) { v.open = false }) // EXPECT GO-RES-09
	return v
}

func back(v *int) *int {
	p := uintptr(unsafe.Pointer(v))
	return (*int)(unsafe.Pointer(p)) // EXPECT GO-UNS-01
}

func view(p *byte, n int) []byte {
	return unsafe.Slice(p, n) // EXPECT GO-UNS-02
}

func asNumber(b []byte) uint32 {
	return *(*uint32)(unsafe.Pointer(&b[0])) // EXPECT GO-UNS-03
}

func asText(b []byte) string {
	return *(*string)(unsafe.Pointer(&b)) // EXPECT GO-UNS-04
}

//go:linkname nanotime runtime.nanotime // EXPECT GO-UNS-05
func nanotime() int64

func addFast(a, b int64) int64 // EXPECT GO-UNS-06

func byName(r *http.Request, v any) reflect.Value {
	return reflect.ValueOf(v).MethodByName(r.FormValue("method")) // EXPECT GO-RFL-01
}

func extension(name string) (*plugin.Plugin, error) {
	return plugin.Open(os.Getenv("PLUGINS") + "/" + name + ".so") // EXPECT GO-RFL-02
}

func script(r *http.Request) (string, error) {
	v, err := goja.New().RunString(r.FormValue("code")) // EXPECT GO-RFL-03
	if err != nil {
		return "", err
	}
	return v.String(), nil
}

func toFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, err
	}
	log.SetOutput(f) // EXPECT GO-LOG-02
	return f, nil
}

var _ io.Reader
