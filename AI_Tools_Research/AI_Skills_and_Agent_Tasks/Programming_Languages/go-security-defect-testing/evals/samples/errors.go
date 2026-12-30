// Errors that get lost, and panics that end the program.
package samples

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
)

var ErrBusy = errors.New("busy")

type StoreError struct{ Code int }

func (e *StoreError) Error() string { return "store " + strconv.Itoa(e.Code) }

func saveState(path string) error { return os.Rename(path+".new", path) }

func thrownAway(path string) {
	saveState(path) // EXPECT GO-ERR-01
}

func blank(text string) int {
	n, _ := strconv.Atoi(text) // EXPECT GO-ERR-02
	return n
}

func overwritten(a, b string) error {
	err := saveState(a) // EXPECT GO-ERR-03
	err = saveState(b)
	return err
}

func hidden(a, b string) error {
	err := saveState(a)
	if a != b {
		_, err := os.Stat(b) // EXPECT GO-ERR-04
		if err != nil {
			log.Println("no copy:", err)
		}
	}
	return err
}

func load(path string) (*StoreError, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return &StoreError{Code: len(b)}, nil
}

func usedTooEarly(path string) (int, error) {
	e, err := load(path)
	code := e.Code // EXPECT GO-ERR-05
	if err != nil {
		return 0, err
	}
	return code, nil
}

func wrongOne(a, b string) error {
	err := saveState(a)
	if err != nil {
		return err
	}
	second := saveState(b)
	if err != nil { // EXPECT GO-ERR-06
		return err
	}
	return second
}

func forgotten(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil // EXPECT GO-ERR-07
	}
	fmt.Println(len(b))
	return saveState(path)
}

func compared(path string) bool {
	err := saveState(path)
	return err == ErrBusy // EXPECT GO-ERR-08
}

func typed(path string) int {
	err := saveState(path)
	if e, ok := err.(*StoreError); ok { // EXPECT GO-ERR-09
		return e.Code
	}
	return -1
}

func flat(path string) error {
	if err := saveState(path); err != nil {
		return fmt.Errorf("state of %s: %v", path, err) // EXPECT GO-ERR-10
	}
	return nil
}

func kind(err error) bool { return errors.Is(err, ErrBusy) }

func onlyLogged(text string) int {
	limit, err := strconv.Atoi(text)
	if err != nil { // EXPECT GO-ERR-11
		log.Println("limit:", err)
	}
	return limit * 2
}

func byText(path string) bool {
	err := saveState(path)
	return err != nil && strings.Contains(err.Error(), "no such file") // EXPECT GO-ERR-12
}

func written(path string, rows []string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close() // EXPECT GO-ERR-13
	for _, r := range rows {
		if _, err := fmt.Fprintln(f, r); err != nil {
			return err
		}
	}
	return nil
}

func lines(r io.Reader) int {
	n, s := 0, bufio.NewScanner(r)
	for s.Scan() { // EXPECT GO-ERR-14
		n++
	}
	return n
}

func names(db *sql.DB) ([]string, error) {
	var out []string
	rows, err := db.QueryContext(context.Background(), "SELECT name FROM tags")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() { // EXPECT GO-ERR-14
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func neverNil(ok bool) error {
	var e *StoreError
	if !ok {
		e = &StoreError{Code: 1}
	}
	return e // EXPECT GO-ERR-15
}

func madeAndLost(n int) int {
	if n < 0 {
		fmt.Errorf("negative: %d", n) // EXPECT GO-ERR-16
	}
	return n
}

func wrappedNil(path string) error {
	err := saveState(path)
	if err != nil {
		return err
	}
	return fmt.Errorf("later step: %w", err) // EXPECT GO-ERR-17
}

func wrongWay(path string) error {
	err := saveState(path)
	if err == nil { // EXPECT GO-ERR-18
		return fmt.Errorf("failed: %w", err)
	}
	return nil
}

func lastBytes(r io.Reader, w io.Writer) error {
	buf := make([]byte, 512)
	for {
		n, err := r.Read(buf)
		if err != nil { // EXPECT GO-ERR-19
			return err
		}
		if _, err := w.Write(buf[:n]); err != nil {
			return err
		}
	}
}

func zero(text string) int {
	n, err := strconv.Atoi(text)
	if err != nil {
		return 0 // EXPECT GO-ERR-20
	}
	return n
}

func asValue(err error) bool {
	var e StoreError
	return errors.As(err, e) // EXPECT GO-ERR-21
}

func mustPort(r *http.Request) *regexp.Regexp {
	return regexp.MustCompile(r.FormValue("pattern")) // EXPECT GO-PAN-06
}

func panics(w http.ResponseWriter, r *http.Request) {
	if err := saveState("a"); err != nil {
		panic(err) // EXPECT GO-PAN-01
	}
}

func ends(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err) // EXPECT GO-PAN-02
	}
	return string(b)
}

func deadRecover() {
	defer recover() // EXPECT GO-PAN-03
	fmt.Println("work")
}

func silent() {
	defer func() {
		recover() // EXPECT GO-PAN-04
	}()
	fmt.Println("work")
}

func serve(l net.Listener, sem chan struct{}) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		sem <- struct{}{}
		go answer(c, sem) // EXPECT GO-PAN-05
	}
}

func answer(c net.Conn, sem chan struct{}) {
	defer func() { <-sem }()
	defer c.Close()
	fmt.Fprintln(c, "ready")
}

func asserted(r *http.Request) (string, error) {
	var m map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 1000)).Decode(&m); err != nil { // EXPECT GO-JSN-07
		return "", err
	}
	return m["tag"].(string), nil // EXPECT GO-PAN-07
}
