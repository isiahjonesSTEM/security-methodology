// Methods, defer, loops and stored data.
package samples

import (
	"database/sql"
	"encoding/gob"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"gorm.io/gorm"
)

type Counter struct {
	mu sync.Mutex
	n  int
}

type Limit struct{ High float64 }

func (l Limit) Raise(v float64) {
	l.High = v // EXPECT GO-TYP-01
}

func (c Counter) Count() int { return c.n } // EXPECT GO-TYP-02

func obey(r *http.Request) {
	switch r.FormValue("cmd") { // EXPECT GO-TYP-03
	case "start":
		log.Println("start")
	case "stop":
		log.Println("stop")
	}
}

func has(r *http.Request, known []any) (bool, error) {
	var v any
	if err := json.NewDecoder(io.LimitReader(r.Body, 100)).Decode(&v); err != nil { // EXPECT GO-JSN-07
		return false, err
	}
	for _, k := range known {
		if k == v { // EXPECT GO-TYP-04
			return true, nil
		}
	}
	return false, nil
}

func run(work chan int, quit chan struct{}) {
	for {
		select {
		case n := <-work:
			fmt.Println(n)
		case <-quit:
			break // EXPECT GO-TYP-05
		}
	}
}

func timed(start time.Time) {
	defer log.Println("took", time.Since(start)) // EXPECT GO-TYP-06
	fmt.Println("work")
}

func all(paths []string) error {
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close() // EXPECT GO-TYP-07
		fmt.Println(f.Name())
	}
	return nil
}

func guarded(path string) error {
	var err error
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("stopped: %v", r) // EXPECT GO-TYP-08
		}
	}()
	err = os.Remove(path)
	return err
}

var table = os.Getenv("TABLE")

func init() {
	c, err := net.Dial("tcp", table) // EXPECT GO-TYP-09 GO-NET-02
	if err == nil {
		c.Close()
	}
}

func inside(low, v int) bool {
	return v >= low && v <= v // EXPECT GO-TYP-10
}

func grade(v int) string {
	if v > 10 {
		return "high"
	} else if v > 5 {
		return "middle"
	} else if v > 10 { // EXPECT GO-TYP-11
		return "low"
	}
	return "none"
}

func poll(ready bool) {
	n := 0
	for !ready { // EXPECT GO-TYP-12
		n++
	}
}

type Name string

func (n Name) String() string { return fmt.Sprintf("<%s>", n) } // EXPECT GO-TYP-13

type Setting struct {
	Name  string  `json:"name"`
	limit float64 `json:"limit"` // EXPECT GO-JSN-02
	Unit  string  `json:unit`    // EXPECT GO-JSN-03
	High  float64 `json:"high"`
	Hi    float64 `json:"high"` // EXPECT GO-JSN-03
}

type PumpCommand struct {
	Tag   string  `json:"tag"`
	Speed float64 `json:"speed,omitempty"` // EXPECT GO-JSN-10
}

type Sample struct {
	time.Time         // EXPECT GO-JSN-14
	Value     float64 `json:"value"`
}

func bigID(m map[string]any) int64 {
	return int64(m["id"].(float64)) // EXPECT GO-JSN-05
}

func unlimited(w http.ResponseWriter, r *http.Request) {
	var s Setting
	if err := json.NewDecoder(r.Body).Decode(&s); err != nil { // EXPECT GO-JSN-06
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func nothingArrives(b []byte) (Setting, error) {
	var s Setting
	err := json.Unmarshal(b, s) // EXPECT GO-JSN-08
	return s, err
}

type User struct {
	gorm.Model
	Name string `json:"name"`
	Role string `json:"role"`
}

func signUp(db *gorm.DB, w http.ResponseWriter, r *http.Request) {
	var u User
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&u); err != nil { // EXPECT GO-JSN-09
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if err := db.Create(&u).Error; err != nil {
		w.WriteHeader(http.StatusConflict)
	}
}

func fromPartner(c net.Conn) (Setting, error) {
	var s Setting
	c.SetReadDeadline(time.Now().Add(time.Minute))
	err := gob.NewDecoder(c).Decode(&s) // EXPECT GO-JSN-11
	return s, err
}

func byHand(r *http.Request) string {
	return fmt.Sprintf(`{"tag": "%s"}`, r.FormValue("tag")) // EXPECT GO-JSN-12
}

func loose(r io.Reader) (Setting, error) {
	var s Setting
	d := xml.NewDecoder(r)
	d.Strict = false // EXPECT GO-JSN-13
	err := d.Decode(&s)
	return s, err
}

var _ = sql.ErrNoRows
