// Patterns, times, slices and maps.
package samples

import (
	"bufio"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"
)

var tagName = regexp.MustCompile(`[a-z]+\d*`)

func checkTag(w http.ResponseWriter, r *http.Request) {
	if !tagName.MatchString(r.FormValue("tag")) { // EXPECT GO-STR-05
		http.Error(w, "tag", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func search(r *http.Request, names []string) (int, error) {
	re, err := regexp.Compile(r.FormValue("q")) // EXPECT GO-STR-06
	if err != nil {
		return 0, err
	}
	n := 0
	for _, s := range names {
		if re.MatchString(s) {
			n++
		}
	}
	return n, nil
}

func elapsed(started int64) bool {
	age := time.Now().Unix() - started // EXPECT GO-TIM-01
	return age > 60
}

func waits() { time.Sleep(10) } // EXPECT GO-TIM-02

func pause(timeout time.Duration) { time.Sleep(timeout * time.Second) } // EXPECT GO-TIM-03

func day(t time.Time) string { return t.Format("YYYY-MM-DD") } // EXPECT GO-TIM-04

func since(text string) (time.Duration, error) {
	t, err := time.Parse("2006-01-02 15:04", text) // EXPECT GO-TIM-05
	if err != nil {
		return 0, err
	}
	return time.Since(t), nil
}

func sameMoment(a, b time.Time) bool { return a == b } // EXPECT GO-TIM-06

func tomorrow(t time.Time) time.Time {
	midnight := t.Truncate(24 * time.Hour) // EXPECT GO-TIM-09
	return midnight
}

func nextMonth(t time.Time) time.Time { return t.AddDate(0, 1, 0) } // EXPECT GO-TIM-11

func pick(r *http.Request, list []string) (string, error) {
	i, err := strconv.Atoi(r.FormValue("i"))
	if err != nil {
		return "", err
	}
	return list[i], nil // EXPECT GO-SLC-01
}

func head(r *http.Request) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		return nil, err
	}
	return body[:8], nil // EXPECT GO-SLC-02
}

type Bus struct {
	mu   sync.Mutex
	subs []chan int
	tags map[string]float64
}

func twoOwners(base []int) ([]int, []int) {
	a := append(base, 1) // EXPECT GO-SLC-03
	b := append(base, 2) // EXPECT GO-SLC-03
	return a, b
}

func overwrites(s []int) ([]int, int) {
	start := append(s[:2], 7) // EXPECT GO-SLC-04
	return start, s[2]
}

func (b *Bus) Tags() map[string]float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tags // EXPECT GO-SLC-05
}

func (b *Bus) Put(k string, v float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tags[k] = v
}

type entry struct{ done bool }

func finish(all []entry) {
	for _, e := range all {
		e.done = true // EXPECT GO-SLC-06
	}
}

func sum(m map[string]string) uint32 {
	h := crc32.NewIEEE()
	for k, v := range m {
		io.WriteString(h, k+v) // EXPECT GO-SLC-07
	}
	return h.Sum32()
}

func room(r *http.Request) ([]byte, error) {
	n, err := strconv.Atoi(r.FormValue("size"))
	if err != nil {
		return nil, err
	}
	return make([]byte, n), nil // EXPECT GO-SLC-08
}

func doubled(in []int) []int {
	out := make([]int, len(in)) // EXPECT GO-SLC-09
	for _, v := range in {
		out = append(out, v)
	}
	return out
}

func emptyCopy(in []int) []int {
	var out []int
	copy(out, in) // EXPECT GO-SLC-10
	return out
}

func tooFar(in []int) int {
	n := 0
	for i := 0; i <= len(in); i++ { // EXPECT GO-SLC-11
		n += in[i]
	}
	return n
}

var numbered = regexp.MustCompile(`^(\w+)-(\d+)$`)

func number(s string) string {
	return numbered.FindStringSubmatch(s)[2] // EXPECT GO-SLC-12
}

func withoutZero(in []int) []int {
	for i, v := range in {
		if v == 0 {
			in = append(in[:i], in[i+1:]...) // EXPECT GO-SLC-13
		}
	}
	return in
}

func signature(r io.Reader) string {
	head := make([]byte, 16)
	r.Read(head) // EXPECT GO-SLC-14
	return fmt.Sprintf("%x", head)
}

func remembered(r io.Reader) ([][]byte, error) {
	var out [][]byte
	s := bufio.NewScanner(r)
	for s.Scan() {
		out = append(out, s.Bytes()) // EXPECT GO-SLC-15
	}
	return out, s.Err()
}

var visitors = map[string]time.Time{}
var visitorsLock sync.Mutex

func visit(w http.ResponseWriter, r *http.Request) {
	visitorsLock.Lock()
	defer visitorsLock.Unlock()
	visitors[r.RemoteAddr] = time.Now() // EXPECT GO-SLC-16
}

func frame(c net.Conn) (byte, error) {
	c.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	c.Read(buf) // EXPECT GO-NET-07
	return buf[3], nil
}
