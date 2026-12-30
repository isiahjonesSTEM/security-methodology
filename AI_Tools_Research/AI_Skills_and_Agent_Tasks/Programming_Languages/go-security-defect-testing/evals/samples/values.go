// Values that are nil, too large, cut off or taken apart in the wrong way.
package samples

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
)

type Point struct {
	Name  string
	Value float64
	Next  *Point
	OnSet func(float64)
}

type order struct {
	Tag   string `json:"tag"`
	Count int    `json:"count"`
	Range *Range `json:"range"`
}

type Range struct{ Low, High float64 }

func neverMade(names []string) map[string]int {
	var seen map[string]int
	for i, n := range names {
		seen[n] = i // EXPECT GO-NIL-01
	}
	return seen
}

func find(points []*Point, name string) (*Point, error) {
	for _, p := range points {
		if p.Name == name {
			return p, nil
		}
	}
	return nil, nil
}

func usesFind(points []*Point) (float64, error) {
	p, err := find(points, "level")
	if err != nil {
		return 0, err
	}
	return p.Value, nil // EXPECT GO-NIL-02
}

func nilBranch(p *Point) string {
	if p == nil {
		return p.Name // EXPECT GO-NIL-03
	}
	return "there"
}

func lateCheck(p *Point) string {
	name := p.Name // EXPECT GO-NIL-04
	if p == nil {
		return ""
	}
	return name
}

func wrongJoin(p *Point) bool {
	return p != nil || p.Value > 1 // EXPECT GO-NIL-05
}

func lookup(points map[string]*Point, r *http.Request) float64 {
	return points[r.URL.Query().Get("tag")].Value // EXPECT GO-NIL-06
}

func newPoint(name string) *Point { return &Point{Name: name} }

func (p *Point) Set(v float64) {
	p.Value = v
	p.OnSet(v) // EXPECT GO-NIL-07
}

func leftOut(r *http.Request) (float64, error) {
	var o order
	if err := json.NewDecoder(io.LimitReader(r.Body, 1000)).Decode(&o); err != nil { // EXPECT GO-JSN-07
		return 0, err
	}
	return o.Range.High, nil // EXPECT GO-NIL-08
}

func waitsForever() int {
	var c chan int
	return <-c // EXPECT GO-NIL-09
}

type Reader interface{ Read() float64 }

func (p *Point) Read() float64 { return p.Value }

func sensor(on bool) Reader {
	var p *Point
	if on {
		p = newPoint("s")
	}
	return p // EXPECT GO-NIL-10
}

func product(c net.Conn) (uint32, error) {
	b := make([]byte, 8)
	if _, err := io.ReadFull(c, b); err != nil { // EXPECT GO-NET-03
		return 0, err
	}
	n := binary.BigEndian.Uint32(b)
	return n * 24, nil // EXPECT GO-NUM-01
}

func cutOff(c net.Conn) (uint8, error) {
	b := make([]byte, 8)
	if _, err := io.ReadFull(c, b); err != nil {
		return 0, err
	}
	return uint8(binary.BigEndian.Uint32(b)), nil // EXPECT GO-NUM-02
}

func rest(c net.Conn) (uint16, error) {
	b := make([]byte, 8)
	if _, err := io.ReadFull(c, b); err != nil {
		return 0, err
	}
	size := binary.BigEndian.Uint16(b)
	return size - 4, nil // EXPECT GO-NUM-03
}

func pulses(perTurn int32, turns int32) int64 {
	return int64(perTurn * turns) // EXPECT GO-NUM-04
}

func average(r *http.Request, sum int) (int, error) {
	n, err := strconv.Atoi(r.FormValue("count"))
	if err != nil {
		return 0, err
	}
	return sum / n, nil // EXPECT GO-NUM-05
}

func share(good, all int) float64 {
	return float64(good / all) // EXPECT GO-NUM-06
}

func matches(a, b float64) string {
	if a == b { // EXPECT GO-NUM-07
		return "yes"
	}
	return "no"
}

func setpoint(text string) (float64, error) {
	target, err := strconv.ParseFloat(text, 64) // EXPECT GO-NUM-08
	return target, err
}

func isBad(v float64) bool {
	return v == math.NaN() // EXPECT GO-NUM-09
}

func joinBytes(b []byte) uint16 {
	if len(b) < 2 {
		return 0
	}
	return uint16(b[0]<<8) | uint16(b[1]) // EXPECT GO-NUM-10
}

func whole(r *http.Request) (int32, error) {
	v, err := strconv.ParseFloat(r.FormValue("v"), 64)
	if err != nil {
		return 0, err
	}
	return int32(v), nil // EXPECT GO-NUM-11
}

func register(text string) (uint16, error) {
	n, err := strconv.Atoi(text)
	if err != nil {
		return 0, err
	}
	return uint16(n), nil // EXPECT GO-NUM-12
}

func kilo() int { return 2 ^ 10 } // EXPECT GO-NUM-13

func below(n uint) bool { return n < 0 } // EXPECT GO-NUM-14

func cents(euro float64) int { return int(euro * 100) } // EXPECT GO-NUM-15

func large() int { return int(math.MaxUint32) } // EXPECT GO-NUM-16

func gone(v uint8) uint8 { return v >> 8 } // EXPECT GO-NUM-17

func short(text string) string {
	if len(text) > 20 {
		text = text[:20] // EXPECT GO-STR-01
	}
	return text
}

func letter(n int) string { return "unit " + string(n) } // EXPECT GO-STR-02

func trimmed(s string) string {
	strings.TrimSpace(s) // EXPECT GO-STR-03
	return s
}

func noEnding(s string) string { return strings.TrimRight(s, ".json") } // EXPECT GO-STR-04

func places(n int) string { return fmt.Sprintf("%d of %d", n) } // EXPECT GO-STR-08

func format(r *http.Request) { fmt.Fprintf(os.Stderr, r.FormValue("f")) } // EXPECT GO-STR-09

func joined(rows []string) string {
	all := ""
	for _, r := range rows {
		all += r + "\n" // EXPECT GO-STR-10
	}
	return all
}

func second(r *http.Request) string {
	return strings.Split(r.FormValue("pair"), "=")[1] // EXPECT GO-STR-11
}

func before(s string) string {
	i := strings.Index(s, ":")
	return s[:i] // EXPECT GO-STR-12
}
