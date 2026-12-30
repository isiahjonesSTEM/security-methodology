// More mistakes that are easy to overlook when a person reads the code.
package samples

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-iptables/iptables"
	mqtt "github.com/eclipse/paho.mqtt.golang"
)

func frame(c *net.UDPConn, out chan []byte) {
	buf := make([]byte, 2048)
	for {
		n, _, err := c.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		out <- buf[2:n] // EXPECT GO-SLC-02
	}
}

func whole2(c *net.UDPConn, out chan []byte) {
	buf := make([]byte, 2048)
	for {
		n, _, err := c.ReadFromUDP(buf)
		if err != nil || n < 2 {
			continue
		}
		out <- buf[2:n]
	}
}

func area(send func() ([]byte, error)) (err error) {
	for i := 0; i < 3; i++ {
		b, err := send() // EXPECT GO-ERR-04
		if err == nil {
			log.Print(len(b))
		}
	}
	return
}

func decode(id string) []byte {
	// make it bytes
	b, _ := hex.DecodeString(id) // EXPECT GO-ERR-02
	return b
}

func cursor(p []byte, at int) (byte, error) {
	if at > len(p) { // EXPECT GO-SLC-11
		return 0, errors.New("too short")
	}
	return p[at], nil
}

func names(m map[string]chan int, n string) chan int {
	c, ok := m[n]
	if !ok {
		c := make(chan int, 1) // EXPECT GO-ERR-04
		m[n] = c
	}
	return c
}

func tell(err error) {
	if err != nil {
		log.Printf("failed: %s", err.Error) // EXPECT GO-STR-08
	}
}

func subscribe(c mqtt.Client) error {
	if t := c.Subscribe("a", 1, nil); t.WaitTimeout(time.Second) && t.Error() != nil { // EXPECT GO-PRT-08
		return t.Error()
	}
	return nil
}

type special interface {
	Error() string
	Kind() int
}

func half() (int, special) { return 0, nil }

func other(r io.Reader) (int, error) {
	_, err := io.ReadAll(r)
	if err != nil {
		return 0, err
	}
	n, spErr := half()
	if err != nil { // EXPECT GO-ERR-06
		return 0, fmt.Errorf("x: %w", spErr)
	}
	return n, nil
}

type dev struct {
	mu   sync.Mutex
	last map[string]int
	sum  float64
}

func (d *dev) Set(n string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.last[n] = 1
	d.sum++
}

func (d *dev) Drop(n string) {
	d.mu.Lock()
	delete(d.last, n)
	d.sum--
	d.mu.Unlock()
}

func (d *dev) Get(n string) int { return d.last[n] } // EXPECT GO-CON-02

func (d *dev) All() map[string]int {
	d.mu.Lock()
	defer d.mu.Unlock()
	all := d.last
	return all // EXPECT GO-SLC-05
}

func (d *dev) loop(c chan int) {
	for range c {
		d.mu.Lock()
		if d.sum > 3 {
			break // EXPECT GO-CON-03
		}
		d.sum = 0
		d.mu.Unlock()
	}
}

// DecodeReading reads an answer of the meter.
func DecodeReading(frame []byte) (int, int) {
	return int(frame[3]), int(frame[4]) // EXPECT GO-SLC-02
}

func DecodeLevel(frame []byte) (int, error) {
	if len(frame) < 5 {
		return 0, errors.New("too short")
	}
	return int(frame[3]), nil
}

func count(folder string) (n int) {
	filepath.Walk(folder, func(path string, info os.FileInfo, err error) error { // EXPECT GO-ERR-01
		if err != nil {
			return err
		}
		n++
		return nil
	})
	return n
}

func firewall() bool {
	rules, _ := iptables.NewWithProtocol(iptables.ProtocolIPv4) // EXPECT GO-ERR-02
	return rules != nil
}

type totals struct {
	sync.RWMutex
	loaded bool
	sum    int
}

var today = &totals{}

func load(sum int) {
	today.RLock()
	defer today.RUnlock()
	if today.loaded {
		return
	}
	today.sum = sum // EXPECT GO-CON-05
}

type pump struct {
	mu sync.Mutex
	on bool
}

func newPump(on bool) pump {
	p := pump{on: on}
	return p // EXPECT GO-TYP-02
}

func worker(jobs chan func()) {
	defer func() {
		if r := recover(); r != nil { // EXPECT GO-PAN-04
			// Log the panic (stub for now)
		}
	}()
	for j := range jobs {
		j()
	}
}

func status(text string) string {
	s := strings.TrimSpace(text)
	switch s[:1] { // EXPECT GO-SLC-02
	case "A":
		return "ready"
	}
	return ""
}

func first(text string) string {
	s := strings.TrimSpace(text)
	if s == "" {
		return ""
	}
	return s[:1]
}

type plantError struct{ code int }

func (e plantError) Error() string { return fmt.Sprint(e.code) }

func codeOf(err error) bool {
	var e *plantError
	return errors.As(err, e) // EXPECT GO-ERR-21
}

type prefix struct{ data []byte }

func (p *prefix) UnmarshalText(b []byte) error { p.data = b; return nil }

func (p *prefix) UnmarshalBinary(b []byte) error { return p.UnmarshalBinary(b) } // EXPECT GO-TYP-13

func (t *totals) add(n int) {
	t.Lock()
	defer t.Unlock()
	if t == nil {
		return
	}
	t.sum += n
}

func (p *pump) start(speed int) error {
	p.mu.Lock() // EXPECT GO-NIL-04
	defer p.mu.Unlock()
	if p == nil {
		return errors.New("no pump")
	}
	p.on = speed > 0
	return nil
}
