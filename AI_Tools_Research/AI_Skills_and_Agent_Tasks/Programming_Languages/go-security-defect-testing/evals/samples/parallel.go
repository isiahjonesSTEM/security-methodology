// Goroutines, channels, locks and contexts.
package samples

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"time"
)

func slow(ctx context.Context) (string, error) {
	answer := make(chan string)
	go func() {
		time.Sleep(time.Second)
		answer <- "done" // EXPECT GO-GOR-01
	}()
	select {
	case s := <-answer:
		return s, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func beat() {
	for {
		time.Sleep(time.Minute)
		fmt.Println("alive")
	}
}

func hello(w http.ResponseWriter, r *http.Request) {
	go beat() // EXPECT GO-GOR-02
	w.WriteHeader(http.StatusNoContent)
}

func addInside(jobs []int) {
	var wg sync.WaitGroup
	for range jobs {
		go func() {
			wg.Add(1) // EXPECT GO-GOR-03
			defer wg.Done()
			fmt.Println("job")
		}()
	}
	wg.Wait()
}

func missedDone(names []string) {
	var wg sync.WaitGroup
	for _, n := range names {
		wg.Add(1)
		go func(n string) {
			if n == "" {
				return // EXPECT GO-GOR-04
			}
			fmt.Println(n)
			wg.Done()
		}(n)
	}
	wg.Wait()
}

func lastOne(names []string) {
	var wg sync.WaitGroup
	for _, n := range names {
		wg.Add(1)
		go func() { // EXPECT GO-GOR-05
			defer wg.Done()
			fmt.Println(n)
		}()
	}
	wg.Wait()
}

func many(w http.ResponseWriter, r *http.Request) {
	ids := r.URL.Query()["id"]
	for _, id := range ids {
		go notify(id) // EXPECT GO-GOR-06
	}
	w.WriteHeader(http.StatusAccepted)
}

func notify(id string) { fmt.Println(id) }

func store(ctx context.Context) error { return ctx.Err() }

func inBackground(ctx context.Context) {
	go func() {
		err := store(ctx)
		if err != nil { // EXPECT GO-GOR-07
			return
		}
		fmt.Println("stored")
	}()
}

func total(rows []int) int {
	n := 0
	go func() {
		for _, r := range rows {
			n += r
		}
	}()
	return n // EXPECT GO-GOR-09
}

func closedTwice(c chan int) {
	defer close(c)
	c <- 1
	close(c) // EXPECT GO-CHN-01
}

type feed struct{ values chan float64 }

func (f *feed) stop() { close(f.values) }

func (f *feed) show() {
	for {
		v := <-f.values // EXPECT GO-CHN-02
		fmt.Println(v)
	}
}

func untilStopped() {
	c := make(chan os.Signal)
	signal.Notify(c, os.Interrupt) // EXPECT GO-CHN-03
	<-c
}

func oneValue(w http.ResponseWriter, r *http.Request, next chan string) {
	fmt.Fprint(w, len(<-next)) // EXPECT GO-CHN-04
}

func spin(c chan int) int {
	for { // EXPECT GO-CHN-05
		select {
		case v := <-c:
			return v
		default:
		}
	}
}

func itself() int {
	c := make(chan int)
	c <- 1 // EXPECT GO-CHN-06
	return <-c
}

func offer(c chan string, s string) {
	select { // EXPECT GO-CHN-07
	case c <- s:
	default:
	}
}

var hits int
var seen = map[string]int{}

func count(w http.ResponseWriter, r *http.Request) {
	hits++             // EXPECT GO-CON-01
	seen[r.URL.Path]++ // EXPECT GO-CON-02 GO-SLC-16
	w.WriteHeader(http.StatusNoContent)
}

type Store struct {
	mu   sync.RWMutex
	log  sync.Mutex
	rows map[string]int
	n    int64
}

func (s *Store) Take(k string) (int, error) {
	s.mu.Lock()
	v, ok := s.rows[k]
	if !ok {
		return 0, errors.New("no such row") // EXPECT GO-CON-03
	}
	delete(s.rows, k)
	s.mu.Unlock()
	return v, nil
}

func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.rows)
}

func (s *Store) Clean() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Len() > 100 { // EXPECT GO-CON-04
		s.rows = map[string]int{}
	}
}

func (s *Store) Remember(k string, v int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.rows[k] = v // EXPECT GO-CON-05
}

func (s *Store) Wait() {
	s.mu.Lock()
	time.Sleep(time.Second) // EXPECT GO-CON-06
	s.mu.Unlock()
}

var served int64

func serveOne()     { atomic.AddInt64(&served, 1) }
func Served() int64 { return served } // EXPECT GO-CON-07

type packed struct {
	on    bool
	total int64 // EXPECT GO-CON-08
}

func (p *packed) add() { atomic.AddInt64(&p.total, 1) }

var client *http.Client

func getClient() *http.Client {
	if client == nil { // EXPECT GO-CON-09
		client = &http.Client{Timeout: time.Second}
	}
	return client
}

var pool = sync.Pool{New: func() any { return new([64]byte) }}

func pooled() byte {
	b := pool.Get().(*[64]byte)
	pool.Put(b)
	return b[0] // EXPECT GO-CON-10
}

func (s *Store) One() {
	s.mu.Lock()
	s.log.Lock()
	s.n++
	s.log.Unlock()
	s.mu.Unlock()
}

func (s *Store) Two() {
	s.log.Lock()
	s.mu.Lock() // EXPECT GO-CON-11
	s.n--
	s.mu.Unlock()
	s.log.Unlock()
}

func waitFor(c *sync.Cond, ready *bool) {
	c.L.Lock()
	if !*ready {
		c.Wait() // EXPECT GO-CON-12
	}
	c.L.Unlock()
}

func (s *Store) Useless() {
	s.mu.Lock()
	s.mu.Unlock() // EXPECT GO-CON-13
	s.n = 0
}

func next(n *int64, last int64) int64 {
	last = atomic.AddInt64(&last, 1) // EXPECT GO-CON-14
	return last
}

func without(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return store(context.Background()) // EXPECT GO-CTX-01
}

func lostCancel(ctx context.Context) error {
	c, _ := context.WithTimeout(ctx, time.Second) // EXPECT GO-CTX-02
	return store(c)
}

type Reporter struct {
	ctx context.Context // EXPECT GO-CTX-03
	n   int
}

func watch(ctx context.Context) {
	for { // EXPECT GO-CTX-04
		time.Sleep(time.Second)
		fmt.Println("watching")
	}
}

func answerFirst(w http.ResponseWriter, r *http.Request) {
	go func() {
		if err := store(r.Context()); err != nil { // EXPECT GO-CTX-05
			log.Println(err)
		}
	}()
	w.WriteHeader(http.StatusAccepted)
}

func noContext() error { return store(nil) } // EXPECT GO-CTX-06

func every(work chan int) {
	for {
		select {
		case n := <-work:
			fmt.Println(n)
		case <-time.After(time.Minute): // EXPECT GO-TIM-07
			return
		}
	}
}

func again(t *time.Timer) {
	t.Reset(time.Second) // EXPECT GO-TIM-08
}

func ticks(n int) int {
	t := time.NewTicker(time.Second) // EXPECT GO-TIM-10
	for range t.C {
		n--
		if n == 0 {
			return n
		}
	}
	return n
}
