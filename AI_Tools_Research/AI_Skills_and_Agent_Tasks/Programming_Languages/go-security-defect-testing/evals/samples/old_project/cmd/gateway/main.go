// The gateway of an old project.
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices" // the go line says 1.16
	"time"

	"github.com/goburrow/modbus"
	"github.com/sirupsen/logrus"

	"git.plant.example/gateway/internal/store"
)

type speedOrder struct {
	Speed uint16 `json:"speed"`
}

type server struct{ plc modbus.Client }

func (s *server) order(w http.ResponseWriter, r *http.Request) {
	if user, _, ok := r.BasicAuth(); !ok || user != os.Getenv("OPERATOR") {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var o speedOrder
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1000)).Decode(&o); err != nil { // EXPECT GO-JSN-04 GO-JSN-07
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if o.Speed > 1500 { // EXPECT GO-QLT-11
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	log.Println("speed", o.Speed, "from", r.RemoteAddr)
	if _, err := s.plc.WriteSingleRegister(100, o.Speed); err != nil { // EXPECT GO-JSN-01 GO-PRT-03
		w.WriteHeader(http.StatusBadGateway)
	}
}

func (s *server) name(w http.ResponseWriter, r *http.Request) {
	ok := regexp.MustCompile(`^[a-z]+$`).MatchString(r.FormValue("name")) // EXPECT GO-STR-07
	fmt.Fprintln(w, ok, slices.Contains(store.Names(), "a"))              // EXPECT GO-OLD-04
}

func readFrames(c net.Conn, handle func([]byte)) error {
	if err := c.SetReadDeadline(time.Now().Add(time.Minute)); err != nil { // EXPECT GO-NET-14
		return err
	}
	buf := make([]byte, 256)
	for {
		n, err := c.Read(buf)
		if n > 0 {
			handle(buf[:n])
		}
		if err != nil {
			return err
		}
	}
}

func alarmPage(req *http.Request) error {
	next, err := http.NewRequestWithContext(req.Context(), http.MethodGet, "http://alarms.plant.example/list", nil)
	if err != nil {
		return err
	}
	next.SetBasicAuth("gateway", os.Getenv("ALARM_PASSWORD")) // EXPECT GO-ACC-09
	return nil
}

func upload(rows []string) {
	for _, r := range rows {
		fmt.Println(r)
	}
}

func main() {
	go upload(store.Names()) // EXPECT GO-GOR-08
	fmt.Println("started")
}

var _ = logrus.New
