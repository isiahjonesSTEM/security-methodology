// Values and commands of a plant, handled with care. Nothing in this file may be reported.
package samples

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	"github.com/gopcua/opcua"
	"github.com/gopcua/opcua/ua"
	"go.bug.st/serial"
)

type measured struct {
	bar float64
	at  time.Time
}

func pressure(ctx context.Context, c *opcua.Client, id *ua.NodeID) (measured, error) {
	resp, err := c.Read(ctx, &ua.ReadRequest{NodesToRead: []*ua.ReadValueID{{NodeID: id}}, TimestampsToReturn: ua.TimestampsToReturnBoth})
	if err != nil {
		return measured{}, err
	}
	if len(resp.Results) != 1 {
		return measured{}, errors.New("no value")
	}
	v := resp.Results[0]
	if v.Status != ua.StatusOK || time.Since(v.SourceTimestamp) > 10*time.Second {
		return measured{}, fmt.Errorf("status %v, from %v", v.Status, v.SourceTimestamp)
	}
	return measured{bar: v.Value.Float(), at: v.SourceTimestamp}, nil
}

func options(user, password string) *mqtt.ClientOptions {
	o := mqtt.NewClientOptions()
	o.AddBroker("ssl://broker.plant.example:8883")
	o.SetUsername(user)
	o.SetPassword(password)
	o.SetWill("plant/gateway/state", "offline", 1, true)
	return o
}

func publish(c mqtt.Client, v float64) error {
	t := c.Publish("plant/tank1/level", 1, false, strconv.FormatFloat(v, 'f', 2, 64))
	if !t.WaitTimeout(5 * time.Second) {
		return errors.New("the broker does not answer")
	}
	return t.Error()
}

func levelFrom(b []byte) (float64, error) {
	if len(b) != 4 {
		return 0, fmt.Errorf("%d bytes", len(b))
	}
	raw := binary.BigEndian.Uint32(b)
	if raw > 10000 {
		return 0, fmt.Errorf("value %d", raw)
	}
	return float64(raw) / 100, nil
}

func received(_ mqtt.Client, m mqtt.Message) {
	v, err := levelFrom(m.Payload())
	if err != nil {
		slog.Warn("level", "topic", m.Topic(), "err", err)
		return
	}
	slog.Info("level", "value", v)
}

func openPort(name string) (serial.Port, error) {
	p, err := serial.Open(name, &serial.Mode{BaudRate: 19200})
	if err != nil {
		return nil, err
	}
	if err := p.SetReadTimeout(time.Second); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

type reader interface {
	Read(ctx context.Context) (float64, error)
}

func readAll(ctx context.Context, all map[string]reader) map[string]float64 {
	var mu sync.Mutex
	var wg sync.WaitGroup
	out := make(map[string]float64, len(all))
	for name, d := range all {
		wg.Go(func() {
			one, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			v, err := d.Read(one)
			if err != nil {
				slog.Warn("no value", "device", name, "err", err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			out[name] = v
		})
	}
	wg.Wait()
	return out
}

func status(all map[string]reader) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := readAll(r.Context(), all)
		if len(got) != len(all) {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
