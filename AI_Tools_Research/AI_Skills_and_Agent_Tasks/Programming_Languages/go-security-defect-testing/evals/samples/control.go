// A program that drives equipment, and does things that belong into a controller.
package samples

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/goburrow/modbus"
	"github.com/sashabaranov/go-openai"
)

const (
	tripBypass = 910
	pumpSpeed  = 100
	pumpRun    = 5
	lifeBit    = 12
)

func serviceMode(c modbus.Client) error {
	_, err := c.WriteSingleCoil(tripBypass, 0xFF00) // EXPECT GO-SAF-01 GO-PRT-03
	return err
}

func protect(c modbus.Client, overpressure bool) error {
	if overpressure { // EXPECT GO-SAF-02
		if _, err := c.WriteSingleCoil(pumpRun, 0); err != nil {
			return err
		}
	}
	return nil
}

func follow(c modbus.Client, next func() uint16) {
	for { // EXPECT GO-SAF-03
		if _, err := c.WriteSingleRegister(pumpSpeed, next()); err != nil {
			log.Println(err)
			return
		}
	}
}

func alive(ctx context.Context, c modbus.Client) {
	go func() {
		for t := time.NewTicker(time.Second); ; <-t.C {
			if _, err := c.WriteSingleCoil(lifeBit, 0xFF00); err != nil { // EXPECT GO-SAF-04 GO-GOR-07
				return
			}
		}
	}()
}

func Start(c modbus.Client) error {
	_, err := c.WriteSingleRegister(pumpSpeed, 0) // EXPECT GO-SAF-05
	return err
}

func recipe(c modbus.Client, a, b, d uint16) {
	c.WriteSingleRegister(200, a) // EXPECT GO-ERR-01
	c.WriteSingleRegister(201, b) // EXPECT GO-SAF-06
	c.WriteSingleRegister(202, d) // EXPECT GO-ERR-01
}

type tank struct{ highLimit float64 }

func (t tank) watch(pressure float64) {
	if pressure < t.highLimit { // EXPECT GO-SAF-07
		log.Println("alarm: pressure")
	}
}

type pid struct{ kp, ki, integral float64 }

func (p *pid) step(c modbus.Client, delta float64) error {
	p.integral += delta * p.ki
	_, err := c.WriteSingleRegister(pumpSpeed, uint16(p.kp*delta+p.integral)) // EXPECT GO-SAF-08
	return err
}

func hot(tankBar, limitPsi float64) bool {
	return tankBar > limitPsi // EXPECT GO-SAF-09
}

func run(c modbus.Client, simulate bool, v uint16) error {
	if simulate { // EXPECT GO-SAF-10
		return nil
	} else if _, err := c.WriteSingleRegister(pumpSpeed, v); err != nil {
		return err
	}
	return nil
}

func startPump(c modbus.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if user, _, ok := r.BasicAuth(); !ok || user == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if _, err := c.WriteSingleCoil(pumpRun, 0xFF00); err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		log.Println("pump command from", r.RemoteAddr)
		fmt.Fprintln(w, "The pump is running") // EXPECT GO-SAF-11
	}
}

func advise(ctx context.Context, ai *openai.Client, c modbus.Client, ask openai.ChatCompletionRequest) error {
	got, err := ai.CreateChatCompletion(ctx, ask)
	if err != nil {
		return err
	}
	if strings.Contains(got.Choices[0].Message.Content, "faster") {
		_, err = c.WriteSingleRegister(pumpSpeed, 900) // EXPECT GO-SAF-12
	}
	return err
}
