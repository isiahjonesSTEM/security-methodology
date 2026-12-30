// A gateway between the office and controllers.
package samples

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	"github.com/goburrow/modbus"
	"github.com/gopcua/opcua"
	"github.com/gopcua/opcua/ua"
	"github.com/gosnmp/gosnmp"
	"github.com/robinson/gos7"
	"github.com/tarm/serial"
)

type gateway struct {
	plc     modbus.Client
	s7      gos7.Client
	alarmOn bool
	alarms  chan string
}

func (g *gateway) setSpeed(w http.ResponseWriter, r *http.Request) {
	v, err := strconv.ParseUint(r.FormValue("speed"), 10, 16)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if _, err := g.plc.WriteSingleRegister(100, uint16(v)); err != nil { // EXPECT GO-SCD-01 GO-SCD-02 GO-SCD-04 GO-PRT-03
		w.WriteHeader(http.StatusBadGateway)
	}
}

func level(ctx context.Context, c *opcua.Client) (float64, error) {
	v, err := c.Node(ua.NewNumericNodeID(2, 1001)).Value(ctx) // EXPECT GO-SCD-03
	if err != nil {
		return 0, err
	}
	return v.Float(), nil
}

func (g *gateway) raise(alarm string) {
	select { // EXPECT GO-SCD-05
	case g.alarms <- alarm:
	default:
	}
}

func (g *gateway) quiet() {
	g.alarmOn = false // EXPECT GO-SCD-06
}

type queue struct {
	up      bool
	pending []uint16
}

func (q *queue) command(v uint16) {
	if !q.up {
		q.pending = append(q.pending, v) // EXPECT GO-SCD-07
	}
}

func openValve(c mqtt.Client) error {
	t := c.Publish("plant/valve1/set", 1, true, "open") // EXPECT GO-SCD-07
	t.Wait()
	return t.Error()
}

func archiveRow(v float64) string {
	return fmt.Sprintf("%s;%g", time.Now().Format("2006-01-02 15:04:05"), v) // EXPECT GO-SCD-08
}

func (g *gateway) reload() error {
	return g.s7.PLCStop() // EXPECT GO-SCD-09
}

func readAll(devices []modbus.Client) {
	for _, d := range devices {
		if _, err := d.ReadHoldingRegisters(0, 10); err != nil { // EXPECT GO-SCD-10
			log.Println(err)
		}
	}
}

func openClient(addr string) (*opcua.Client, error) {
	return opcua.NewClient(addr, opcua.SecurityMode(ua.MessageSecurityModeNone), opcua.AuthAnonymous()) // EXPECT GO-PRT-01
}

func writeNode(ctx context.Context, c *opcua.Client, req *ua.WriteRequest) error {
	_, err := c.Write(ctx, req) // EXPECT GO-PRT-02
	return err
}

func manual(c modbus.Client) ([]byte, error) {
	return c.ReadHoldingRegisters(40001, 2) // EXPECT GO-PRT-04
}

func broker() *mqtt.ClientOptions {
	o := mqtt.NewClientOptions()                   // EXPECT GO-PRT-05 GO-PRT-13
	o.AddBroker("tcp://broker.plant.example:1883") // EXPECT GO-PRT-05
	return o
}

func (g *gateway) follow(c mqtt.Client) error {
	t := c.Subscribe("plant/+/set", 1, func(_ mqtt.Client, m mqtt.Message) { // EXPECT GO-PRT-06
		b := m.Payload()
		log.Println("value", b[4]) // EXPECT GO-PRT-07
	})
	t.Wait()
	return t.Error()
}

func (g *gateway) state(c mqtt.Client) {
	c.Publish("plant/gateway/state", 0, false, "up") // EXPECT GO-PRT-08
}

func both(c modbus.Client) {
	go func() {
		if _, err := c.ReadCoils(0, 8); err != nil { // EXPECT GO-PRT-09
			log.Println(err)
		}
	}()
	go func() {
		if _, err := c.ReadCoils(8, 8); err != nil {
			log.Println(err)
		}
	}()
}

func walk() *gosnmp.GoSNMP {
	return &gosnmp.GoSNMP{Target: "10.0.0.5", Community: "private"} // EXPECT GO-PRT-10
}

func port() (*serial.Port, error) {
	return serial.OpenPort(&serial.Config{Name: "/dev/ttyS0", Baud: 9600}) // EXPECT GO-PRT-11
}

func query(p *serial.Port, ask []byte) ([]byte, error) {
	if _, err := p.Write(ask); err != nil {
		return nil, err
	}
	buf := make([]byte, 64)
	n, err := p.Read(buf) // EXPECT GO-PRT-12
	return buf[:n], err
}
