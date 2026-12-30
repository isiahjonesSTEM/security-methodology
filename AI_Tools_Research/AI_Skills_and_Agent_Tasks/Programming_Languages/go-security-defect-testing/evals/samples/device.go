// A small device with TinyGo.
package main

import (
	"fmt"
	"machine"
	"time"
)

const wifiPassword = "plant-net-4711" // EXPECT GO-TNY-04

var pulses int
var relayPin = machine.GPIO5

func count(p machine.Pin) {
	pulses++             // EXPECT GO-TNY-01
	fmt.Println("pulse") // EXPECT GO-TNY-02
}

func main() { // EXPECT GO-TNY-03
	relayPin.Configure(machine.PinConfig{Mode: machine.PinOutput}) // EXPECT GO-TNY-05
	in := machine.GPIO6
	in.Configure(machine.PinConfig{Mode: machine.PinInputPullup})
	in.SetInterrupt(machine.PinFalling, count) // EXPECT GO-ERR-01
	defer func() {
		if r := recover(); r != nil { // EXPECT GO-TNY-06
			println("stopped")
		}
	}()
	for {
		fmt.Println(pulses)
		time.Sleep(time.Second)
	}
}
