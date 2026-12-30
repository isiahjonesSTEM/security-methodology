// Code that is hard to look after, and old ways.
package samples

import (
	"errors"
	"fmt"
	"io/ioutil" // EXPECT GO-OLD-02
	"math/rand"
	"net"
	"os"
	"strings"

	"golang.org/x/net/context" // EXPECT GO-OLD-06
)

//go:debug tls10server=1 // EXPECT GO-OLD-03

func manyWays(a, b, c, d, e, f, g, h, i int) int { // EXPECT GO-QLT-01 GO-QLT-08
	n := 0
	if a > 0 {
		n++
	}
	if b > 0 && c > 0 || d > 0 {
		n++
	}
	if e > 0 && f > 0 || g > 0 {
		n++
	}
	if h > 0 && i > 0 || a > 1 {
		n++
	}
	if b > 1 && c > 1 || d > 1 {
		n++
	}
	if e > 1 && f > 1 || g > 1 {
		n++
	}
	if h > 1 && i > 1 || a > 2 {
		n++
	}
	if b > 2 && c > 2 || d > 2 {
		n++
	}
	if e > 2 && f > 2 || g > 2 {
		n++
	}
	if h > 2 && i > 2 || a > 3 {
		n++
	}
	if b > 3 && c > 3 || d > 3 {
		n++
	}
	return n
}

func never(n int) int {
	return n * 2
	fmt.Println(n) // EXPECT GO-QLT-03
	return 0
}

func useless(text string) string {
	out := text + "a"
	out = strings.ToUpper(text) // EXPECT GO-QLT-04
	out = strings.ToLower(text)
	return out
}

func empty(n int) {
	if n > 3 { // EXPECT GO-QLT-06
	}
	fmt.Println(n)
}

// TODO: check the password before the port is opened // EXPECT GO-QLT-07
func openPort() error { return nil } // EXPECT GO-QLT-09

func unfinished() error {
	panic("not implemented") // EXPECT GO-QLT-09
}

func plain(path string) ([]byte, error) {
	return ioutil.ReadFile(path)
}

func oldNames(err error) (bool, context.Context) {
	e, ok := err.(net.Error) // EXPECT GO-ERR-09
	rand.Seed(1)             // EXPECT GO-OLD-05
	return ok && e.Temporary(), context.Background()
}

func turned() string { return "admin‮" } // EXPECT GO-QLT-12

func unchecked(path string) {
	os.Remove(path) // #nosec // EXPECT GO-BLD-05
}

func pressureHigh(pressure float64) error {
	if pressure > 7.35 {
		return errors.New("too high")
	}
	return nil
}
