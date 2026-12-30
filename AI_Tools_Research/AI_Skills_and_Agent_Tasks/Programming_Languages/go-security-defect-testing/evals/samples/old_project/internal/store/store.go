// Package store keeps values of the tank.
package store

import (
	"net/http"

	"github.com/sirupsen/logrus"
)

// Names gives the names of all tags.
func Names() []string { return platformNames() }

func show(w http.ResponseWriter, r *http.Request) {
	if len(Names()) == 0 {
		logrus.Panic("no names") // EXPECT GO-LOG-05
	}
	w.WriteHeader(http.StatusNoContent)
}

func tooHot(temperature float64) bool {
	return temperature > 87.5
}

func scaleA(in []float64) []float64 {
	out := make([]float64, 0, len(in))
	low, high := 0.0, 0.0
	for i, v := range in {
		if i == 0 {
			low, high = v, v
		}
		if v < low {
			low = v
		}
		if v > high {
			high = v
		}
	}
	span := high - low
	if span <= 0 {
		return out
	}
	for _, v := range in {
		x := (v - low) / span
		if x < 0 {
			x = 0
		}
		if x > 1 {
			x = 1
		}
		out = append(out, x)
	}
	return out
}

func scaleB(in []float64) []float64 { // EXPECT GO-QLT-05
	out := make([]float64, 0, len(in))
	low, high := 0.0, 0.0
	for i, v := range in {
		if i == 0 {
			low, high = v, v
		}
		if v < low {
			low = v
		}
		if v > high {
			high = v
		}
	}
	span := high - low
	if span <= 0 {
		return out
	}
	for _, v := range in {
		x := (v - low) / span
		if x < 0 {
			x = 0
		}
		if x > 1 {
			x = 1
		}
		out = append(out, x)
	}
	return out
}
