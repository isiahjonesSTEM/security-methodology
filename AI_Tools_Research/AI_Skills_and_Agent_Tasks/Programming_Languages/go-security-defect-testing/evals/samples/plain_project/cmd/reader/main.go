// The reader shows the tags of a list.
package main

import (
	"fmt"
	"os"

	"plant.example/reader/internal/tags"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "reader LIST")
		os.Exit(2)
	}
	all, err := tags.Load(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	for _, t := range all {
		fmt.Println(t.Name, t.Unit)
	}
}
