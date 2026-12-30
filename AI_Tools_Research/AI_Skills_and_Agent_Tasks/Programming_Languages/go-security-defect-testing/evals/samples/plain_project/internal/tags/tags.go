// Package tags reads the list of tags.
package tags

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Tag is one value of the plant.
type Tag struct {
	Name string `yaml:"name"`
	Unit string `yaml:"unit"`
}

// Load reads a list and refuses one without names.
func Load(path string) ([]Tag, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("list of tags: %w", err)
	}
	var out []Tag
	if err := yaml.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("list of tags: %w", err)
	}
	for i, t := range out {
		if t.Name == "" {
			return nil, fmt.Errorf("tag %d has no name", i)
		}
	}
	return out, nil
}
