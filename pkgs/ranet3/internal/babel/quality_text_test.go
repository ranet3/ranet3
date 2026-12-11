// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package babel

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
	"go.yaml.in/yaml/v3"
)

func TestLinkQualitySpellsETXOrNone(t *testing.T) {
	type holder struct {
		Quality LinkQuality `yaml:"quality" json:"quality" toml:"quality"`
	}
	for name, c := range map[string]struct {
		decode  func(string, *holder) error
		written func(string) string
	}{
		"toml": {func(s string, h *holder) error { _, err := toml.Decode(s, h); return err }, func(s string) string { return fmt.Sprintf("quality = %q", s) }},
		"yaml": {func(s string, h *holder) error { return yaml.Unmarshal([]byte(s), h) }, func(s string) string { return fmt.Sprintf("quality: %q", s) }},
		"json": {func(s string, h *holder) error { return json.Unmarshal([]byte(s), h) }, func(s string) string { return fmt.Sprintf(`{"quality": %q}`, s) }},
	} {
		t.Run(name, func(t *testing.T) {
			for word, want := range map[string]LinkQuality{"etx": LinkQualityETX, "none": LinkQualityNone, "": LinkQualityETX} {
				written := c.written(word)
				got := holder{Quality: 7}
				if err := c.decode(written, &got); err != nil || got.Quality != want {
					t.Errorf("%s read as %v (%v), want %v", written, got.Quality, err, want)
				}
			}
			for _, word := range []string{"ETX", "None", " etx ", "etx2"} {
				written := c.written(word)
				if err := c.decode(written, &holder{}); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("quality %q is not etx or none", word)) {
					t.Errorf("%s was not refused by name: %v", written, err)
				}
			}
		})
	}
}
