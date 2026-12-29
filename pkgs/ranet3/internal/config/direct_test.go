// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"slices"
	"strings"
	"testing"
)

// each decoder reads the list of link.direct.exclude, an empty one as none, and refuses an entry that names no interface, every one or one that is there already
func TestDirectExclusionsLoad(t *testing.T) {
	yaml := func(block string) string {
		return strings.Replace(nodeYAML, "  port: 13000\n", "  port: 13000\n  direct:"+block+"\n", 1)
	}
	toml := func(block string) string {
		return strings.Replace(nodeTOML, "[dial]\n", "[link.direct]\n"+block+"\n[dial]\n", 1)
	}
	for name, test := range map[string]struct {
		yaml, toml string
		want       []string
		refused    string
	}{
		"no block":     {yaml: nodeYAML, toml: nodeTOML},
		"an empty one": {yaml: yaml(""), toml: toml("")},
		"an empty list": {
			yaml: yaml("\n    exclude: []"), toml: toml("exclude = []"),
		},
		"a name and a wildcard": {
			yaml: yaml("\n    exclude: [ens4, \"ix*\"]"), toml: toml(`exclude = ["ens4", "ix*"]`),
			want: []string{"ens4", "ix*"},
		},
		"every interface": {
			yaml: yaml("\n    exclude: [\"*\"]"), toml: toml(`exclude = ["*"]`),
			refused: `config: link.direct.exclude "*" names every interface, and a direct session needs one`,
		},
		"a wildcard inside": {
			yaml: yaml("\n    exclude: [\"e*s\"]"), toml: toml(`exclude = ["e*s"]`),
			refused: `config: link.direct.exclude "e*s" is not an interface name, nor one followed by a single trailing *, the only wildcard`,
		},
		"an empty name": {
			yaml: yaml("\n    exclude: [\"\"]"), toml: toml(`exclude = [""]`),
			refused: `config: link.direct.exclude "" is not an interface name`,
		},
		"a name past 15": {
			yaml: yaml("\n    exclude: [sixteen-bytes-xy]"), toml: toml(`exclude = ["sixteen-bytes-xy"]`),
			refused: `config: link.direct.exclude "sixteen-bytes-xy" is 16 bytes before any *, and an interface name is at most 15`,
		},
		"a name twice": {
			yaml: yaml("\n    exclude: [ens4, lan, ens4]"), toml: toml(`exclude = ["ens4", "lan", "ens4"]`),
			refused: `config: duplicate link.direct.exclude entry "ens4"`,
		},
	} {
		for extension, body := range map[string]string{".yaml": test.yaml, ".toml": test.toml} {
			t.Run(name+extension, func(t *testing.T) {
				cfg, err := load(t, extension, body)
				if test.refused != "" {
					if err == nil || !strings.Contains(err.Error(), test.refused) {
						t.Fatalf("the file loads with %v, want %q", err, test.refused)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if got := cfg.Link.Direct.Exclude; !slices.Equal(got, test.want) {
					t.Errorf("the list holds %q, want %q", got, test.want)
				}
			})
		}
	}
}

func TestDirectExcludesByNameAndWildcard(t *testing.T) {
	list := Direct{Exclude: []string{"ens4", "ix*"}}
	for link, want := range map[string]bool{"ens4": true, "ens": false, "ens40": false, "ix": true, "ix0": true, "mix0": false, "": false} {
		if got := list.Excludes(link); got != want {
			t.Errorf("%q is excluded: %t, want %t", link, got, want)
		}
	}
	if (Direct{}).Excludes("ens4") {
		t.Error("no list excludes an interface")
	}
}
