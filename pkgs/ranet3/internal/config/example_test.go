// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"ranet3.com/pkgs/ranet3/ike"
	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/egress"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

// The three shipped examples, one per extension a configuration may carry. An
// operator copies one of them, so a change to how a field is spelled is
// checked against the file they will copy rather than against a fixture
// written next to the change.
var examples = map[string]struct {
	path string
	// commented matches every optional line in the file. Profile markers in
	// the examples distinguish a node offering an exit from one using it.
	// Both profiles together must enable every line this selector matches.
	commented *regexp.Regexp
	enabled   string
}{
	"toml": {
		path:      filepath.Join("..", "..", "examples", "config.toml"),
		commented: regexp.MustCompile(`(?m)^# ((?:\[|\]|[a-z_][a-z0-9_]* = |"[^"]*" = |  ).*)$`),
		enabled:   `${1}`,
	},
	"yaml": {
		path:      filepath.Join("..", "..", "examples", "config.yaml"),
		commented: regexp.MustCompile(`(?m)^([ ]*)# ([ ]*(?:[a-z_][a-z0-9_]*:|-[ ]).*)$`),
		enabled:   `${1}${2}`,
	},
	"json": {path: filepath.Join("..", "..", "examples", "config.json")},
}

// A format without comments has no optional profile variants to enable.
var uncommentable = map[string]bool{"json": true}

var yamlOptionalCap = regexp.MustCompile(`^#   [a-z_]+:`)

type exampleProfile string

const (
	exampleOffer exampleProfile = "offer-only"
	exampleUse   exampleProfile = "use-only"
)

// readExample leaves the shipped file alone with no profile. Otherwise it
// removes the existing optional marker for every line compatible with profile.
func readExample(t *testing.T, name string, profile exampleProfile) string {
	t.Helper()
	body, _ := profileExample(t, name, profile)
	return body
}

func profileExample(t *testing.T, name string, profile exampleProfile) (string, []bool) {
	t.Helper()
	example := examples[name]
	body, err := os.ReadFile(example.path)
	if err != nil {
		t.Fatalf("read the example: %v", err)
	}
	if profile == "" {
		return string(body), nil
	}
	lines := strings.SplitAfter(string(body), "\n")
	enabled := make([]bool, len(lines))
	group := exampleProfile("")
	for i, line := range lines {
		if strings.HasPrefix(line, "# [cap.") || strings.HasPrefix(line, "# [[cap.") ||
			name == "yaml" && yamlOptionalCap.MatchString(line) {
			group = ""
			switch {
			case strings.Contains(line, "# offer-only"):
				group = exampleOffer
			case strings.Contains(line, "# use-only"):
				group = exampleUse
			}
		}
		if !example.commented.MatchString(line) {
			continue
		}
		if group != "" && group != profile || strings.Contains(line, "# offer-only") && profile != exampleOffer ||
			strings.Contains(line, "# use-only") && profile != exampleUse {
			continue
		}
		lines[i] = example.commented.ReplaceAllString(line, example.enabled)
		enabled[i] = true
	}
	return strings.Join(lines, ""), enabled
}

// Each annotated choice is loaded with every compatible option, including an
// exit node and a node using an exit. No optional line may escape both profiles.
func TestShippedExamplesParse(t *testing.T) {
	for name := range examples {
		variants := map[string]string{"shipped": readExample(t, name, "")}
		if !uncommentable[name] {
			offer, offered := profileExample(t, name, exampleOffer)
			use, used := profileExample(t, name, exampleUse)
			variants["offering an exit"] = offer
			variants["using an exit"] = use
			for i, line := range strings.SplitAfter(variants["shipped"], "\n") {
				if examples[name].commented.MatchString(line) && !offered[i] && !used[i] {
					t.Errorf("%s optional line %d is enabled in neither profile: %s", name, i+1, line)
				}
			}
		}
		for which, variant := range variants {
			t.Run(name+" "+which, func(t *testing.T) {
				cfg, err := load(t, "."+name, variant)
				if err != nil {
					t.Fatalf("the example no longer loads: %v", err)
				}
				switch which {
				case "shipped":
					if len(cfg.Auth.Revoked) != 0 {
						t.Fatalf("shipped example revokes %d authority keys", len(cfg.Auth.Revoked))
					}
					if !reflect.DeepEqual(cfg.Cap, Caps{}) {
						t.Fatalf("shipped example activates capabilities: %+v", cfg.Cap)
					}
					if cfg.Border() != nil {
						t.Fatal("shipped example enables the antispoof filter through overlay")
					}
				case "offering an exit":
					if cfg.Cap.Egress == nil || cfg.Cap.Exit != nil {
						t.Fatalf("offering profile has egress %v and exit mode %v", cfg.Cap.Egress, cfg.Cap.Exit)
					}
				case "using an exit":
					file := cfg.Cap.Exit
					if file == nil || cfg.Cap.Egress != nil {
						t.Fatalf("using profile has egress %v and exit file %+v", cfg.Cap.Egress, file)
					}
					if file.Fallback == nil || *file.Fallback != string(kernel.FallbackNone) {
						t.Fatal("using profile must explicitly set fallback to none")
					}
					if file.Default == nil || *file.Default != "Main" {
						t.Fatal("using profile must name Main as the default exit path")
					}
					sid := netip.MustParseAddr("3fff:b:0:206::3")
					path := file.Paths["Main"]
					if len(file.Paths) != 1 || len(path) != 1 || path[0].Addr != sid {
						t.Fatalf("using profile has paths %v, want only Main with SID %s", file.Paths, sid)
					}
					got, err := cfg.ResolveExit(cfg.Cap.Exit, nil, nil)
					if err != nil {
						t.Fatalf("resolve using profile: %v", err)
					}
					if got.State != "path" || got.Name != "Main" || got.Reason != "" ||
						len(got.SIDs) != 1 || got.SIDs[0] != sid {
						t.Fatalf("using profile resolved to %+v, want path Main with SID %s", got, sid)
					}
				}
				if which == "shipped" && (len(cfg.Auth.Authority) != 1 || cfg.Auth.Authority[0] != testAuthority ||
					cfg.Auth.Trust != "/etc/ranet3/trust.cose") {
					t.Fatalf("shipped example needs the synthetic authority and signed document: %+v", cfg.Auth)
				}
			})
		}
	}
}

// An example writes an option beside the value the node runs without it.
// The offering profile includes the documented defaults of cap.table,
// cap.egress and cap.crypto, even when another profile uses an exit instead.
func TestExamplesDocumentTheDefaultsTheNodeRuns(t *testing.T) {
	for name := range examples {
		if uncommentable[name] {
			continue
		}
		t.Run(name, func(t *testing.T) {
			cfg, err := load(t, "."+name, readExample(t, name, exampleOffer))
			if err != nil {
				t.Fatalf("the example with its options on does not load: %v", err)
			}
			if cfg.Cap.Table == nil || cfg.Cap.Crypto == nil || cfg.Cap.Crypto.IKE.Cipher == nil || cfg.Cap.Crypto.IKE.PRF == nil ||
				cfg.Cap.Crypto.IKE.Kex == nil || cfg.Cap.Crypto.ESP.Cipher == nil || cfg.Cap.Egress == nil {
				t.Fatalf("the example documents no cap.table, no cap.crypto or not its lists, or no cap.egress, so this measures nothing: %+v", cfg.Cap)
			}
			suites, err := cfg.Crypto().Suites()
			if err != nil {
				t.Fatal(err)
			}
			table, unwritten := cfg.Cap.Table, kernel.Table{}.Normalized()
			for what, pair := range map[string][2]any{
				"link.mtu":            {cfg.Link.SessionMTU(), Link{}.SessionMTU()},
				"cap.babel":           {cfg.Babel().Effective(), babel.Config{}.Effective()},
				"cap.table reconcile": {table.Reconcile, unwritten.Reconcile},
				"cap.table grace":     {table.Grace, unwritten.Grace},
				"cap.egress share":    {cfg.Cap.Egress.Share, egress.Egress{}.Normalized().Share},
				"cap.crypto replay":   {cfg.Crypto().ReplayWindow(), ike.Crypto{}.ReplayWindow()},
				"cap.crypto lists":    {strings.Join(ike.Suites{}.Changed(suites), " "), ""},
			} {
				if pair[0] != pair[1] {
					t.Errorf("the example writes %s as %v and a node that leaves it out runs %v", what, pair[0], pair[1])
				}
			}
		})
	}
}

// Every auth.aliases table an example documents holds its entry once enabled.
// A TOML key that needs quotes must load with its table in the offering profile.
func TestExamplesDocumentEveryAliasTable(t *testing.T) {
	for name := range examples {
		if uncommentable[name] {
			continue
		}
		t.Run(name, func(t *testing.T) {
			cfg, err := load(t, "."+name, readExample(t, name, exampleOffer))
			if err != nil {
				t.Fatalf("the example with its options on does not load: %v", err)
			}
			aliases := cfg.Auth.Aliases
			for table, entries := range map[string]int{
				"remote.ip": len(aliases.Remote.IP), "remote.fqdn": len(aliases.Remote.FQDN), "remote.email": len(aliases.Remote.Email),
				"remote.keyid": len(aliases.Remote.KeyID), "local": len(aliases.Local),
			} {
				if entries == 0 {
					t.Errorf("auth.aliases.%s holds no entry with the example's options on", table)
				}
			}
		})
	}
}

// All three examples describe one node, so an operator picking any extension
// gets the same daemon. Only the files' own contents differ: the toml one
// carries the documentation and the other two are the short form, so the
// comparison is on what all of them write.
func TestShippedExamplesAgreeOnTheNode(t *testing.T) {
	loaded := make(map[string]*Config, len(examples))
	for name, example := range examples {
		body, err := os.ReadFile(example.path)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := load(t, "."+name, string(body))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		loaded[name] = cfg
	}
	// Compared whole rather than field by field. Counting two slices let the
	// toml example ship a live "::/0 from 2001:db8:1::/48" while the yaml one
	// announced a single address, so copying the annotated reference started a
	// node claiming to be an exit.
	//
	// The toml file is the reference because it is the annotated one, so a
	// mismatch reads as the shorter file having drifted from it.
	reference := loaded["toml"]
	for name, cfg := range loaded {
		if name == "toml" {
			continue
		}
		if !reflect.DeepEqual(reference, cfg) {
			t.Errorf("the toml and %s examples describe different nodes:\ntoml %s\n%s %s",
				name, rendered(t, reference), name, rendered(t, cfg))
		}
	}
	// Neither of them is an exit. The reference is the ordinary case, and an
	// exit is described in prose beside the line it would change.
	for name, cfg := range loaded {
		for _, announced := range cfg.Routes().Announce {
			if announced.From.IsValid() {
				t.Errorf("the %s example announces %s, so copying it starts an exit node", name, announced)
			}
		}
	}
}

// A .json file goes to the YAML decoder, which accepts a great deal that JSON
// does not. So every other check in this file would pass on an examples
// config.json holding plain YAML, while jq, a control plane and anything else
// an operator points at the file would refuse it.
func TestShippedJSONExampleIsJSONAndNotOnlyYAML(t *testing.T) {
	body, err := os.ReadFile(examples["json"].path)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]json.RawMessage
	if err := json.Unmarshal(body, &document); err != nil {
		t.Errorf("the json example is not valid json: %v", err)
	}
}

// rendered puts a configuration back into the file's own spelling, so a
// mismatch above reads as the two files rather than as two struct dumps full
// of pointers.
func rendered(t *testing.T, cfg *Config) string {
	t.Helper()
	body, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return "\n" + string(body)
}

// The integration harness writes sub-second intervals, which is the one
// spelling this file accepts that the examples do not use, so it is checked
// against the example rather than against a fixture of its own.
func TestExampleTakesTheIntervalsTheHarnessWrites(t *testing.T) {
	body := readExample(t, "yaml", exampleOffer)
	rewritten := strings.NewReplacer("hello: 4s", "hello: 500ms", "update: 16s", "update: 1s").Replace(body)
	if rewritten == body {
		t.Fatal("the example no longer spells the intervals the way this test rewrites")
	}
	cfg, err := loadYAML(t, rewritten)
	if err != nil {
		t.Fatalf("the sub-second spelling the integration test uses was refused: %v", err)
	}
	if cfg.Babel().HelloInterval() != 500*time.Millisecond {
		t.Errorf("hello parsed as %v", cfg.Babel().HelloInterval())
	}

	// Every other duration in this file takes a bare zero for "leave the
	// default alone", and the two decoders have to agree about that too.
	zeroed := strings.Replace(body, "hello: 4s", "hello: 0", 1)
	cfg, err = loadYAML(t, zeroed)
	if err != nil {
		t.Fatalf("a zero interval was refused: %v", err)
	}
	if cfg.Babel().Hello != 0 {
		t.Errorf("a zero interval parsed as %v", cfg.Babel().Hello)
	}

	// A duration is a scalar. Reading Value off a mapping or a sequence gives
	// the empty string, and `invalid duration ""` names neither the line nor
	// what was written there.
	sequence := strings.Replace(body, "hello: 4s", "hello: [4s]", 1)
	_, err = loadYAML(t, sequence)
	if err == nil {
		t.Fatal("a sequence was accepted as a duration")
	}
	if !strings.Contains(err.Error(), "a sequence") {
		t.Errorf("the error reads %q, which does not say what was written instead", err)
	}
}
