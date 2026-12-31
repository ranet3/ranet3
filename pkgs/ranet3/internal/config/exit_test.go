// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"cmp"
	"errors"
	"fmt"
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

// exitLeaf is a node writing overlay, cap.table and cap.exit in each format, cap.exit's body given as each format spells it
func exitLeaf(format, exit string) (string, string) {
	switch format {
	case "toml":
		return ".toml", "overlay = [\"192.0.2.0/24\", \"3fff::/20\"]\n" + nodeTOML + "[cap.table]\n[cap.exit]\n" + exit
	case "yaml":
		return ".yaml", nodeYAML + "overlay: [192.0.2.0/24, 3fff::/20]\ncap:\n  table: {}\n  exit: " + exit + "\n"
	}
	return ".json", fmt.Sprintf(`{
  "node": "example/laptop",
  "auth": {"keys": ["key.pem"], "trust": "trust.json"},
  "link": {"port": 13000, "endpoints": [{"serial": "0", "family": "ip4"}]},
  "dial": {"to": ["example/gateway"]},
  "overlay": ["192.0.2.0/24", "3fff::/20"],
  "cap": {"table": {}, "exit": %s}
}`, exit)
}

// noneNeedsDefault is the refusal of a file writing fallback = "none" and no default
const noneNeedsDefault = `config: cap.exit fallback = "none" is written and default is absent, so the file chooses no exit for the kill switch: write default = "auto" or a path's name to have both, or remove fallback for direct egress`

type pathlessExit struct {
	fallback              *string
	forward, inbound, lan []string
}

// defaults are the values of default p is read with, "" for an absent one, which a written "none" is refused with
func (p pathlessExit) defaults() []string {
	if p.fallback != nil && *p.fallback == "none" {
		return []string{"auto"}
	}
	return []string{"", "auto"}
}

func (p pathlessExit) block(format, def string) string {
	var fields []string
	add := func(key, value string) {
		if format == "toml" {
			fields = append(fields, key+" = "+value+"\n")
		} else {
			fields = append(fields, fmt.Sprintf("%q: %s", key, value))
		}
	}
	if def != "" {
		add("default", fmt.Sprintf("%q", def))
	}
	if p.fallback != nil {
		add("fallback", fmt.Sprintf("%q", *p.fallback))
	}
	list := func(key string, entries []string) {
		if len(entries) == 0 {
			return
		}
		quoted := make([]string, len(entries))
		for i, entry := range entries {
			quoted[i] = fmt.Sprintf("%q", entry)
		}
		add(key, "["+strings.Join(quoted, ", ")+"]")
	}
	list("forward", p.forward)
	list("inbound", p.inbound)
	list("lan", p.lan)
	if format == "toml" {
		return strings.Join(fields, "")
	}
	return "{" + strings.Join(fields, ", ") + "}"
}

func (p pathlessExit) check(t *testing.T, fallback kernel.Fallback) {
	t.Helper()
	var lan []schema.Prefix
	for _, prefix := range p.lan {
		lan = append(lan, schema.MustPrefix(prefix))
	}
	want := &kernel.ExitMode{Fallback: fallback, Forward: p.forward, Inbound: p.inbound, LAN: lan}
	for _, format := range formats {
		for _, def := range p.defaults() {
			state := cmp.Or(def, "none")
			block := p.block(format, def)
			extension, text := exitLeaf(format, block)
			cfg, err := load(t, extension, text)
			if err != nil {
				t.Fatalf("%s cap.exit %q: %v", format, block, err)
			}
			file := &exitchoice.File{Fallback: p.fallback, Forward: p.forward, Inbound: p.inbound, LAN: lan}
			if def != "" {
				file.Default = &def
			}
			if !reflect.DeepEqual(cfg.Cap.Exit, file) {
				t.Fatalf("%s cap.exit %q read as %+v, want %+v", format, block, cfg.Cap.Exit, file)
			}
			mode, err := cfg.ExitPolicy()
			if err != nil || !reflect.DeepEqual(mode, want) || mode.Refuses() != (fallback == kernel.FallbackNone) {
				t.Fatalf("%s cap.exit %q: written policy %+v, %v, want %+v", format, block, mode, err, want)
			}
			if table := cfg.WrittenTable(); table == nil || table == cfg.Cap.Table || table.Mode() != nil {
				t.Errorf("%s cap.exit %q: want a table copy without a selection, got %+v", format, block, table)
			}
			got, err := cfg.ResolveExit(cfg.Cap.Exit, nil, nil)
			if err != nil || !reflect.DeepEqual(got, exitchoice.Resolution{State: state}) {
				t.Errorf("%s cap.exit %q: got %+v, %v, want %s", format, block, got, err, state)
			}
			if !reflect.DeepEqual(cfg.Cap.Exit, file) {
				t.Errorf("%s cap.exit %q changed to %+v", format, block, cfg.Cap.Exit)
			}
		}
	}
}

func (p pathlessExit) refused(t *testing.T, name, want string) {
	t.Helper()
	for _, format := range formats {
		for _, def := range p.defaults() {
			block := p.block(format, def)
			extension, text := exitLeaf(format, block)
			_, err := load(t, extension, text)
			if err == nil || err.Error() != want {
				t.Errorf("%s in %s cap.exit %q was refused with %v, want %q", name, format, block, err, want)
			}
			if strings.Contains(want, "syntax error in pattern") && !errors.Is(err, path.ErrBadPattern) {
				t.Errorf("%s cap.exit %q: %v does not wrap path.ErrBadPattern", format, block, err)
			}
		}
	}
}

func TestExitReadsAlikeInEveryFormat(t *testing.T) {
	for _, c := range []struct {
		format, bare, forwarding string
	}{
		{"toml", "", "forward = [\"docker0\", \"br-*\"]\n"},
		{"yaml", "{}", "{forward: [docker0, \"br-*\"]}"},
		{"json", "{}", `{"forward": ["docker0", "br-*"]}`},
	} {
		t.Run(c.format, func(t *testing.T) {
			for body, want := range map[string][]string{c.bare: nil, c.forwarding: {"docker0", "br-*"}} {
				extension, text := exitLeaf(c.format, body)
				cfg, err := load(t, extension, text)
				if err != nil {
					t.Fatal(err)
				}
				if cfg.Cap.Exit == nil || !slices.Equal(cfg.Cap.Exit.Forward, want) {
					t.Errorf("cap.exit %q read as %+v, want forward %v", body, cfg.Cap.Exit, want)
				}
				mode, err := cfg.ExitPolicy()
				if err != nil || mode == nil || !slices.Equal(mode.Forward, want) || mode.Fallback != kernel.FallbackNone || !mode.Refuses() || mode.Inbound != nil || mode.LAN != nil {
					t.Errorf("cap.exit %q: written policy %+v, %v", body, mode, err)
				}
				if got, err := cfg.ResolveExit(cfg.Cap.Exit, nil, nil); err != nil || got.State != "none" {
					t.Errorf("cap.exit %q: got %+v, %v, want none", body, got, err)
				}
			}
			extension, text := exitLeaf(c.format, c.bare)
			remove := map[string]string{"toml": "[cap.exit]\n", "yaml": "  exit: {}\n", "json": `, "exit": {}`}
			cfg, err := load(t, extension, strings.Replace(text, remove[c.format], "", 1))
			if err != nil {
				t.Fatal(err)
			}
			if mode, err := cfg.ExitPolicy(); err != nil || mode != nil || cfg.Cap.Exit != nil {
				t.Errorf("absent cap.exit: file %+v, policy %+v, %v", cfg.Cap.Exit, mode, err)
			}
			if table := cfg.WrittenTable(); table == nil || table.Mode() != nil {
				t.Errorf("absent cap.exit: want a table without a mode, got %+v", table)
			}
			auto := exitchoice.Choice{Kind: "auto"}
			if err := cfg.CheckExitRequest(cfg.Cap.Exit, auto, false); err == nil || err.Error() != "missing exit block" {
				t.Errorf("auto without cap.exit: got %v, want missing exit block", err)
			}
			for _, saved := range []*exitchoice.Choice{nil, &auto} {
				if got, err := cfg.ResolveExit(cfg.Cap.Exit, saved, nil); err != nil || got.State != "off" {
					t.Errorf("absent cap.exit with saved %+v: got %+v, %v, want off", saved, got, err)
				}
			}
		})
	}
}

// exitLeafBody is exitLeaf's file alone
func exitLeafBody(format, exit string) string {
	_, body := exitLeaf(format, exit)
	return body
}

func TestExitRefusalsReachTheLoader(t *testing.T) {
	const (
		noTable   = "config: cap.exit is written and cap.table is absent, so no reconciler makes the mode"
		noOverlay = "config: cap.exit is written and overlay is absent, so the mode cannot tell the mesh's addresses from the uplink's: write overlay with the prefixes the mesh numbers its nodes from"
	)
	for _, c := range []struct {
		format                 string
		dropTable, dropOverlay func(string) string
	}{
		{
			"toml",
			func(body string) string { return strings.Replace(body, "[cap.table]\n", "", 1) },
			func(body string) string {
				return strings.Replace(body, "overlay = [\"192.0.2.0/24\", \"3fff::/20\"]\n", "", 1)
			},
		},
		{
			"yaml",
			func(body string) string { return strings.Replace(body, "  table: {}\n", "", 1) },
			func(body string) string {
				return strings.Replace(body, "overlay: [192.0.2.0/24, 3fff::/20]\n", "", 1)
			},
		},
		{
			"json",
			func(body string) string { return strings.Replace(body, `"table": {}, `, "", 1) },
			func(body string) string {
				return strings.Replace(body, `"overlay": ["192.0.2.0/24", "3fff::/20"],`, "", 1)
			},
		},
	} {
		t.Run(c.format, func(t *testing.T) {
			path := `{"paths": {"west": ["3fff:b:0:306::3"]}}`
			if c.format == "toml" {
				path = "paths.west = [\"3fff:b:0:306::3\"]\n"
			}
			for def, block := range map[string]string{
				"": pathlessExit{}.block(c.format, ""), "auto": pathlessExit{}.block(c.format, "auto"), "none beside a path": path,
			} {
				extension, body := exitLeaf(c.format, block)
				if _, err := load(t, extension, body); err != nil && block != path {
					t.Fatalf("default %q with table and overlay: %v", def, err)
				} else if block == path && (err == nil || !strings.Contains(err.Error(), "needs cap.segment source")) {
					t.Fatalf("a path with table and overlay and no source was refused with %v", err)
				}
				for name, refused := range map[string]struct{ body, says string }{
					"no cap.table": {c.dropTable(body), noTable},
					"no overlay":   {c.dropOverlay(body), noOverlay},
					"neither":      {c.dropOverlay(c.dropTable(body)), noTable},
				} {
					if _, err := load(t, extension, refused.body); err == nil || err.Error() != refused.says {
						t.Errorf("%s with default %q was refused with %v, want %q", name, def, err, refused.says)
					}
				}
			}
		})
	}
}

// An exit is refused a block with no fallback or with auto, for each reason it is one, and takes one that writes uplink alone
func TestExitBlockOnAnExit(t *testing.T) {
	const refusal = `config: this node is an exit (%s), and %s: an exit takes cap.exit only on Linux and only to send the connections it opens itself over a path, with fallback = "uplink" written and without default = "auto", forward, inbound, lan or cap.table.sourced`
	uplink := "uplink"
	for _, c := range []struct {
		reason, clause      string
		toml, yaml, jsonish string
	}{
		{
			"an advertised default", "cap.egress advertises 0.0.0.0/0",
			"\n[cap.egress]\nadvertise = [\"0.0.0.0/0\"]\n",
			"{}\n  egress: {advertise: [0.0.0.0/0]}",
			`{}, "egress": {"advertise": ["0.0.0.0/0"]}`,
		},
		{
			"an announcement that counts as a default", "cap.route announces 2000::/3, which counts as a default",
			"\n[cap.route]\nannounce = [\"2000::/3\"]\n",
			"{}\n  route: {announce: [\"2000::/3\"]}",
			`{}, "route": {"announce": ["2000::/3"]}`,
		},
		{
			"an egress segment", "cap.segment local 3fff:b:0:306::3 delivers to egress",
			"\n[cap.egress]\n[[cap.segment.local]]\nsid = \"3fff:b:0:306::3\"\nbehavior = \"End.DT46\"\ndeliver = \"egress\"\nallow = [\"192.0.2.0/24\", \"3fff:a::/36\"]\n",
			"{}\n  egress: {}\n  segment:\n    local:\n      - {sid: \"3fff:b:0:306::3\", behavior: End.DT46, deliver: egress, allow: [192.0.2.0/24, \"3fff:a::/36\"]}",
			`{}, "egress": {}, "segment": {"local": [{"sid": "3fff:b:0:306::3", "behavior": "End.DT46", "deliver": "egress", "allow": ["192.0.2.0/24", "3fff:a::/36"]}]}`,
		},
	} {
		for format, body := range map[string]string{"toml": c.toml, "yaml": c.yaml, "json": c.jsonish} {
			for _, written := range []struct {
				exit      pathlessExit
				def, what string
			}{
				{pathlessExit{}, "", "cap.exit writes no fallback"},
				{pathlessExit{}, "auto", "cap.exit writes no fallback"},
				{pathlessExit{fallback: &uplink}, "auto", `cap.exit writes default = "auto"`},
				{pathlessExit{fallback: &uplink}, "", ""},
			} {
				block := written.exit.block(format, written.def)
				extension, text := exitLeaf(format, block+strings.TrimPrefix(body, "{}"))
				_, err := load(t, extension, text)
				if written.what == "" {
					if err != nil {
						t.Errorf("cap.exit %q beside %s in %s was refused with %v, want it taken", block, c.reason, format, err)
					}
					continue
				}
				if want := fmt.Sprintf(refusal, c.clause, written.what); err == nil || err.Error() != want {
					t.Errorf("cap.exit %q beside %s in %s was refused with %v, want %q", block, c.reason, format, err, want)
				}
			}
		}
	}
}

func TestExitForwardRefusesWhatNamesNoLink(t *testing.T) {
	forward := func(entry string) pathlessExit {
		return pathlessExit{forward: []string{"docker0", entry}}
	}
	for entry, says := range map[string]string{
		"":              "kernel: cap.exit forward holds an empty entry, which names no link",
		"br-[a":         `kernel: cap.exit forward "br-[a": syntax error in pattern`,
		`eth\`:          `kernel: cap.exit forward "eth\\": syntax error in pattern`,
		"[]":            `kernel: cap.exit forward "[]": syntax error in pattern`,
		"[a-]":          `kernel: cap.exit forward "[a-]": syntax error in pattern`,
		kernel.Loopback: "kernel: cap.exit forward " + kernel.Loopback + " is the loopback link, whose traffic is the host's own and follows the mode already",
	} {
		forward(entry).refused(t, "forward", says)
	}
	for _, entry := range []string{"abcdefghijklmno", "docker*", "br-?", "[a-c]x", "[^a]*", "lo*", `eth\0`, "veth.1"} {
		forward(entry).check(t, kernel.FallbackNone)
	}
}

// A file that writes fallback = "none" and no default is refused, whatever else its block holds. With a default, or with
// fallback left out, the same block loads.
func TestWrittenNoneNeedsADefault(t *testing.T) {
	none := "none"
	for _, block := range []pathlessExit{
		{},
		{forward: []string{"docker0"}, inbound: []string{"22/tcp"}, lan: []string{"198.51.100.0/24"}},
	} {
		written := block
		written.fallback = &none
		for _, format := range formats {
			extension, text := exitLeaf(format, written.block(format, ""))
			if _, err := load(t, extension, text); err == nil || err.Error() != noneNeedsDefault {
				t.Errorf("%s cap.exit %q was refused with %v, want %q", format, written.block(format, ""), err, noneNeedsDefault)
			}
		}
		written.check(t, kernel.FallbackNone)
		block.check(t, kernel.FallbackNone)
	}
}

func TestFallbackAndInboundReadAlikeInEveryFormat(t *testing.T) {
	none, uplink := "none", "uplink"
	pathlessExit{}.check(t, kernel.FallbackNone)
	pathlessExit{fallback: &none}.check(t, kernel.FallbackNone)
	pathlessExit{fallback: &uplink}.check(t, kernel.FallbackUplink)
	for _, fallback := range []*string{nil, &none} {
		pathlessExit{
			fallback: fallback,
			forward:  []string{"docker0", "br-*"},
			inbound:  []string{"60000-61000/udp", "22/tcp"},
			lan:      []string{"2001:db8:a::/64", "198.51.100.0/24"},
		}.check(t, kernel.FallbackNone)
	}
	for format, body := range map[string]string{
		"toml": "default = \"auto\"\nfallback = \"none\"\ninbound = [\"60000-61000/udp\", \"22/tcp\"]\nlan = [\"2001:db8:a::/64\", \"198.51.100.0/24\"]\n",
		"yaml": `{default: auto, fallback: none, inbound: [60000-61000/udp, 22/tcp], lan: ["2001:db8:a::/64", 198.51.100.0/24]}`,
		"json": `{"default": "auto", "fallback": "none", "inbound": ["60000-61000/udp", "22/tcp"], "lan": ["2001:db8:a::/64", "198.51.100.0/24"]}`,
	} {
		extension, text := exitLeaf(format, body)
		cfg, err := load(t, extension, text)
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		mode, err := cfg.ExitPolicy()
		if err != nil || mode == nil || mode.Fallback != kernel.FallbackNone || !mode.Refuses() || !slices.Equal(mode.Inbound, []string{"60000-61000/udp", "22/tcp"}) ||
			!slices.Equal(mode.LAN, []schema.Prefix{schema.MustPrefix("2001:db8:a::/64"), schema.MustPrefix("198.51.100.0/24")}) {
			t.Fatalf("%s: cap.exit %s: written policy %+v, %v", format, body, mode, err)
		}
		if got, err := cfg.ResolveExit(cfg.Cap.Exit, nil, nil); err != nil || got.State != "auto" {
			t.Errorf("%s: cap.exit %s: got %+v, %v, want auto", format, body, got, err)
		}
		if normal := mode.Normalized().Inbound; !slices.Equal(normal, []string{"22/tcp", "60000-61000/udp"}) {
			t.Errorf("%s: inbound normalized to %q", format, normal)
		}
		if normal := mode.Normalized().LAN; !slices.Equal(normal, []schema.Prefix{schema.MustPrefix("198.51.100.0/24"), schema.MustPrefix("2001:db8:a::/64")}) {
			t.Errorf("%s: lan normalized to %v", format, normal)
		}
	}
}

func TestExitChoiceLeavesPolicyIntact(t *testing.T) {
	none := "none"
	for _, format := range formats {
		for _, c := range []struct {
			def            string
			fallback       *string
			state, refusal string
		}{
			{"", nil, "none", "no exit default configured"},
			{"auto", &none, "auto", ""},
		} {
			policy := pathlessExit{fallback: c.fallback, inbound: []string{"22/tcp"}}
			extension, text := exitLeaf(format, policy.block(format, c.def))
			cfg, err := load(t, extension, text)
			if err != nil {
				t.Fatal(err)
			}
			check := func(saved *exitchoice.Choice, state, reason string) {
				t.Helper()
				got, err := cfg.ResolveExit(cfg.Cap.Exit, saved, nil)
				if err != nil || got.State != state || got.Reason != reason || got.Name != "" || len(got.SIDs) != 0 {
					t.Errorf("%s default %q, saved %+v: got %+v, %v, want %s %q", format, c.def, saved, got, err, state, reason)
				}
			}
			check(nil, c.state, "")
			for _, choice := range []exitchoice.Choice{{Kind: "auto"}, {Kind: "clear"}} {
				if err := cfg.CheckExitRequest(cfg.Cap.Exit, choice, false); err != nil {
					t.Fatalf("%s default %q: %s refused: %v", format, c.def, choice.Kind, err)
				}
			}
			check(&exitchoice.Choice{Kind: "auto"}, "auto", "")
			missing := exitchoice.Choice{Kind: "path", Name: "Main"}
			if err := cfg.CheckExitRequest(cfg.Cap.Exit, missing, false); err == nil || err.Error() != `path "Main": undefined path` {
				t.Errorf("%s default %q: undefined path request returned %v", format, c.def, err)
			}
			check(&missing, "held", "path no longer defined")
			check(&exitchoice.Choice{Kind: "clear"}, "none", "")
			err = cfg.CheckExitRequest(cfg.Cap.Exit, exitchoice.Choice{}, true)
			if (err == nil) != (c.refusal == "") || err != nil && err.Error() != c.refusal {
				t.Errorf("%s default %q: use default returned %v, want %q", format, c.def, err, c.refusal)
			}
			check(nil, c.state, "")
			mode, err := cfg.ExitPolicy()
			if err != nil || mode == nil || mode.Fallback != kernel.FallbackNone || !slices.Equal(mode.Inbound, []string{"22/tcp"}) {
				t.Errorf("%s default %q: written policy after choices %+v, %v", format, c.def, mode, err)
			}
		}
	}
}

func TestFallbackAndInboundRefusals(t *testing.T) {
	inbound := func(fallback string, entries ...string) pathlessExit {
		return pathlessExit{fallback: &fallback, inbound: entries}
	}
	const notNone = `kernel: cap.exit inbound lists the services that answer beyond the LAN while fallback = "none" refuses the rest, and fallback is not "none": write fallback = "none" and default, or remove inbound`
	for name, refused := range map[string]struct {
		body pathlessExit
		says string
	}{
		"fallback lan":            {inbound("lan"), `kernel: cap.exit fallback "lan" is neither "uplink" nor "none"`},
		"fallback off its values": {inbound("None"), `kernel: cap.exit fallback "None" is neither "uplink" nor "none"`},
		"fallback empty":          {inbound(""), "cap.exit: fallback is empty"},
		"empty with inbound":      {inbound("", "22/tcp"), "cap.exit: fallback is empty"},
		"under uplink":            {inbound("uplink", "22/tcp"), notNone},
		"no protocol":             {inbound("none", "22"), `kernel: cap.exit inbound "22" is not <port>/<protocol> or <first>-<last>/<protocol>`},
		"icmp":                    {inbound("none", "8/icmp"), `kernel: cap.exit inbound "8/icmp" names the protocol "icmp", where inbound takes tcp or udp`},
		"protocol in capitals":    {inbound("none", "22/TCP"), `kernel: cap.exit inbound "22/TCP" names the protocol "TCP", where inbound takes tcp or udp`},
		"empty protocol":          {inbound("none", "22/"), `kernel: cap.exit inbound "22/" names the protocol "", where inbound takes tcp or udp`},
		"port 0":                  {inbound("none", "0/udp"), `kernel: cap.exit inbound "0/udp" names port 0, which no service listens on`},
		"range from port 0":       {inbound("none", "0-10/tcp"), `kernel: cap.exit inbound "0-10/tcp" names port 0, which no service listens on`},
		"past 65535":              {inbound("none", "65536/tcp"), `kernel: cap.exit inbound "65536/tcp" is not <port>/<protocol> or <first>-<last>/<protocol>, each port from 1 to 65535`},
		"no port":                 {inbound("none", "/tcp"), `kernel: cap.exit inbound "/tcp" is not <port>/<protocol> or <first>-<last>/<protocol>, each port from 1 to 65535`},
		"open range":              {inbound("none", "22-/tcp"), `kernel: cap.exit inbound "22-/tcp" is not <port>/<protocol> or <first>-<last>/<protocol>, each port from 1 to 65535`},
		"signed":                  {inbound("none", "+22/tcp"), `kernel: cap.exit inbound "+22/tcp" is not <port>/<protocol> or <first>-<last>/<protocol>, each port from 1 to 65535`},
		"spaced":                  {inbound("none", "22 /tcp"), `kernel: cap.exit inbound "22 /tcp" is not <port>/<protocol> or <first>-<last>/<protocol>, each port from 1 to 65535`},
		"a name":                  {inbound("none", "ssh/tcp"), `kernel: cap.exit inbound "ssh/tcp" is not <port>/<protocol> or <first>-<last>/<protocol>, each port from 1 to 65535`},
		"downward":                {inbound("none", "61000-60000/udp"), `kernel: cap.exit inbound "61000-60000/udp" runs from 61000 down to 60000: write the lower port first`},
		"twice":                   {inbound("none", "22/tcp", "53/udp", "22/tcp"), `kernel: cap.exit inbound "22/tcp" is written twice, the second time as "22/tcp"`},
		"twice as a range":        {inbound("none", "22/tcp", "22-22/tcp"), `kernel: cap.exit inbound "22/tcp" is written twice, the second time as "22-22/tcp"`},
	} {
		refused.body.refused(t, name, refused.says)
	}
	for _, entries := range [][]string{
		{"22/tcp"},
		{"1/tcp", "65535/udp", "1-65535/udp"},
		{"22/tcp", "22/udp"},
		{"20-30/tcp", "25/tcp", "31-40/tcp"},
	} {
		pathlessExit{inbound: entries}.check(t, kernel.FallbackNone)
		inbound("none", entries...).check(t, kernel.FallbackNone)
	}
}

func TestExitPolicyReturnsNoPartialMode(t *testing.T) {
	cfg, err := loadTOML(t, exitLeafBody("toml", "inbound = ['22/tcp']\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Cap.Exit == nil || cfg.Cap.Exit.Fallback != nil {
		t.Fatalf("want cap.exit with fallback omitted, got %+v", cfg.Cap.Exit)
	}
	for _, c := range []struct{ fallback, want string }{
		{"", "cap.exit: fallback is empty"},
		{"None", `kernel: cap.exit fallback "None" is neither "uplink" nor "none"`},
	} {
		cfg.Cap.Exit.Fallback = &c.fallback
		if err := cfg.Validate(); err == nil || err.Error() != c.want {
			t.Errorf("Validate with fallback %q: got %v, want %q", c.fallback, err, c.want)
		}
		if mode, err := cfg.ExitPolicy(); mode != nil || err == nil || err.Error() != c.want {
			t.Errorf("ExitPolicy with fallback %q: got %+v, %v, want nil, %q", c.fallback, mode, err, c.want)
		}
		cfg.Cap.Exit.Fallback = nil
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		if mode, err := cfg.ExitPolicy(); err != nil || mode == nil || mode.Fallback != kernel.FallbackNone || !slices.Equal(mode.Inbound, []string{"22/tcp"}) {
			t.Fatalf("restored policy: got %+v, %v", mode, err)
		}
	}
}

func TestLANRefusals(t *testing.T) {
	lan := func(fallback string, entries ...string) pathlessExit {
		return pathlessExit{fallback: &fallback, lan: entries}
	}
	const notNone = `kernel: cap.exit lan lists the connected networks that count as the LAN while fallback = "none" refuses the rest, and fallback is not "none": write fallback = "none" and default, or remove lan`
	const captures = "counts as capturing the machine, so it would let the host's traffic leave by the uplink as a default does"
	lan("uplink", "198.51.100.0/24").refused(t, "under uplink", notNone)
	for _, format := range formats {
		for _, def := range []string{"", "auto"} {
			extension, text := exitLeaf(format, lan("none", "198.51.100.0").block(format, def))
			if _, err := load(t, extension, text); err == nil || !strings.Contains(err.Error(), `ParsePrefix("198.51.100.0")`) {
				t.Errorf("%s default %q: malformed LAN prefix was refused with %v", format, def, err)
			}
		}
	}
	for name, refused := range map[string]struct {
		body pathlessExit
		says string
	}{
		"host bits":            {lan("none", "198.51.100.1/24"), "kernel: cap.exit lan 198.51.100.1/24 has bits set below its prefix length"},
		"IPv4 as IPv6":         {lan("none", "::ffff:198.51.100.0/120"), "kernel: cap.exit lan ::ffff:198.51.100.0/120 is an IPv4 prefix written as IPv6, so write it as 198.51.100.0/24"},
		"twice":                {lan("none", "198.51.100.0/24", "2001:db8:a::/64", "198.51.100.0/24"), "kernel: cap.exit lan 198.51.100.0/24 is written twice"},
		"inside the overlay":   {lan("none", "192.0.2.128/25"), "config: cap.exit lan 192.0.2.128/25 overlaps overlay 192.0.2.0/24, whose destinations the mesh carries whatever the LAN holds"},
		"holding the overlay":  {lan("none", "3ff0::/12"), "config: cap.exit lan 3ff0::/12 overlaps overlay 3fff::/20, whose destinations the mesh carries whatever the LAN holds"},
		"half a split default": {lan("none", "0.0.0.0/1"), "config: cap.exit lan 0.0.0.0/1 " + captures},
		"short of the floor":   {lan("none", "198.0.0.0/7"), "config: cap.exit lan 198.0.0.0/7 " + captures},
		"IPv6 short of floor":  {lan("none", "2000::/15"), "config: cap.exit lan 2000::/15 " + captures},
		"the unspecified /24":  {lan("none", "0.0.0.0/24"), "config: cap.exit lan 0.0.0.0/24 " + captures},
	} {
		refused.body.refused(t, name, refused.says)
		pathlessExit{lan: refused.body.lan}.refused(t, name, refused.says)
	}
	for _, entries := range [][]string{
		{"198.51.100.0/24"},
		{"198.0.0.0/8", "2001::/16"},
		{"192.0.3.0/24", "3fff:1000::/20"},
		{"198.51.100.0/24", "198.51.100.0/25", "2001:db8:a::/64"},
	} {
		pathlessExit{lan: entries}.check(t, kernel.FallbackNone)
		lan("none", entries...).check(t, kernel.FallbackNone)
	}
}
