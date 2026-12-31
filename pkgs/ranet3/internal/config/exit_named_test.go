// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
)

type namedPathNode struct {
	addresses, overlay []string
	source             string
	local, path        []string
}

func namedPathFixture(path ...string) namedPathNode {
	return namedPathNode{
		addresses: []string{"192.0.2.2/24", "2001:db8::2/64", "3fff::2/20"},
		overlay:   []string{"192.0.2.0/24", "3fff::/20"},
		path:      path,
	}
}

func (n namedPathNode) file(format string) (string, string) {
	list := func(entries []string, quote string) string {
		quoted := make([]string, len(entries))
		for i, entry := range entries {
			quoted[i] = quote + entry + quote
		}
		return "[" + strings.Join(quoted, ", ") + "]"
	}
	switch format {
	case "toml":
		body := "overlay = " + list(n.overlay, `"`) + "\n" + nodeTOML + "[cap.table]\naddresses = " + list(n.addresses, `"`) + "\n"
		if n.source != "" || len(n.local) != 0 {
			body += "[cap.segment]\n"
			if n.source != "" {
				body += "source = \"" + n.source + "\"\n"
			}
			for _, sid := range n.local {
				body += "[[cap.segment.local]]\nsid = \"" + sid + "\"\nbehavior = \"End\"\n"
			}
		}
		return ".toml", body + "[cap.exit]\ndefault = \"Main\"\n[cap.exit.paths]\nMain = " + list(n.path, `"`) + "\n"
	case "yaml":
		body := nodeYAML + "overlay: " + list(n.overlay, "") + "\ncap:\n  table: {addresses: " + list(n.addresses, "") + "}\n"
		if n.source != "" || len(n.local) != 0 {
			body += "  segment:\n"
			if n.source != "" {
				body += "    source: " + n.source + "\n"
			}
			if len(n.local) != 0 {
				body += "    local:\n"
			}
			for _, sid := range n.local {
				body += "      - {sid: " + sid + ", behavior: End}\n"
			}
		}
		return ".yaml", body + "  exit: {default: Main, paths: {Main: " + list(n.path, "") + "}}\n"
	}
	var segment []string
	if n.source != "" {
		segment = append(segment, `"source": "`+n.source+`"`)
	}
	if len(n.local) != 0 {
		var local []string
		for _, sid := range n.local {
			local = append(local, `{"sid": "`+sid+`", "behavior": "End"}`)
		}
		segment = append(segment, `"local": [`+strings.Join(local, ", ")+`]`)
	}
	segmentBlock := ""
	if len(segment) != 0 {
		segmentBlock = `"segment": {` + strings.Join(segment, ", ") + `}, `
	}
	return ".json", fmt.Sprintf(`{
  "node": "example/laptop",
  "auth": {"keys": ["key.pem"], "trust": "trust.json"},
  "link": {"port": 13000, "endpoints": [{"serial": "0", "family": "ip4"}]},
  "dial": {"to": ["example/gateway"]},
  "overlay": %s,
  "cap": {"table": {"addresses": %s}, %s"exit": {"default": "Main", "paths": {"Main": %s}}}
}`, list(n.overlay, `"`), list(n.addresses, `"`), segmentBlock, list(n.path, `"`))
}

var formats = []string{"toml", "yaml", "json"}

func loadNode(t testing.TB, n namedPathNode, format string) (*Config, error) {
	t.Helper()
	extension, body := n.file(format)
	return load(t, extension, body)
}

func TestExitNamedPathReadsAlikeInEveryFormat(t *testing.T) {
	want := []netip.Addr{netip.MustParseAddr("3fff:b:0:306::3"), netip.MustParseAddr("3fff:b:0:206::1")}
	for _, format := range formats {
		for _, c := range []struct{ source, want string }{
			{"", "3fff::2"},
			{"3fff:b:0:100::1", "3fff:b:0:100::1"},
		} {
			node := namedPathFixture("3fff:b:0:306::3", "3fff:b:0:206::1")
			node.source = c.source
			cfg, err := loadNode(t, node, format)
			if err != nil {
				t.Fatalf("%s with source %q: %v", format, c.source, err)
			}
			file := cfg.Cap.Exit
			if file == nil || file.Default == nil || *file.Default != "Main" || len(file.Paths) != 1 {
				t.Fatalf("%s: want Main as the only path and default, got %+v", format, file)
			}
			if path := file.Paths["Main"]; len(path) != 2 || path[0].Addr != want[0] || path[1].Addr != want[1] {
				t.Errorf("%s: Main read as %v, want %v", format, path, want)
			}
			if table := cfg.WrittenTable(); table == nil || table.Mode() != nil {
				t.Errorf("%s: want a written table without an exit mode, got %+v", format, table)
			}
			if err := cfg.CheckExitRequest(cfg.Cap.Exit, exitchoice.Choice{Kind: "path", Name: "Main"}, false); err != nil {
				t.Fatalf("%s: Main unavailable: %v", format, err)
			}
			got, err := cfg.ResolveExit(cfg.Cap.Exit, nil, nil)
			if err != nil || got.State != "path" || got.Name != "Main" || got.Reason != "" || !slices.Equal(got.SIDs, want) {
				t.Errorf("%s: default resolved to %+v (%v), want Main %v", format, got, err, want)
			}
			if source := cfg.ExitSource(); source != netip.MustParseAddr(c.want) {
				t.Errorf("%s: cap.segment source %q gave %s, want %s", format, c.source, source, c.want)
			}
			_, steering, err := cfg.Segments().Tables(cfg.Overlay)
			if err != nil {
				t.Fatal(err)
			}
			if steering.Default() != nil || steering.RefusesDefault() {
				t.Errorf("%s: explicit steering selected a default or refusal", format)
			}
			if steering != nil {
				if got := steering.Lookup(netip.MustParseAddr("3fff::2"), netip.MustParseAddr("2001:db8::9")); got != nil {
					t.Errorf("%s: the trie claimed a packet for %v", format, got)
				}
			}
			if mtu, err := steering.CheckMTU(cfg.Link.SessionMTU()); err != nil || mtu != 0 {
				t.Errorf("%s: explicit steering returned MTU %d (%v), want 0", format, mtu, err)
			}
		}
	}
}

func TestExitSavedChoiceOverridesNamedDefault(t *testing.T) {
	for _, format := range formats {
		cfg, err := loadNode(t, namedPathFixture("3fff:b:0:306::3"), format)
		if err != nil {
			t.Fatal(err)
		}
		clear := exitchoice.Choice{Kind: "clear"}
		if err := cfg.CheckExitRequest(cfg.Cap.Exit, clear, false); err != nil {
			t.Fatalf("%s: clear refused: %v", format, err)
		}
		if got, err := cfg.ResolveExit(cfg.Cap.Exit, &clear, nil); err != nil || got.State != "none" || got.Name != "" || len(got.SIDs) != 0 || got.Reason != "" {
			t.Errorf("%s: saved clear resolved to %+v (%v), want none", format, got, err)
		}
		missing := exitchoice.Choice{Kind: "path", Name: "main"}
		if err := cfg.CheckExitRequest(cfg.Cap.Exit, missing, false); err == nil || err.Error() != `path "main": undefined path` {
			t.Errorf("%s: requesting main gave %v, want undefined path", format, err)
		}
		if got, err := cfg.ResolveExit(cfg.Cap.Exit, &missing, nil); err != nil || got.State != "held" || got.Reason != "path no longer defined" || got.Name != "" || len(got.SIDs) != 0 {
			t.Errorf("%s: saved main resolved to %+v (%v), want held", format, got, err)
		}
		if err := cfg.CheckExitRequest(cfg.Cap.Exit, exitchoice.Choice{}, true); err != nil {
			t.Fatalf("%s: default refused: %v", format, err)
		}
		if got, err := cfg.ResolveExit(cfg.Cap.Exit, nil, nil); err != nil || got.State != "path" || got.Name != "Main" || len(got.SIDs) != 1 || got.SIDs[0] != netip.MustParseAddr("3fff:b:0:306::3") {
			t.Errorf("%s: default resolved to %+v (%v), want Main", format, got, err)
		}
	}
}

func TestExitNamedPathRefusalsReachTheLoader(t *testing.T) {
	const prefix = `cap.exit.paths["Main"]: `
	for name, c := range map[string]struct {
		node namedPathNode
		says string
	}{
		"empty path":       {namedPathFixture(), "srv6: a segment list needs at least one segment"},
		"an IPv4 SID":      {namedPathFixture("192.0.2.9"), "srv6: segment 192.0.2.9 cannot address a segment routed packet"},
		"a multicast SID":  {namedPathFixture("ff02::1"), "srv6: segment ff02::1 cannot address a segment routed packet"},
		"a link-local SID": {namedPathFixture("fe80::1"), "srv6: segment fe80::1 cannot address a segment routed packet"},
		"a SID twice":      {namedPathFixture("3fff:b:0:306::3", "3fff:b:0:206::1", "3fff:b:0:306::3"), "exit path repeats segment 3fff:b:0:306::3"},
		"its own first SID": {
			func() namedPathNode {
				n := namedPathFixture("3fff:b:0:106::1", "3fff:b:0:306::3")
				n.local = []string{"3fff:b:0:106::1"}
				return n
			}(),
			"exit path cannot start or end at local segment 3fff:b:0:106::1",
		},
		"its own last SID": {
			func() namedPathNode {
				n := namedPathFixture("3fff:b:0:306::3", "3fff:b:0:106::1")
				n.local = []string{"3fff:b:0:106::1"}
				return n
			}(),
			"exit path cannot start or end at local segment 3fff:b:0:106::1",
		},
		"no IPv6 overlay": {
			func() namedPathNode {
				n := namedPathFixture("3fff:b:0:306::3")
				n.overlay = []string{"192.0.2.0/24"}
				return n
			}(),
			"exit path requires an IPv6 prefix in overlay",
		},
		"no outer source": {
			func() namedPathNode {
				n := namedPathFixture("3fff:b:0:306::3")
				n.addresses = []string{"192.0.2.2/24", "2001:db8::2/64"}
				return n
			}(),
			"exit path needs cap.segment source or an IPv6 cap.table address inside overlay",
		},
		"a source outside the overlay": {
			func() namedPathNode { n := namedPathFixture("3fff:b:0:306::3"); n.source = "2001:db8::2"; return n }(),
			"exit path source 2001:db8::2 lies outside overlay",
		},
	} {
		want := prefix + c.says
		for _, format := range formats {
			if _, err := loadNode(t, c.node, format); err == nil || err.Error() != want {
				t.Errorf("%s in %s was refused with %v, want %q", name, format, err, want)
			}
		}
	}
	middle := namedPathFixture("3fff:b:0:306::3", "3fff:b:0:106::1", "3fff:b:0:206::1")
	middle.local = []string{"3fff:b:0:106::1"}
	for _, format := range formats {
		if _, err := loadNode(t, middle, format); err != nil {
			t.Errorf("its own SID in the middle in %s was refused: %v", format, err)
		}
	}
	for _, format := range formats {
		extension, body := middle.file(format)
		switch format {
		case "toml":
			body = strings.Replace(body, `behavior = "End"`, `behavior = "End.DT46"`, 1)
		case "yaml":
			body = strings.Replace(body, "behavior: End", "behavior: End.DT46", 1)
		case "json":
			body = strings.Replace(body, `"behavior": "End"`, `"behavior": "End.DT46"`, 1)
		}
		_, err := load(t, extension, body)
		want := prefix + "local waypoint 3fff:b:0:106::1 has behavior End.DT46, which does not forward to the next segment"
		if err == nil || err.Error() != want {
			t.Errorf("a decapsulating waypoint in %s was refused with %v, want %q", format, err, want)
		}
	}
}

func besidePath(n namedPathNode, format, fallback string, inbound []string) (string, string) {
	extension, body := n.file(format)
	var toml, yaml, json []string
	if fallback != "" {
		toml, yaml, json = append(toml, `fallback = "`+fallback+`"`+"\n"), append(yaml, "fallback: "+fallback+", "), append(json, `"fallback": "`+fallback+`", `)
	}
	if len(inbound) != 0 {
		toml = append(toml, `inbound = ["`+strings.Join(inbound, `", "`)+`"]`+"\n")
		yaml = append(yaml, "inbound: ["+strings.Join(inbound, ", ")+"], ")
		json = append(json, `"inbound": ["`+strings.Join(inbound, `", "`)+`"], `)
	}
	switch format {
	case "toml":
		return extension, strings.Replace(body, "[cap.exit]\n", "[cap.exit]\n"+strings.Join(toml, ""), 1)
	case "yaml":
		return extension, strings.Replace(body, "  exit: {", "  exit: {"+strings.Join(yaml, ""), 1)
	}
	return extension, strings.Replace(body, `"exit": {`, `"exit": {`+strings.Join(json, ""), 1)
}

func TestExitNamedPathRefusesUnlessFallbackSaysUplink(t *testing.T) {
	const inboundRefused = "kernel: cap.exit inbound lists the services that answer beyond the LAN while fallback = \"none\" refuses the rest, and fallback is not \"none\": write fallback = \"none\" and default, or remove inbound"
	node := namedPathFixture("3fff:b:0:306::3")
	for _, format := range formats {
		for _, c := range []struct {
			fallback string
			inbound  []string
			want     kernel.Fallback
			refuses  bool
			says     string
		}{
			{"", nil, kernel.FallbackNone, true, ""},
			{"", []string{"22/tcp"}, kernel.FallbackNone, true, ""},
			{"none", nil, kernel.FallbackNone, true, ""},
			{"none", []string{"60000-61000/udp", "22/tcp"}, kernel.FallbackNone, true, ""},
			{"uplink", nil, kernel.FallbackUplink, false, ""},
			{"uplink", []string{"22/tcp"}, "", false, inboundRefused},
		} {
			extension, body := besidePath(node, format, c.fallback, c.inbound)
			cfg, err := load(t, extension, body)
			if c.says != "" {
				if err == nil || err.Error() != c.says {
					t.Errorf("%s with fallback %q and inbound %v was refused with %v, want %q", format, c.fallback, c.inbound, err, c.says)
				}
				continue
			}
			if err != nil {
				t.Fatalf("%s with fallback %q and inbound %v: %v", format, c.fallback, c.inbound, err)
			}
			file := cfg.Cap.Exit
			if file == nil || !slices.Equal(file.Inbound, c.inbound) || (file.Fallback == nil) != (c.fallback == "") ||
				file.Fallback != nil && *file.Fallback != c.fallback {
				t.Fatalf("%s: fallback %q and inbound %v read as %+v", format, c.fallback, c.inbound, file)
			}
			mode, err := cfg.ExitPolicy()
			if err != nil || mode == nil || mode.Fallback != c.want || mode.Refuses() != c.refuses || !slices.Equal(mode.Inbound, c.inbound) {
				t.Errorf("%s: fallback %q gave policy %+v (%v), want %q, refuses %v, inbound %v", format, c.fallback, mode, err, c.want, c.refuses, c.inbound)
			}
			got, err := cfg.ResolveExit(cfg.Cap.Exit, nil, nil)
			if err != nil || got.State != "path" || got.Name != "Main" || len(got.SIDs) != 1 || got.SIDs[0] != netip.MustParseAddr("3fff:b:0:306::3") {
				t.Errorf("%s: fallback %q resolved to %+v (%v), want Main", format, c.fallback, got, err)
			}
		}
	}
}

// An exit takes a named path or a list once its file writes fallback = "uplink". A command is refused auto there, and an auto saved
// while the node was no exit is held.
func TestExitNamedPathOnAnExit(t *testing.T) {
	refusal := func(what string) string {
		return `config: this node is an exit (cap.egress advertises 0.0.0.0/0), and ` + what + `: an exit takes cap.exit only on Linux and only to send the connections it opens itself over a path, with fallback = "uplink" written and without default = "auto", forward, inbound, lan or cap.table.sourced`
	}
	node := namedPathFixture("3fff:b:0:206::1")
	node.addresses = []string{"3fff::2/20"}
	extension, body := node.file("toml")
	if _, err := load(t, extension, body); err != nil {
		t.Fatal(err)
	}
	advertise := "[cap.egress]\nadvertise = [\"0.0.0.0/0\"]\n"
	if _, err := load(t, extension, body+advertise); err == nil || err.Error() != refusal("cap.exit writes no fallback") {
		t.Errorf("Main with no fallback on an exit was refused with %v, want %q", err, refusal("cap.exit writes no fallback"))
	}
	extension, body = besidePath(node, "toml", "uplink", nil)
	cfg, err := load(t, extension, body+advertise)
	if err != nil {
		t.Fatalf("Main with fallback uplink on an exit: %v", err)
	}
	sids := []netip.Addr{netip.MustParseAddr("3fff:b:0:206::1")}
	const taken = ""
	for _, c := range []struct {
		name    string
		choice  *exitchoice.Choice
		request string
		want    exitchoice.Resolution
	}{
		{"the default", nil, taken, exitchoice.Resolution{State: "path", Name: "Main", SIDs: sids}},
		{"a path", &exitchoice.Choice{Kind: "path", Name: "Main"}, taken, exitchoice.Resolution{State: "path", Name: "Main", SIDs: sids}},
		{"a list", &exitchoice.Choice{Kind: "list", SIDs: sids}, taken, exitchoice.Resolution{State: "list", SIDs: sids}},
		{"clear", &exitchoice.Choice{Kind: "clear"}, taken, exitchoice.Resolution{State: "none"}},
		{"auto", &exitchoice.Choice{Kind: "auto"}, refusal("auto was asked for"), exitchoice.Resolution{State: "held", Reason: "auto refused on an exit"}},
		{"a path the file lost", &exitchoice.Choice{Kind: "path", Name: "Old"}, `path "Old": undefined path`, exitchoice.Resolution{State: "held", Reason: "path no longer defined"}},
	} {
		var asked exitchoice.Choice
		if c.choice != nil {
			asked = *c.choice
		}
		said := taken
		if err := cfg.CheckExitRequest(cfg.Cap.Exit, asked, c.choice == nil); err != nil {
			said = err.Error()
		}
		if said != c.request {
			t.Errorf("a request for %s was answered %q, want %q", c.name, said, c.request)
		}
		got, err := cfg.ResolveExit(cfg.Cap.Exit, c.choice, nil)
		if err != nil || got.State != c.want.State || got.Name != c.want.Name || got.Reason != c.want.Reason || !slices.Equal(got.SIDs, c.want.SIDs) {
			t.Errorf("%s resolved to %+v (%v), want %+v", c.name, got, err, c.want)
		}
	}
}

func TestExitNamedPathLengthAndMTU(t *testing.T) {
	sids := make([]string, 17)
	for i := range sids {
		sids[i] = fmt.Sprintf("3fff:b:0:%x::1", 0x300+i)
	}
	const tooMany = `cap.exit.paths["Main"]: srv6: 17 segments is more than the 16 this node will build`
	for _, format := range formats {
		if _, err := loadNode(t, namedPathFixture(sids...), format); err == nil || err.Error() != tooMany {
			t.Errorf("17 SIDs in %s gave %v, want %q", format, err, tooMany)
		}
		for _, node := range []namedPathNode{
			namedPathFixture("3fff:b:0:306::3", "3fff:b:0:206::1"),
			namedPathFixture(sids[:16]...),
		} {
			minimum := 1280 + 40 + 8 + 16*len(node.path)
			extension, body := node.file(format)
			withMTU := func(mtu int) string {
				switch format {
				case "toml":
					return strings.Replace(body, "[link]\n", fmt.Sprintf("[link]\nmtu = %d\n", mtu), 1)
				case "yaml":
					return strings.Replace(body, "link:\n", fmt.Sprintf("link:\n  mtu: %d\n", mtu), 1)
				}
				return strings.Replace(body, `"link": {`, fmt.Sprintf(`"link": {"mtu": %d, `, mtu), 1)
			}
			cfg, err := load(t, extension, withMTU(minimum))
			if err != nil {
				t.Fatalf("%s: %d SIDs at link.mtu %d: %v", format, len(node.path), minimum, err)
			}
			if got := cfg.Link.SessionMTU(); got != minimum {
				t.Fatalf("%s: link.mtu read as %d, want %d", format, got, minimum)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("%s: Validate at link.mtu %d: %v", format, minimum, err)
			}
			want := fmt.Sprintf(`cap.exit.paths["Main"]: link.mtu is %d bytes, but this exit path requires at least %d bytes`, minimum-1, minimum)
			if _, err := load(t, extension, withMTU(minimum-1)); err == nil || err.Error() != want {
				t.Errorf("%s: Load gave %v, want %q", format, err, want)
			}
			cfg.Link.MTU--
			if err := cfg.Validate(); err == nil || err.Error() != want {
				t.Errorf("%s: Validate gave %v, want %q", format, err, want)
			}
			cfg.Link.MTU++
			if err := cfg.Validate(); err != nil {
				t.Errorf("%s: Validate after restoring link.mtu %d: %v", format, minimum, err)
			}
			if _, err := load(t, extension, withMTU(minimum)); err != nil {
				t.Errorf("%s: Load after restoring link.mtu %d: %v", format, minimum, err)
			}
		}
	}
}
