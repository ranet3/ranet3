// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"io"
	"net/netip"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
)

// meshStub answers with a route table and a status rich enough for the three
// queries to have something to separate, which the flat stubSource does not:
// one prefix covering another, a default from an exit, a prefix this node
// announces itself, an egress SID it originates, and an address cap.table
// assigns it unannounced.
type meshStub struct{ stubSource }

func (meshStub) Status() control.Status {
	return control.Status{
		Node: "example/laptop", Version: "1.2.3",
		Originate: []control.Originated{
			{Prefix: netip.MustParsePrefix("203.0.113.10/32")},
			{Prefix: netip.MustParsePrefix("2001:db8:1::5/128")},
			{Prefix: netip.MustParsePrefix("2001:db8:9::/48")},
			{Prefix: netip.MustParsePrefix("2001:db8:b:106::3/128")},
		},
		MeshAddresses: []netip.Addr{
			netip.MustParseAddr("203.0.113.10"), netip.MustParseAddr("2001:db8:1::5"), netip.MustParseAddr("2001:db8:9::7"),
		},
	}
}

func (meshStub) Routes() []control.Route {
	return []control.Route{
		{Destination: netip.MustParsePrefix("2001:db8::/32"), Via: "example/core@0", Metric: 212, Candidates: 4},
		{Destination: netip.MustParsePrefix("2001:db8:1::/48"), Via: "example/gateway@0", Metric: 116, Candidates: 3},
		{Destination: netip.MustParsePrefix("::/0"), From: netip.MustParsePrefix("2001:db8::/32"), Via: "example/exit@0", Metric: 300, Candidates: 2},
		{Destination: netip.MustParsePrefix("203.0.113.10/32"), Originated: true},
	}
}

func (s meshStub) Exits() control.ExitList {
	list := s.stubSource.Exits()
	list.Defaults = control.Defaults(s.Routes())
	return list
}

func (meshStub) Metrics(w io.Writer) { io.WriteString(w, "ranet3_sessions 2\n") }

// serveMesh starts a socket behind a node with something to query.
func serveMesh(t *testing.T) string {
	t.Helper()
	return serve(t, meshStub{})
}

// Each query answers from the status and the routes the daemon serves, ip
// from the status' mesh_addresses.
func TestQueriesAnswerFromTheReads(t *testing.T) {
	socket := serveMesh(t)
	for name, test := range map[string]struct {
		args []string
		want []string
	}{
		"whois in a covering prefix": {
			args: []string{"whois", "2001:db8:1::9"},
			want: []string{"2001:db8:1::9 is in 2001:db8:1::/48", "example/gateway@0", "2001:db8::/32"},
		},
		"whois in this node's own": {
			args: []string{"whois", "203.0.113.10"},
			want: []string{"originated by this node"},
		},
		"ip": {
			args: []string{"ip"},
			want: []string{"203.0.113.10", "2001:db8:1::5"},
		},
		"exit list": {
			args: []string{"exit", "list"},
			want: []string{"This node takes east, the file's default. Kill switch passing.", "in force, default",
				"example/exit@0", "selected by the mesh", "2001:db8::/32"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := execute(t, append(test.args, "--control", socket)...)
			if err != nil {
				t.Fatalf("%v failed: %v", test.args, err)
			}
			for _, want := range test.want {
				if !strings.Contains(out, want) {
					t.Errorf("%v printed %q, want it to carry %q", test.args, out, want)
				}
			}
		})
	}
}

// ip prints the mesh addresses the status reports and nothing else, since the
// output goes into a shell variable rather than being read: the address
// cap.table assigns unannounced among them, and the egress SID the node
// originates not
func TestIPPrintsTheMeshAddressesTheStatusReports(t *testing.T) {
	socket := serveMesh(t)
	out, err := execute(t, "ip", "--control", socket)
	if err != nil {
		t.Fatalf("ip failed: %v", err)
	}
	if out != "203.0.113.10\n2001:db8:1::5\n2001:db8:9::7\n" {
		t.Errorf("ip printed %q", out)
	}
}

// --json on a query is the wire form, so a script reads the route entries
// rather than the sentence.
func TestQueryJSONPrintsTheWireForm(t *testing.T) {
	socket := serveMesh(t)
	out, err := execute(t, "whois", "2001:db8:1::9", "--control", socket, "--json")
	if err != nil {
		t.Fatalf("whois --json failed: %v", err)
	}
	if !strings.Contains(out, `"destination": "2001:db8:1::/48"`) {
		t.Errorf("whois --json printed %q", out)
	}
}

// An argument that is not an address is refused here, naming what was typed,
// rather than reaching the daemon and matching nothing.
func TestWhoisRefusesWhatIsNotAnAddress(t *testing.T) {
	socket := serveMesh(t)
	if _, err := execute(t, "whois", "2001:db8:1::/48", "--control", socket); err == nil {
		t.Error("whois took a prefix")
	} else if !strings.Contains(err.Error(), "2001:db8:1::/48") {
		t.Errorf("the refusal reads %q, want it to name what was typed", err)
	}
	if _, err := execute(t, "whois", "--control", socket); err == nil {
		t.Error("whois took no address at all")
	}
}
