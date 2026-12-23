// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"ranet3.com/pkgs/ranet3/control"
)

type natSource struct {
	stubSource
	asked chan control.Request
}

func (s natSource) DebugNAT(_ context.Context, peer string, all bool) ([]control.Session, error) {
	s.asked <- control.Request{Peer: peer, All: all}
	sessions := []control.Session{
		{Path: "example/gateway:0@0", Peer: "example/gateway", Remote: "198.51.100.4:13000", NAT: "behind", IKEFragments: true, IKEFragmentThreshold: 1280, Announced: true,
			Seen:     &control.SeenAddress{Address: netip.MustParseAddrPort("203.0.113.9:40112"), Local: netip.MustParseAddrPort("192.0.2.33:13000"), Ago: control.Duration(2 * time.Second)},
			Question: &control.SeenQuestion{Asked: true}},
		{Path: "example/exit:0@0", Peer: "example/exit", NAT: "unknown", Question: &control.SeenQuestion{NotAsked: "unannounced"}},
	}
	if all {
		return sessions, nil
	}
	return slices.DeleteFunc(sessions, func(session control.Session) bool { return session.Peer != peer }), nil
}

func TestDebugNATAsksAndPrintsTheAnswers(t *testing.T) {
	src := natSource{asked: make(chan control.Request, 4)}
	requireRequest := func(command string) control.Request {
		t.Helper()
		select {
		case req := <-src.asked:
			return req
		default:
			t.Fatalf("%s succeeded without delivering a request", command)
			return control.Request{}
		}
	}
	socket := serve(t, src)
	out, err := execute(t, "debug", "nat", "example/gateway", "--control", socket)
	if err != nil {
		t.Fatal(err)
	}
	if asked := requireRequest("debug nat example/gateway"); asked.Peer != "example/gateway" || asked.All {
		t.Errorf("debug nat of a peer asked %+v", asked)
	}
	for _, want := range []string{"Seen as", "behind", "203.0.113.9:40112", "192.0.2.33:13000", "2s ago", "NAT: unknown whether peers see 192.0.2.33:13000 as one address and port"} {
		if !strings.Contains(out, want) {
			t.Errorf("debug nat printed %q, want it to carry %q", out, want)
		}
	}

	out, err = execute(t, "debug", "nat", "--all", "--control", socket)
	if err != nil {
		t.Fatal(err)
	}
	if asked := requireRequest("debug nat --all"); asked.Peer != "" || !asked.All {
		t.Errorf("debug nat --all asked %+v", asked)
	}
	for _, want := range []string{"example/gateway", "2s ago", "not asked, support was not negotiated"} {
		if !strings.Contains(out, want) {
			t.Errorf("debug nat --all printed %q, want it to carry %q", out, want)
		}
	}

	out, err = execute(t, "debug", "nat", "--all", "--json", "--control", socket)
	if err != nil {
		t.Fatal(err)
	}
	if asked := requireRequest("debug nat --all --json"); asked.Peer != "" || !asked.All {
		t.Errorf("debug nat --all --json asked %+v", asked)
	}
	var sessions []control.Session
	if err := json.Unmarshal([]byte(out), &sessions); err != nil || len(sessions) != 2 || sessions[0].Seen == nil || sessions[0].NAT != "behind" ||
		sessions[1].Question == nil || sessions[1].Question.Asked || sessions[1].Question.NotAsked != "unannounced" {
		t.Errorf("debug nat --all --json printed %q, %v, want both sessions with the gateway's answer and the exit not asked", out, err)
	}

	for _, args := range [][]string{{"debug", "nat"}, {"debug", "nat", "example/gateway", "--all"}} {
		if _, err := execute(t, append(args, "--control", socket)...); err == nil {
			t.Errorf("%s was accepted", strings.Join(args, " "))
		}
	}
	select {
	case asked := <-src.asked:
		t.Errorf("a refused command asked %+v", asked)
	default:
	}
}

func TestDebugNATPeerCompletion(t *testing.T) {
	r := reader{socket: serve(t, stubSource{})}
	for _, tt := range []struct {
		args   []string
		prefix string
		want   []cobra.Completion
	}{
		{[]string{"--all"}, "example/g", nil},
		{[]string{"--all=false"}, "example/g", []cobra.Completion{"example/gateway"}},
		{[]string{"--all=false"}, "example/m", nil},
		{[]string{"example/gateway"}, "example/g", nil},
	} {
		cmd := r.natCommand()
		if err := cmd.ParseFlags(tt.args); err != nil {
			t.Fatalf("ParseFlags(%q) failed with %v", tt.args, err)
		}
		got, directive := cmd.ValidArgsFunction(cmd, cmd.Flags().Args(), tt.prefix)
		if !slices.Equal(got, tt.want) {
			t.Errorf("debug nat %q completed %q with %q, want %q", tt.args, tt.prefix, got, tt.want)
		}
		if directive != cobra.ShellCompDirectiveNoFileComp {
			t.Errorf("debug nat %q for %q returned directive %v, want %v", tt.args, tt.prefix, directive, cobra.ShellCompDirectiveNoFileComp)
		}
	}
}
