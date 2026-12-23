// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestExitUseRefusesABodyThatNamesNoOneExit(t *testing.T) {
	for name, body := range map[string]string{
		"nothing":             "",
		"an empty object":     "{}",
		"a path and a list":   `{"exit":"west","sids":["2001:db8::1"]}`,
		"an unknown member":   `{"path":"west"}`,
		"a reserved name":     `{"exit":"none"}`,
		"an empty list":       `{"sids":[]}`,
		"an IPv4 segment":     `{"sids":["192.0.2.1"]}`,
		"a segment twice":     `{"sids":["2001:db8::1","2001:db8::1"]}`,
		"another verb's body": `{"peer":"example/gateway"}`,
	} {
		t.Run(name, func(t *testing.T) {
			sink := &writingSource{}
			server := httptest.NewServer(Handler(sink))
			defer server.Close()
			if response := post(t, server.URL+PathExitUse, body); response.StatusCode != http.StatusBadRequest {
				t.Errorf("a body with %s answered %s, want 400", name, response.Status)
			}
			if sink.verb != "" {
				t.Errorf("a body with %s reached the verb as %+v", name, sink)
			}
		})
	}
}

// the owner is left out by mode 060, as a user outside the daemon's group is by 660
func TestExitCommandsNeedTheSocketsModeAndNothingElse(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens a socket whatever its mode")
	}
	path := socketPath(t)
	listener, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	sink := &writingSource{exit: &ExitResult{State: ExitApplied, Record: "saved"}}
	go Serve(listener, sink)
	client := Dial(path)
	for _, tc := range []struct {
		mode os.FileMode
		in   bool
	}{{0o060, false}, {0o660, true}} {
		if err := os.Chmod(path, tc.mode); err != nil {
			t.Fatal(err)
		}
		for verb, ask := range map[string]func() (*Result, error){
			"exit use":   func() (*Result, error) { return client.UseExit("", exitWest.SIDs) },
			"exit clear": client.ClearExit,
		} {
			sink.verb = ""
			_, err := ask()
			if !tc.in && (err == nil || !strings.Contains(err.Error(), "cannot be opened by this user") || sink.verb != "") {
				t.Errorf("%s through a socket of mode %o answered %v and reached %q, want a refusal and nothing", verb, tc.mode, err, sink.verb)
			}
			if tc.in && (err != nil || sink.verb != verb) {
				t.Errorf("%s through a socket of mode %o answered %v and reached %q", verb, tc.mode, err, sink.verb)
			}
		}
	}
}

func TestClientsExitCommandsReachTheSink(t *testing.T) {
	path := socketPath(t)
	listener, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	sink := &writingSource{exit: &ExitResult{State: ExitApplied, Record: "saved"}}
	go Serve(listener, sink)
	client := Dial(path)
	for _, tc := range []struct {
		ask    func() (*Result, error)
		choice *ExitChoice
		verb   string
	}{
		{func() (*Result, error) { return client.UseExit("west", nil) }, &ExitChoice{Kind: "path", Name: "west"}, "exit use"},
		{func() (*Result, error) { return client.UseExit("", exitWest.SIDs) }, &ExitChoice{Kind: "list", SIDs: exitWest.SIDs}, "exit use"},
		{client.ClearExit, nil, "exit clear"},
	} {
		sink.choice = nil
		if result, err := tc.ask(); err != nil || result.Exit.State != ExitApplied {
			t.Fatalf("%s answered %+v, %v", tc.verb, result, err)
		}
		if sink.verb != tc.verb || !reflect.DeepEqual(sink.choice, tc.choice) {
			t.Errorf("%s of %+v arrived as %s of %+v", tc.verb, tc.choice, sink.verb, sink.choice)
		}
	}
}
