// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"ranet3.com/pkgs/ranet3/srv6"
)

type exitTransport func(*http.Request) (*http.Response, error)

func (f exitTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		defer r.Body.Close()
	}
	return f(r)
}

func exitPost(t *testing.T, writeErr error, reply exitTransport) *Client {
	t.Helper()
	c := Dial("example.sock")
	start := time.Now()
	calls := 0
	t.Cleanup(func() {
		if calls != 1 {
			t.Errorf("got %d requests, want 1", calls)
		}
	})
	c.direct.Transport = exitTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls > 1 {
			t.Fatalf("repeated request to %s", r.URL)
		}
		if r.Method != http.MethodPost || r.Body == nil {
			t.Fatalf("got %s with body %v, want POST with a body", r.Method, r.Body)
		}
		if got := r.Header.Values("Content-Type"); len(got) != 1 || got[0] != "application/json" {
			t.Errorf("got Content-Type %q, want application/json", got)
		}
		deadline, ok := r.Context().Deadline()
		if !ok || deadline.Before(start.Add(VerbTimeout)) || deadline.After(time.Now().Add(VerbTimeout)) {
			t.Errorf("got deadline %v, want a timeout of %v", deadline, VerbTimeout)
		}
		trace := httptrace.ContextClientTrace(r.Context())
		if trace == nil || trace.WroteRequest == nil {
			t.Fatal("missing WroteRequest hook")
		}
		trace.WroteRequest(httptrace.WroteRequestInfo{Err: writeErr})
		return reply(r)
	})
	return c
}

func exitOK(body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func exitReply(t *testing.T, body string) *Client {
	t.Helper()
	return exitPost(t, nil, func(*http.Request) (*http.Response, error) {
		return exitOK(body), nil
	})
}

func exitRequest(t *testing.T, path, body, reply string) *Client {
	t.Helper()
	return exitPost(t, nil, func(r *http.Request) (*http.Response, error) {
		if got := r.URL.RequestURI(); got != path {
			t.Errorf("got request URI %q, want %q", got, path)
		}
		got, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != body {
			t.Errorf("got body %q, want %q", got, body)
		}
		return exitOK(reply), nil
	})
}

func checkExitRequestResult(t *testing.T, got *Result, err error, record string) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if got == nil {
		t.Fatal("got nil, want a result")
	}
	want := Result{Exit: &ExitResult{State: "applied", Record: record}}
	if !reflect.DeepEqual(*got, want) {
		t.Errorf("got %+v with exit %+v, want %+v with exit %+v", *got, got.Exit, want, want.Exit)
	}
}

func TestUseExitRequest(t *testing.T) {
	sids := []netip.Addr{netip.MustParseAddr("2001:db8::2"), netip.MustParseAddr("2001:db8::1")}
	for _, tt := range []struct {
		name   string
		sids   []netip.Addr
		body   string
		record string
	}{
		{"default", nil, `{"exit":"default"}`, "ended"},
		{"auto", nil, `{"exit":"auto"}`, "saved"},
		{"Default", nil, `{"exit":"Default"}`, "saved"},
		{"Auto", nil, `{"exit":"Auto"}`, "saved"},
		{"Example-1.a_b", nil, `{"exit":"Example-1.a_b"}`, "saved"},
		{"clear", nil, `{"exit":"clear"}`, "saved"},
		{"", sids[:1], `{"sids":["2001:db8::2"]}`, "saved"},
		{"", sids, `{"sids":["2001:db8::2","2001:db8::1"]}`, "saved"},
	} {
		t.Run(tt.body, func(t *testing.T) {
			reply := `{"exit":{"state":"applied","record":"` + tt.record + `"}}`
			c := exitRequest(t, "/v0/exit/use", tt.body, reply)
			got, err := c.UseExit(tt.name, tt.sids)
			checkExitRequestResult(t, got, err, tt.record)
		})
	}
}

func TestClearExitRequest(t *testing.T) {
	c := exitRequest(t, "/v0/exit/clear", "{}", `{"exit":{"state":"applied","record":"saved"}}`)
	got, err := c.ClearExit()
	checkExitRequestResult(t, got, err, "saved")
}

func TestRedialWithoutExitResult(t *testing.T) {
	c := exitRequest(t, "/v0/redial", `{"peer":"example"}`, `{"acted":["example"],"detail":"done"}`)
	got, err := c.Redial("example", false)
	want := Result{Acted: []string{"example"}, Detail: "done"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("Redial returned %+v, %v, want %+v, nil", got, err, want)
	}
}

func checkExitFailure(t *testing.T, got *Result, err error, guidance int) {
	t.Helper()
	if got != nil {
		t.Errorf("got %+v with exit %+v, want nil", *got, got.Exit)
	}
	if err == nil {
		t.Fatal("missing error")
	}
	for _, part := range []string{
		"the daemon may have carried out the request",
		"ranet3 debug events --kind control.verb",
		"--control example.sock",
		"ranet3 debug events --kind control.verb --control example.sock",
	} {
		if n := strings.Count(err.Error(), part); n != guidance {
			t.Errorf("got %d occurrences of %q, want %d in %q", n, part, guidance, err)
		}
	}
}

func TestUseExitRejectsInvalidRequests(t *testing.T) {
	sid := netip.MustParseAddr("2001:db8::1")
	list := []netip.Addr{sid}
	empty := []netip.Addr{}
	tooMany := make([]netip.Addr, srv6.MaxSegments+1)
	addr := sid
	for i := range tooMany {
		tooMany[i] = addr
		addr = addr.Next()
	}
	for _, tt := range []struct {
		label string
		name  string
		sids  []netip.Addr
		want  string
	}{
		{"missing name", "", nil, "name must be"},
		{"empty list", "", empty, "sids must contain"},
		{"name with empty list", "example", empty, "list does not take a name"},
		{"default with empty list", "default", empty, "list does not take a name"},
		{"auto with empty list", "auto", empty, "list does not take a name"},
		{"clear with empty list", "clear", empty, "list does not take a name"},
		{"name with list", "example", list, "list does not take a name"},
		{"default with list", "default", list, "list does not take a name"},
		{"auto with list", "auto", list, "list does not take a name"},
		{"clear with list", "clear", list, "list does not take a name"},
		{"direct", "direct", nil, "reserved name"},
		{"none", "none", nil, "reserved name"},
		{"slash", "bad/name", nil, "invalid character in name"},
		{"too many", "", tooMany, "sids must contain"},
		{"duplicate", "", []netip.Addr{sid, sid}, "sids[2] duplicates sids[1]"},
		{"invalid", "", []netip.Addr{{}}, "sids[1] is not a usable IPv6 segment address"},
		{"IPv4", "", []netip.Addr{sid, netip.MustParseAddr("192.0.2.1")}, "sids[2] is not a usable IPv6 segment address"},
	} {
		t.Run(tt.label, func(t *testing.T) {
			c := Dial("example.sock")
			c.direct.Transport = exitTransport(func(r *http.Request) (*http.Response, error) {
				t.Fatalf("sent invalid request to %s", r.URL)
				return nil, nil
			})
			got, err := c.UseExit(tt.name, tt.sids)
			checkExitFailure(t, got, err, 0)
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %q, want error containing %q", err, tt.want)
			}
		})
	}
}

func TestExitChangeFailures(t *testing.T) {
	t.Run("use", func(t *testing.T) {
		testExitFailures(t, "/v0/exit/use", func(c *Client) (*Result, error) {
			return c.UseExit("auto", nil)
		})
	})
	t.Run("clear", func(t *testing.T) {
		testExitFailures(t, "/v0/exit/clear", (*Client).ClearExit)
	})
}

func testExitFailures(t *testing.T, path string, call func(*Client) (*Result, error)) {
	const (
		redirect  = "307 Temporary Redirect"
		forbidden = "403 Forbidden"
		saved     = `{"exit":{"state":"applied","record":"saved"}}`
	)
	for _, tt := range []struct {
		name   string
		code   int
		status string
		body   string
	}{
		{redirect, http.StatusTemporaryRedirect, redirect, "refused"},
		{forbidden, http.StatusForbidden, forbidden, "refused"},
		{"403 with exit", http.StatusForbidden, forbidden, saved},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := exitPost(t, nil, func(*http.Request) (*http.Response, error) {
				res := &http.Response{
					StatusCode: tt.code,
					Status:     tt.status,
					Body:       io.NopCloser(strings.NewReader(tt.body + "\n")),
				}
				if tt.code == http.StatusTemporaryRedirect {
					res.Header = http.Header{"Location": {"/elsewhere"}}
				}
				return res, nil
			})
			got, err := call(c)
			checkExitFailure(t, got, err, 0)
			if want := "control: " + path + ": " + tt.status + ": " + tt.body; err.Error() != want {
				t.Errorf("got %q, want %q", err, want)
			}
		})
	}

	failure := errors.New("transport failed")
	for _, tt := range []struct {
		name     string
		writeErr error
		err      error
		guidance int
	}{
		{"unsent", failure, failure, 0},
		{"dial", nil, &net.OpError{Op: "dial", Err: failure}, 0},
		{"write", nil, &net.OpError{Op: "write", Err: failure}, 0},
		{"sent", nil, failure, 1},
		{"timeout", nil, context.DeadlineExceeded, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := exitPost(t, tt.writeErr, func(*http.Request) (*http.Response, error) {
				return nil, tt.err
			})
			got, err := call(c)
			checkExitFailure(t, got, err, tt.guidance)
			if !errors.Is(err, tt.err) {
				t.Errorf("got %v, want cause %v", err, tt.err)
			}
		})
	}

	t.Run("read", func(t *testing.T) {
		c := exitPost(t, nil, func(*http.Request) (*http.Response, error) {
			body := io.MultiReader(strings.NewReader(saved), iotest.ErrReader(io.ErrUnexpectedEOF))
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body)}, nil
		})
		got, err := call(c)
		checkExitFailure(t, got, err, 1)
		if !errors.Is(err, io.ErrUnexpectedEOF) || !strings.Contains(err.Error(), "reading "+path) {
			t.Errorf("unexpected read error %v", err)
		}
	})

	t.Run("syntax", func(t *testing.T) {
		got, err := call(exitReply(t, `{"exit":`))
		checkExitFailure(t, got, err, 1)
		if _, ok := errors.AsType[*json.SyntaxError](err); !ok || !strings.Contains(err.Error(), "decoding "+path) {
			t.Errorf("unexpected decode error %v", err)
		}
	})

	t.Run("type", func(t *testing.T) {
		got, err := call(exitReply(t, `{"exit":{"state":"applied","record":"saved"},"detail":42}`))
		checkExitFailure(t, got, err, 1)
		if _, ok := errors.AsType[*json.UnmarshalTypeError](err); !ok || !strings.Contains(err.Error(), "decoding "+path) {
			t.Errorf("unexpected decode error %v", err)
		}
	})
}

func TestExitChangeDecodedAnswers(t *testing.T) {
	use := func(name string, sids ...netip.Addr) func(*Client) (*Result, error) {
		return func(c *Client) (*Result, error) { return c.UseExit(name, sids) }
	}
	useDefault := use("default")
	clearExit := (*Client).ClearExit
	list := use("", netip.MustParseAddr("2001:db8::1"))

	const guidance = " (the daemon may have carried out the request, so check " +
		"ranet3 debug events --kind control.verb --control example.sock " +
		"before repeating it, which shows nothing yet for a request still running)"
	const (
		missing       = "control: exit answer lacks a state or record" + guidance
		contradiction = "control: exit record contradicts the request" + guidance

		ended         = `{"detail":"saved","exit":{"state":"applied","record":"ended"}}`
		saved         = `{"detail":"ended","exit":{"state":"saved","record":"saved"}}`
		uncertainEnd  = `{"exit":{"state":"saved","record":"removed, durability unknown"}}`
		uncertainSave = `{"exit":{"state":"saved","record":"saved, durability unknown"}}`
		pending       = `{"exit":{"state":"pending","record":"ended"}}`
		replaced      = `{"exit":{"state":"replaced","record":"saved"}}`
		unknown       = `{"detail":"applied and saved","exit":{"state":"deferred","record":"archived"}}`
		missed        = `"acted":["route"],"missed":[{"entry":"path","reason":"busy"}],"detail":"applied"`
		missedEnd     = `{` + missed + `,"exit":{"state":"applied","record":"ended"}}`
		missedSave    = `{` + missed + `,"exit":{"state":"applied","record":"saved"}}`
		deferredEnd   = `{` + missed + `,"exit":{"state":"deferred","record":"removed, durability unknown"}}`
		deferredSave  = `{` + missed + `,"exit":{"state":"deferred","record":"saved, durability unknown"}}`
	)
	for _, tt := range []struct {
		name    string
		call    func(*Client) (*Result, error)
		body    string
		wantErr string
	}{
		{"default/ended", useDefault, ended, ""},
		{"default/saved", useDefault, saved, contradiction},
		{"clear/saved", clearExit, saved, ""},
		{"clear/ended", clearExit, ended, contradiction},
		{"default/uncertain removal", useDefault, uncertainEnd, ""},
		{"default/uncertain save", useDefault, uncertainSave, contradiction},
		{"clear/uncertain save", clearExit, uncertainSave, ""},
		{"clear/uncertain removal", clearExit, uncertainEnd, contradiction},

		{"auto/saved", use("auto"), saved, ""},
		{"auto/ended", use("auto"), ended, contradiction},
		{"path/saved", use("gateway"), saved, ""},
		{"path/ended", use("gateway"), ended, contradiction},
		{"literal clear/saved", use("clear"), saved, ""},
		{"literal clear/ended", use("clear"), ended, contradiction},
		{"list/saved", list, saved, ""},
		{"list/ended", list, ended, contradiction},
		{"list/uncertain removal", list, uncertainEnd, contradiction},

		{"default/missed and ended", useDefault, missedEnd, ""},
		{"default/missed and saved", useDefault, missedSave, contradiction},
		{"clear/missed and saved", clearExit, missedSave, ""},
		{"clear/missed and ended", clearExit, missedEnd, contradiction},
		{"path/missed and ended", use("gateway"), missedEnd, contradiction},
		{"default/deferred removal with misses", useDefault, deferredEnd, ""},
		{"default/deferred save with misses", useDefault, deferredSave, contradiction},
		{"clear/deferred save with misses", clearExit, deferredSave, ""},
		{"clear/deferred removal with misses", clearExit, deferredEnd, contradiction},

		{"default/pending", useDefault, pending, ""},
		{"default/replaced", useDefault, replaced, contradiction},
		{"clear/replaced", clearExit, replaced, ""},
		{"clear/pending", clearExit, pending, contradiction},
		{"default/unknown state", useDefault, `{"exit":{"state":"deferred","record":"ended"}}`, ""},
		{"default/unknown record", useDefault, `{"exit":{"state":"applied","record":"saved elsewhere"}}`, ""},
		{"clear/unknown record", clearExit, `{"exit":{"state":"applied","record":"ended elsewhere"}}`, ""},
		{"default/unknown state and record", useDefault, unknown, ""},
		{"clear/unknown state and record", clearExit, unknown, ""},

		{"default/empty object", useDefault, `{}`, missing},
		{"clear/empty object", clearExit, `{}`, missing},
		{"default/null body", useDefault, `null`, missing},
		{"clear/null body", clearExit, `null`, missing},
		{"default/absent exit", useDefault, `{"detail":"applied and ended"}`, missing},
		{"clear/null exit", clearExit, `{` + missed + `,"exit":null}`, missing},
		{"default/empty exit", useDefault, `{"acted":[],"missed":[],"exit":{}}`, missing},
		{"clear/absent state", clearExit, `{"exit":{"record":"saved"}}`, missing},
		{"default/absent record", useDefault, `{"exit":{"state":"applied"}}`, missing},
		{"default/absent state with misses", useDefault, `{` + missed + `,"exit":{"record":"saved"}}`, missing},
		{"clear/absent record with misses", clearExit, `{` + missed + `,"exit":{"state":"replaced"}}`, missing},
		{"default/null state", useDefault, `{"exit":{"state":null,"record":"ended"}}`, missing},
		{"clear/null record", clearExit, `{"exit":{"state":"pending","record":null}}`, missing},
		{"default/empty state", useDefault, `{"exit":{"state":"","record":"ended"}}`, missing},
		{"clear/empty record", clearExit, `{"exit":{"state":"saved","record":""}}`, missing},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var want Result
			if err := json.Unmarshal([]byte(tt.body), &want); err != nil {
				t.Fatal(err)
			}
			got, err := tt.call(exitReply(t, tt.body))
			if got == nil {
				t.Fatalf("got nil result with error %v, want a decoded result", err)
			}
			if !reflect.DeepEqual(*got, want) {
				t.Errorf("got %#v with exit %#v, want %#v with exit %#v", *got, got.Exit, want, want.Exit)
			}
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Errorf("got %v, want %q", err, tt.wantErr)
				}
			} else if err != nil {
				t.Errorf("unexpected error %v", err)
			}
		})
	}
}
