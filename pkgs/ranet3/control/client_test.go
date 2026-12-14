// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// The daemon takes one whole request before it waits or cuts the connection.
func answeringClient(t *testing.T, wait time.Duration, answer string) *Client {
	t.Helper()
	client := Dial("")
	conn, daemon := net.Pipe()
	client.http.Transport.(*http.Transport).DialContext = func(context.Context, string, string) (net.Conn, error) {
		return conn, nil
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		conn.Close()
		<-done
	})
	go func() {
		defer close(done)
		defer daemon.Close()
		r, err := http.ReadRequest(bufio.NewReader(daemon))
		if err != nil {
			t.Error(err)
			return
		}
		defer r.Body.Close()
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Error(err)
			return
		}
		time.Sleep(wait)
		io.WriteString(daemon, answer)
	}()
	return client
}

const (
	lateAnswer = 12 * time.Second
	answerOK   = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n"
)

func TestClientWaitsForVerbPastReadTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		result, err := answeringClient(t, lateAnswer, answerOK+`{"detail":"done"}`).Reload()
		if err != nil || result.Detail != "done" {
			t.Fatalf("reload after %v answered %+v, %v", lateAnswer, result, err)
		}
		start := time.Now()
		_, err = answeringClient(t, lateAnswer, answerOK+`{}`).Status()
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != ReadTimeout || strings.Contains(err.Error(), "control.verb") {
			t.Fatalf("status after %v: %v", time.Since(start), err)
		}
	})
}

func wantLostVerb(t *testing.T, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "may have") || !strings.Contains(err.Error(), "ranet3 debug events --kind control.verb") || !strings.Contains(err.Error(), "nothing yet for a request still running") {
		t.Fatalf("lost answer gave %v, want the possible effect, how to check it and what the check leaves out", err)
	}
}

func TestClientBoundsUnansweredVerb(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		_, err := answeringClient(t, 2*writeTimeout, "").Down()
		if elapsed := time.Since(start); elapsed <= requestTimeout+writeTimeout || elapsed >= 2*writeTimeout || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("down waited %v and returned %v", elapsed, err)
		}
		wantLostVerb(t, err)
	})
}

// the command a lost answer recommends asks the socket the verb went to, which it names where that is not the one ranet3 asks by itself
func TestClientReportsLostVerbAnswer(t *testing.T) {
	const other = "/run/other/control.sock"
	for name, answer := range map[string]string{
		"before headers": "",
		"empty answer":   answerOK,
		"during body":    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{",
	} {
		for path, check := range map[string]string{
			DefaultSocket: "ranet3 debug events --kind control.verb before",
			other:         "ranet3 debug events --kind control.verb --control " + other + " before",
		} {
			t.Run(name+" at "+path, func(t *testing.T) {
				client := answeringClient(t, 0, answer)
				client.path = path
				_, err := client.Redial("", true)
				wantLostVerb(t, err)
				if err != nil && !strings.Contains(err.Error(), check) {
					t.Errorf("the lost answer gave %v, want it to recommend %q", err, check)
				}
			})
		}
	}
}

func TestClientCancelsAfterVerbStarted(t *testing.T) {
	sink := &blockedReload{writingSource: &writingSource{}, entered: make(chan struct{}), release: make(chan struct{})}
	defer close(sink.release)
	client := serveHeard(t, sink, func(*http.Server) {})
	ctx, cancel := context.WithTimeout(t.Context(), testWait)
	defer cancel()
	go func() {
		select {
		case <-sink.entered:
			cancel()
		case <-ctx.Done():
		}
	}()
	_, err := client.Raw(ctx, http.MethodPost, PathReload, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceling a running reload gave %v", err)
	}
	wantLostVerb(t, err)
}

type unwritableConn struct{ net.Conn }

func (unwritableConn) Write([]byte) (int, error) {
	return 0, &net.OpError{Op: "write", Net: "unix", Err: io.ErrClosedPipe}
}

func TestClientKeepsVerbWriteFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Dial("").Raw(ctx, http.MethodPost, PathDown, nil); !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "may have") {
		t.Fatalf("cancellation before the write gave %v", err)
	}
	client := Dial("")
	conn, daemon := net.Pipe()
	defer daemon.Close()
	client.http.Transport.(*http.Transport).DialContext = func(context.Context, string, string) (net.Conn, error) {
		return unwritableConn{conn}, nil
	}
	_, err := client.Down()
	if !errors.Is(err, io.ErrClosedPipe) || strings.Contains(err.Error(), "may have") {
		t.Fatalf("failed request write gave %v", err)
	}
}

func TestClientKeepsVerbRefusals(t *testing.T) {
	_, err := Dial(socketPath(t)).Up()
	if err == nil || !strings.Contains(err.Error(), "no socket") || strings.Contains(err.Error(), "may have") {
		t.Fatalf("missing socket gave %v", err)
	}
	_, err = answeringClient(t, 0, "HTTP/1.1 307 Temporary Redirect\r\nLocation: "+PathDown+"\r\nConnection: close\r\n\r\n").Up()
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("redirecting a verb gave %v", err)
	}
	_, err = answeringClient(t, 0, "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\nrefused").Up()
	if err == nil || !strings.HasSuffix(err.Error(), "refused") || strings.Contains(err.Error(), "may have") {
		t.Fatalf("daemon refusal gave %v", err)
	}
}
