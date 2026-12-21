// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"sync/atomic"
	"syscall"
)

// Client reads one daemon's control socket. It is the other half of Handler,
// in the same package so the two cannot drift apart on a field name.
type Client struct {
	path string
	http *http.Client
	// A redirect could repeat a verb. The request context bounds each verb and raw exchange.
	direct *http.Client
}

// Dial prepares a client. Nothing is opened until a read, so a command that
// only prints its usage never touches the socket.
func Dial(path string) *Client {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
	}
	return &Client{
		path:   path,
		http:   &http.Client{Timeout: ReadTimeout, Transport: transport},
		direct: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// Raw sends one request as written and returns the answer unread
// the caller's context bounds the whole exchange, the body included
func (c *Client) Raw(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
	return c.exchange(ctx, method, path, "", body)
}

func (c *Client) exchange(ctx context.Context, method, path, contentType string, body io.Reader) (*http.Response, error) {
	var written atomic.Bool
	if method == http.MethodPost {
		ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
			WroteRequest: func(info httptrace.WroteRequestInfo) { written.Store(info.Err == nil) },
		})
	}
	request, err := http.NewRequestWithContext(ctx, method, "http://control"+path, body)
	if err != nil {
		return nil, fmt.Errorf("control: %w", err)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	response, err := c.direct.Do(request)
	if err != nil {
		// WroteRequest can run before the transport flushes its buffer to the socket.
		op, ok := errors.AsType[*net.OpError](err)
		if !written.Load() || ok && (op.Op == "write" || op.Op == "dial") {
			return nil, c.explain(err)
		}
		return nil, c.lostVerbAnswer(c.explain(err))
	}
	if method == http.MethodPost {
		response.Body = verbAnswer{response.Body, c}
	}
	return response, nil
}

type verbAnswer struct {
	io.ReadCloser
	client *Client
}

func (a verbAnswer) Read(p []byte) (int, error) {
	n, err := a.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		err = a.client.lostVerbAnswer(err)
	}
	return n, err
}

func (c *Client) lostVerbAnswer(err error) error {
	check := "ranet3 debug events --kind control.verb"
	if c.path != DefaultSocket {
		check += " --control " + c.path
	}
	return fmt.Errorf("%w (the daemon may have carried out the request, so check %s before repeating it, which shows nothing yet for a request still running)", err, check)
}

func (c *Client) Path() string { return c.path }

// Status, Neighbors, Routes, Sessions and Peers each read one path. They are
// written out rather than generated so that the type a caller gets is the type
// the compiler checked.
func (c *Client) Status() (Status, error) { return read[Status](c, PathStatus) }

// StatusWithin is Status, ctx bounding the exchange beside the client's own
// timeout
func (c *Client) StatusWithin(ctx context.Context) (Status, error) {
	return readWithin[Status](ctx, c, PathStatus)
}

func (c *Client) Neighbors() ([]Neighbor, error) { return read[[]Neighbor](c, PathNeighbors) }

func (c *Client) Routes() ([]Route, error) { return read[[]Route](c, PathRoutes) }

func (c *Client) Sessions() ([]Session, error) { return read[[]Session](c, PathSessions) }

func (c *Client) Peers() ([]Peer, error) { return read[[]Peer](c, PathPeers) }

// SessionsWithin and PeersWithin are Sessions and Peers, ctx bounding the
// exchange beside the client's own timeout
func (c *Client) SessionsWithin(ctx context.Context) ([]Session, error) {
	return readWithin[[]Session](ctx, c, PathSessions)
}

func (c *Client) PeersWithin(ctx context.Context) ([]Peer, error) {
	return readWithin[[]Peer](ctx, c, PathPeers)
}

// Disable and Enable stop and start one subsystem. Redial, Rekey, Reload, Down
// and Up are the other verbs, written out for the same reason the reads are.
func (c *Client) Disable(subsystem Subsystem) (Result, error) {
	return call[Result](c, PathDisable, Request{Subsystem: subsystem})
}

func (c *Client) Enable(subsystem Subsystem) (Result, error) {
	return call[Result](c, PathEnable, Request{Subsystem: subsystem})
}

func (c *Client) Redial(peer string, all bool) (Result, error) {
	return call[Result](c, PathRedial, Request{Peer: peer, All: all})
}

func (c *Client) Rekey(peer string, all bool) (Result, error) {
	return call[Result](c, PathRekey, Request{Peer: peer, All: all})
}

func (c *Client) Reload() (Result, error) { return call[Result](c, PathReload, Request{}) }

func (c *Client) Down() (Result, error) { return call[Result](c, PathDown, Request{}) }

func (c *Client) Up() (Result, error) { return call[Result](c, PathUp, Request{}) }

// Metrics is the Prometheus text this node would serve on a metrics listener,
// read over the socket instead so a scrape costs no bound port. It comes back
// as text rather than a decoded value, since a monitoring system parses the
// exposition format itself.
func (c *Client) Metrics() (string, error) {
	response, err := c.http.Get("http://control" + PathMetrics)
	if err != nil {
		return "", c.explain(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswer))
	if err != nil {
		return "", fmt.Errorf("control: reading %s: %w", PathMetrics, err)
	}
	if response.StatusCode != http.StatusOK {
		return "", fmt.Errorf("control: %s: %s: %s", PathMetrics, response.Status, trimLine(body))
	}
	return string(body), nil
}

// read fetches and decodes one path. A body is bounded, because a client
// reading a daemon it cannot verify still should not be made to allocate
// without limit.
func read[T any](c *Client, path string) (T, error) {
	return readWithin[T](context.Background(), c, path)
}

// readWithin is read, ctx bounding the exchange beside the client's own
// timeout
func readWithin[T any](ctx context.Context, c *Client, path string) (T, error) {
	var out T
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://control"+path, nil)
	if err != nil {
		return out, fmt.Errorf("control: %w", err)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return out, c.explain(err)
	}
	return decode[T](path, response)
}

func call[T any](c *Client, path string, request Request) (T, error) {
	var out T
	body, err := json.Marshal(request)
	if err != nil {
		return out, err
	}
	return postVerb[T](c, path, body)
}

func postVerb[T any](c *Client, path string, body []byte) (T, error) {
	var out T
	ctx, cancel := context.WithTimeout(context.Background(), VerbTimeout)
	defer cancel()
	response, err := c.exchange(ctx, http.MethodPost, path, "application/json", bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	return decode[T](path, response)
}

func decode[T any](path string, response *http.Response) (T, error) {
	var out T
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswer))
	if err != nil {
		return out, fmt.Errorf("control: reading %s: %w", path, err)
	}
	if response.StatusCode != http.StatusOK {
		return out, fmt.Errorf("control: %s: %s: %s", path, response.Status, trimLine(body))
	}
	if err := json.Unmarshal(body, &out); err != nil {
		if answer, verb := response.Body.(verbAnswer); verb {
			err = answer.client.lostVerbAnswer(err)
		}
		return out, fmt.Errorf("control: decoding %s: %w", path, err)
	}
	return out, nil
}

// explain turns a dial failure into the sentence an operator can act on. The
// two that happen are a socket that was never created and one left behind by a
// daemon that is gone, and "connect: connection refused" names neither the
// daemon nor the flag that would have created it.
func (c *Client) explain(err error) error {
	switch {
	case len(c.path) > MaxSocketPath:
		// The kernel answers a bind and a connect over the limit the same
		// way, as "invalid argument", so the reader is told what the daemon
		// would have been told rather than left with an errno.
		return fmt.Errorf("control: socket path is %d bytes, over the %d a unix socket holds: %s", len(c.path), MaxSocketPath, c.path)
	case errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("control: no socket at %s: the daemon creates it unless it was started with --control \"\"", c.path)
	case errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("control: nothing is listening at %s, so the daemon is not running", c.path)
	case errors.Is(err, os.ErrPermission):
		return fmt.Errorf("control: %s cannot be opened by this user: the daemon's socket admits root, its own user and its group, and a directory that was there before the daemon keeps its own group and mode", c.path)
	}
	return fmt.Errorf("control: %w", err)
}

// trimLine keeps a server error to its first line, since http.Error appends a
// newline and a multi-line body would break the one-error-per-line rule the
// rest of the command output follows.
func trimLine(body []byte) string {
	for i, b := range body {
		if b == '\n' {
			return string(body[:i])
		}
	}
	return string(body)
}
