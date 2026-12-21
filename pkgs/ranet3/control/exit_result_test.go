// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
)

type exitResultBody struct {
	io.Reader
	closed bool
}

func (b *exitResultBody) Close() error {
	b.closed = true
	return nil
}

func decodeExitResult(t *testing.T, status int, r io.Reader) (Result, error) {
	t.Helper()
	body := &exitResultBody{Reader: r}
	result, err := decode[Result]("/exit", &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Body:       body,
	})
	if !body.closed {
		t.Error("decode left the response body open")
	}
	return result, err
}

func TestDecodeExitResult(t *testing.T) {
	const plain = `{"acted":["one"],"missed":[{"entry":"two","reason":"disabled"}],"detail":"Changed one"}`
	const applied = `{"detail":"Applied","exit":{"state":"applied","record":"saved"}}`
	const unknown = `{"detail":"Changed","exit":{"state":"Saved","record":"unknown"}}`
	for _, tt := range []struct {
		name string
		body string
		exit *ExitResult
		wire string
	}{
		{"omitted", plain, nil, plain},
		{"null", `{"detail":"Changed","exit":null}`, nil, `{"detail":"Changed"}`},
		{"applied", applied, &ExitResult{State: "applied", Record: "saved"}, applied},
		{"unknown", unknown, &ExitResult{State: "Saved", Record: "unknown"}, unknown},
		{
			"empty", `{"detail":"Changed","exit":{}}`,
			&ExitResult{},
			`{"detail":"Changed","exit":{"state":"","record":""}}`,
		},
		{
			"state only", `{"detail":"Changed","exit":{"state":"pending"}}`,
			&ExitResult{State: "pending"},
			`{"detail":"Changed","exit":{"state":"pending","record":""}}`,
		},
		{
			"record only", `{"detail":"Changed","exit":{"record":"ended"}}`,
			&ExitResult{Record: "ended"},
			`{"detail":"Changed","exit":{"state":"","record":"ended"}}`,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeExitResult(t, http.StatusOK, strings.NewReader(tt.body))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got.Exit, tt.exit) {
				t.Errorf("decoded exit = %+v, want %+v", got.Exit, tt.exit)
			}
			wire, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if string(wire) != tt.wire {
				t.Errorf("encoded result = %s, want %s", wire, tt.wire)
			}
		})
	}
}

func TestDecodeExitResultErrors(t *testing.T) {
	for _, body := range []string{
		`{"exit":"applied"}`,
		`{"exit":{"state":true}}`,
		`{"exit":{"record":1}}`,
	} {
		_, err := decodeExitResult(t, http.StatusOK, strings.NewReader(body))
		if _, ok := errors.AsType[*json.UnmarshalTypeError](err); !ok {
			t.Errorf("decoding %s returned %v, want a JSON type error", body, err)
		}
	}

	_, err := decodeExitResult(t, http.StatusOK, strings.NewReader(`{"exit":{`))
	if _, ok := errors.AsType[*json.SyntaxError](err); !ok {
		t.Errorf("decoding malformed JSON returned %v, want a JSON syntax error", err)
	}

	_, err = decodeExitResult(t, http.StatusOK, iotest.ErrReader(io.ErrUnexpectedEOF))
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("reading the response returned %v, want %v", err, io.ErrUnexpectedEOF)
	}

	got, err := decodeExitResult(t, http.StatusForbidden, strings.NewReader(`{"detail":"refused"}`))
	if err == nil || !strings.Contains(err.Error(), "refused") || !reflect.DeepEqual(got, Result{}) {
		t.Errorf("decoding a refusal returned %+v, %v, want an empty result and the refusal", got, err)
	}
}
