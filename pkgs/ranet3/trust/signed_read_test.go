// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package trust

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// stream writes length bytes into the FIFO at path once a reader opens it, whose size reads zero
func stream(t *testing.T, path string, length int) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	go func() {
		writer, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return
		}
		defer writer.Close()
		// a reader that stops at the limit closes its end, which ends this write
		_, _ = writer.Write(make([]byte, length))
	}()
}

// a file that is not read whole gets one of the reasons and the system's own text, and no path, with its cause behind it
func TestReadSignedBytesNamesEachFailure(t *testing.T) {
	dir := t.TempDir()
	large := filepath.Join(dir, "large")
	if err := os.WriteFile(large, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(large, MaxSignedBytes+1); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, reason string
		cause        error
	}{
		{"absent", ReadAbsent, fs.ErrNotExist},
		{".", ReadUnreadable + ": is a directory", syscall.EISDIR},
		{"large", ReadOverLimit, errSignedBytes},
	}
	// the superuser reads a file of no permission
	if os.Geteuid() != 0 {
		if err := os.WriteFile(filepath.Join(dir, "closed"), nil, 0); err != nil {
			t.Fatal(err)
		}
		tests = append(tests, struct {
			name, reason string
			cause        error
		}{"closed", ReadUnreadable + ": permission denied", fs.ErrPermission})
	}
	for _, test := range tests {
		body, err := ReadSignedBytes(filepath.Join(dir, test.name))
		var unread *ReadError
		if body != nil || !errors.As(err, &unread) || unread.Reason != test.reason || err.Error() != "trust: signed file "+test.reason ||
			!errors.Is(err, test.cause) || strings.Contains(err.Error(), dir) {
			t.Errorf("%s: %d bytes, %v, want %q over %v", test.name, len(body), err, test.reason, test.cause)
		}
	}
}

// a stream of the limit itself is read whole, though its size reads zero
func TestReadSignedBytesTakesAStreamOfTheLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stream")
	stream(t, path, MaxSignedBytes)
	if body, err := ReadSignedBytes(path); err != nil || len(body) != MaxSignedBytes {
		t.Fatalf("stream of %d bytes: read %d, %v", MaxSignedBytes, len(body), err)
	}
}
