// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package exitchoice

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"ranet3.com/pkgs/ranet3/internal/statefile"
)

func readRecord(dir string) ([]byte, bool, error) {
	path, present, err := recordPath(dir)
	if err != nil || !present {
		return nil, false, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxRecordRead+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, false, err
	}
	if len(raw) > maxRecordRead {
		return nil, false, errors.New("exit record is too large")
	}
	return raw, true, nil
}

func saveRecord(dir string, raw []byte, syncDir func(string) error) (bool, error) {
	if len(raw) == 0 || len(raw) >= recordWriteLimit {
		return false, errors.New("invalid exit record size")
	}
	path, _, err := recordPath(dir)
	if err != nil {
		return false, err
	}
	if err := statefile.WriteSynced(path, raw); err != nil {
		return false, err
	}
	return true, syncDir(path)
}

func endRecord(dir string, syncDir func(string) error) (bool, error) {
	path, present, err := recordPath(dir)
	if err != nil {
		return false, err
	}
	if present {
		if err := os.Remove(path); err != nil {
			return false, err
		}
	}
	return true, syncDir(path)
}

// recordPath follows dir as the daemon's other state files do, a symlink among
// them. The record itself is a regular file of its own. The caller serializes
// access from the path checks through the file operation.
func recordPath(dir string) (string, bool, error) {
	if dir == "" {
		return "", false, errors.New("state directory path is empty")
	}
	dir = filepath.Clean(dir)
	info, err := os.Stat(dir)
	if err != nil {
		return "", false, err
	}
	if !info.IsDir() {
		return "", false, errors.New("state path is not a directory")
	}
	path := filepath.Join(dir, recordFile)
	info, err = os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return path, false, nil
	}
	if err != nil {
		return "", false, err
	}
	if !info.Mode().IsRegular() {
		return "", false, errors.New("exit record is not a regular file")
	}
	return path, true, nil
}
