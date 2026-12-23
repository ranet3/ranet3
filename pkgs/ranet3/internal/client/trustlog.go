// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"syscall"

	"ranet3.com/pkgs/ranet3/internal/statefile"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// trustWrite holds what the log line of one store write names beside its
// images. kind is snapshot where the write stores a new signed file and list
// where it keeps the held one under a changed compromised key list.
type trustWrite struct {
	origin TrustOrigin
	kind   string
	row    trustdoc.Row
	input  string
}

// logTrustWrite names the asker of one store write, the file it came from and
// the snapshots on either side of it as this process knew them
func logTrustWrite(store string, write trustWrite, before *trustdoc.Verified, after trustdoc.StoreImage, body []byte, err error) {
	attrs := []any{"store", store, "write", write.kind, "trigger", write.origin.Trigger}
	if write.row != "" {
		attrs = append(attrs, "row", string(write.row))
	}
	if caller := write.origin.Caller; caller != nil {
		attrs = append(attrs, "uid", caller.UID, "pid", caller.PID)
	}
	if write.kind == "snapshot" {
		digest := sha256.Sum256(after.Signed)
		attrs = append(attrs, "input", write.input, "input_digest", hex.EncodeToString(digest[:]))
	}
	if before != nil {
		attrs = append(attrs, "before_height", before.Payload.Height, "before_digest", hex.EncodeToString(before.Digest[:]))
	}
	if after.Verified != nil {
		attrs = append(attrs, "after_height", after.Verified.Payload.Height, "after_digest", hex.EncodeToString(after.Verified.Digest[:]),
			"signer", keyFingerprint(after.Signer.DER))
	}
	if body != nil {
		digest := sha256.Sum256(body)
		attrs = append(attrs, "store_sha256", hex.EncodeToString(digest[:]))
	}
	if err != nil {
		stage := statefile.StageWrite
		var failure *statefile.ReplaceError
		if errors.As(err, &failure) {
			stage = failure.Stage
		}
		slog.Warn("trust store write failed", append(attrs, "stage", string(stage), "err", err.Error())...)
		return
	}
	slog.Info("trust store written", attrs...)
}

// logTrustFound names the store a start read, so that a change made while no
// daemon ran shows between the last write line and this one
func logTrustFound(store string, image trustdoc.StoreImage, raw []byte, present bool) {
	if !present {
		slog.Info("trust store absent", "store", store)
		return
	}
	digest := sha256.Sum256(raw)
	attrs := []any{"store", store, "store_sha256", hex.EncodeToString(digest[:])}
	if image.Verified != nil {
		attrs = append(attrs, "height", image.Verified.Payload.Height, "digest", hex.EncodeToString(image.Verified.Digest[:]),
			"signer", keyFingerprint(image.Signer.DER))
	}
	slog.Info("trust store found", attrs...)
}

// warnStoredStart names the file a start could not use, which no later look
// reads before a reload
func warnStoredStart(file, reason string, held *TrustHeld) {
	slog.Warn("start serves the stored trust snapshot, since the trust file cannot be used", "path", file, "reason", reason,
		"height", held.Verified.Payload.Height, "digest", hex.EncodeToString(held.Verified.Digest[:]))
}

// logTrustChanged warns when a reload finds the store other than this daemon
// last read or wrote it, as a reset run beside it or any other writer leaves it
func logTrustChanged(store string, marker *TrustMarker) {
	raw, err := readStoreAtReload(store)
	absent := errors.Is(err, fs.ErrNotExist)
	if err != nil && !absent {
		slog.Warn("trust store unreadable at reload", "store", store, "err", err.Error())
		return
	}
	digest := sha256.Sum256(raw)
	if marker == nil && absent || marker != nil && !absent && digest == marker.Sum {
		return
	}
	attrs := []any{"store", store}
	if marker != nil {
		attrs = append(attrs, "last_store_sha256", hex.EncodeToString(marker.Sum[:]))
		if last := marker.Image.Verified; last != nil {
			attrs = append(attrs, "last_height", last.Payload.Height, "last_digest", hex.EncodeToString(last.Digest[:]))
		}
	}
	if !absent {
		attrs = append(attrs, "store_sha256", hex.EncodeToString(digest[:]))
		if image, err := trustdoc.DecodeStore(raw); err == nil && image.Verified != nil {
			attrs = append(attrs, "height", image.Verified.Payload.Height, "digest", hex.EncodeToString(image.Verified.Digest[:]),
				"signer", keyFingerprint(image.Signer.DER))
		}
	}
	slog.Warn("trust store changed since this daemon last read or wrote it", attrs...)
}

// readStoreAtReload is readTrustBytes for a reload's look at the store, which
// opens without waiting and reads only a regular file, so a FIFO or device at
// the path cannot hold the reload and the stop that waits behind it
func readStoreAtReload(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() {
		return nil, fmt.Errorf("trust: %s is not a regular file", path)
	}
	return readTrustFile(file, path, trustdoc.MaxStoreBytes)
}
