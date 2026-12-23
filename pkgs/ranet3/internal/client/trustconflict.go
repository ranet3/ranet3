// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"errors"
	"io/fs"
	"path/filepath"
	"strconv"

	"ranet3.com/pkgs/ranet3/internal/statefile"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

func retainTrustConflict(path string, held, offered *TrustHeld, persistence trustPersistence) (bool, error) {
	raw, err := readTrustBytes(path, trustdoc.MaxConflictBytes)
	if err == nil {
		previous, err := trustdoc.DecodeConflict(raw)
		if err == nil && sameSnapshot(previous.Held.Verified, held) && sameSnapshot(previous.Offered.Verified, offered) {
			return false, persistence.syncDir(path)
		}
	} else if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, errTrustSizeLimit) {
		return false, err
	}
	evidence := trustdoc.ConflictEvidence{
		Held:    markerImage(held, nil),
		Offered: markerImage(offered, nil),
	}
	raw, err = trustdoc.EncodeConflict(evidence)
	if err != nil {
		return false, err
	}
	return true, persistence.replace(path, raw)
}

// sameSnapshot reports whether kept is the payload of snapshot under the same signer. A digest covers the payload alone
func sameSnapshot(kept *trustdoc.Verified, snapshot *TrustHeld) bool {
	return kept.Digest == snapshot.Verified.Digest && bytes.Equal(kept.Key.DER, snapshot.Verified.Key.DER)
}

func (r *TrustResult) keepConflict(dir string, persistence trustPersistence) {
	if r.Decision != trustdoc.D5 && r.Decision != trustdoc.D6 {
		return
	}
	path := filepath.Join(dir, trustConflictName)
	changed, err := retainTrustConflict(path, r.Held, r.Offered, persistence)
	attrs := map[string]string{"path": path, "height": strconv.FormatUint(r.Offered.Verified.Payload.Height, 10)}
	switch {
	case err != nil:
		attrs["reason"] = err.Error()
		r.Events = append(r.Events, TrustEvent{Kind: "trust.evidence_failed", Attrs: attrs})
		outcome := "not kept in " + path
		var failure *statefile.ReplaceError
		if errors.As(err, &failure) && failure.Renamed {
			outcome = "in " + path + " not known durable"
		}
		r.Failure += ", evidence " + outcome + ": " + err.Error()
	case changed:
		r.Events = append(r.Events, TrustEvent{Kind: "trust.evidence", Attrs: attrs})
		r.Failure += ", evidence written to " + path
	default:
		r.Failure += ", evidence already in " + path
	}
}
