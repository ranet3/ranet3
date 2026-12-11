// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
)

func trustLine(t *TrustStatus) string {
	if t == nil {
		return "no snapshot"
	}
	if t.Height == nil {
		if t.Path == "" {
			return "no snapshot"
		}
		return t.Path + ", no snapshot"
	}
	line := fmt.Sprintf("%s, height %d", t.Path, *t.Height)
	if t.Nodes != nil && t.Organizations != nil && t.Shared != nil {
		line += fmt.Sprintf(", %d nodes in %d organizations, %d sharing a key", *t.Nodes, *t.Organizations, *t.Shared)
	}
	if t.Refused != nil {
		if t.Refused.Height != nil {
			line += fmt.Sprintf(", refused height %d (%s)", *t.Refused.Height, t.Refused.Reason)
		} else {
			line += fmt.Sprintf(", refused (%s)", t.Refused.Reason)
		}
	}
	return line
}

func fingerprint(der string) string {
	body, err := base64.StdEncoding.DecodeString(der)
	if err != nil {
		return der
	}
	digest := sha256.Sum256(body)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
}

func renderTrustNotes(w io.Writer, t *TrustStatus) {
	if t == nil {
		return
	}
	if t.Height == nil && t.Refused != nil {
		fmt.Fprintf(w, "Trust: refused (%s) at %s\n", t.Refused.Reason, t.Refused.At)
	}
	for _, entry := range t.Compromised {
		line := fmt.Sprintf("compromised %s, entry %v", fingerprint(entry.Key), entry.Entry)
		if entry.Floor != nil {
			line += fmt.Sprintf(", floor %d", *entry.Floor)
		}
		fmt.Fprintf(w, "Trust: %s\n", line)
	}
	if t.Floor != "" {
		fmt.Fprintf(w, "Trust: signature floor %s\n", t.Floor)
	}
	if t.Family != "" {
		fmt.Fprintf(w, "Trust: signer family %s\n", t.Family)
	}
	for _, qualifier := range [...]string{t.FloorStatus, t.StoredHeightStatus, t.FileMeshStatus, t.StoredSignerStatus} {
		if qualifier != "" {
			fmt.Fprintf(w, "Trust: %s\n", qualifier)
		}
	}
	if t.Reset != nil {
		if t.Reset.Ready != "" {
			fmt.Fprintf(w, "Trust: reset store ready for %s\n", t.Reset.Ready)
		} else {
			fmt.Fprintf(w, "Trust: reset store waits: %s\n", t.Reset.Waits)
		}
	}
	if t.NotPersisted != nil {
		keys := make([]string, 0, len(t.NotPersisted.Keys))
		for _, key := range t.NotPersisted.Keys {
			keys = append(keys, fingerprint(key))
		}
		set := "none"
		if len(keys) != 0 {
			set = strings.Join(keys, ", ")
		}
		fmt.Fprintf(w, "Trust: compromised keys not persisted: %s, %s failed\n", set, t.NotPersisted.Stage)
	}
}

// RenderTrustDebug writes the verified held snapshot. The offered candidate is
// described only as a refusal, never as the document in force.
func RenderTrustDebug(w io.Writer, d TrustDebug) {
	rows := [][]string{{"Path", d.Path}}
	if d.Height == nil {
		rows = append(rows, []string{"Held", "no snapshot"})
	} else {
		algorithm := 0
		switch d.Algorithm {
		case "Ed25519":
			algorithm = -19
		case "ESP256":
			algorithm = -9
		case "ESP384":
			algorithm = -51
		case "ML-DSA-44":
			algorithm = -48
		case "ML-DSA-65":
			algorithm = -49
		case "ML-DSA-87":
			algorithm = -50
		}
		rows = append(rows,
			[]string{"Height", fmt.Sprint(*d.Height)},
			[]string{"Previous", d.Previous},
			[]string{"Digest", d.Digest},
			[]string{"Algorithm", fmt.Sprintf("%s (%d)", d.Algorithm, algorithm)},
			[]string{"Key", d.Key},
			[]string{"Read at", d.ReadAt})
		if d.Floor != "" {
			rows = append(rows, []string{"Floor", d.Floor})
		}
		if d.Family != "" {
			rows = append(rows, []string{"Family", d.Family})
		}
		if d.Nodes != nil && d.Organizations != nil && d.Shared != nil {
			rows = append(rows, []string{"Nodes", fmt.Sprintf("%d in %d organizations, %d sharing a key", *d.Nodes, *d.Organizations, *d.Shared)})
		}
	}
	if d.Refused != nil {
		refusal := d.Refused.Reason
		if d.Refused.Height != nil {
			refusal = fmt.Sprintf("height %d (%s)", *d.Refused.Height, refusal)
		}
		rows = append(rows, []string{"Refused", refusal + " at " + d.Refused.At})
	}
	pairs(w, rows)
}
