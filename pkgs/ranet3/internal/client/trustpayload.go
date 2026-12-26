// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

func keyFingerprint(der []byte) string {
	digest := sha256.Sum256(der)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
}

func heldAttrs(attrs map[string]string, prefix string, held *TrustHeld) {
	if held == nil {
		return
	}
	attrs[prefix+"height"] = fmt.Sprint(held.Verified.Payload.Height)
	attrs[prefix+"digest"] = hex.EncodeToString(held.Verified.Digest[:])
}

func (r *TrustResult) finishTrust(distributionPath, storePath string, floor, entry uint64, before *TrustHeld) {
	if r.FailureStage != "" {
		keys := make([]string, 0, len(r.NotPersisted))
		for _, entry := range r.NotPersisted {
			keys = append(keys, base64.StdEncoding.EncodeToString(entry.Key.DER))
		}
		encoded, _ := json.Marshal(keys)
		r.Events = append(r.Events, TrustEvent{Kind: "trust.persistence_failed", Attrs: map[string]string{
			"stage": string(r.FailureStage), "path": storePath, "keys": string(encoded),
		}})
	}
	attrs := map[string]string{"path": distributionPath}
	refused := func(reason string) {
		attrs["reason"] = reason
		heldAttrs(attrs, "held_", before)
		heldAttrs(attrs, "offered_", r.Offered)
		r.Events = append(r.Events, TrustEvent{Kind: "trust.refused", Attrs: attrs})
		r.Refused = &TrustRefusal{Reason: reason, At: time.Now().UTC()}
		if r.Offered != nil {
			height := r.Offered.Verified.Payload.Height
			r.Refused.Height = &height
			r.Refused.Digest = hex.EncodeToString(r.Offered.Verified.Digest[:])
		}
	}
	switch r.Row {
	case trustdoc.D2, trustdoc.D7, trustdoc.D8, trustdoc.D20, trustdoc.D21:
		if r.Offered != nil {
			attrs["height"] = fmt.Sprint(r.Offered.Verified.Payload.Height)
			attrs["digest"] = hex.EncodeToString(r.Offered.Verified.Digest[:])
			if r.Offered.Verified.Payload.Previous != nil {
				attrs["previous"] = hex.EncodeToString(r.Offered.Verified.Payload.Previous[:])
			}
			r.Events = append(r.Events, TrustEvent{Kind: "trust.accepted", Attrs: attrs})
		}
	case trustdoc.D9:
		attrs["reason"] = "recovery"
		heldAttrs(attrs, "held_", before)
		heldAttrs(attrs, "offered_", r.Offered)
		r.Events = append(r.Events, TrustEvent{Kind: "trust.accepted", Attrs: attrs})
	case trustdoc.D4, trustdoc.D22:
		refused("older")
	case trustdoc.D5, trustdoc.D23:
		reason := "conflict"
		if before != nil && r.Offered != nil && r.Offered.Verified.Payload.Height > before.Verified.Payload.Height {
			reason = "parent"
		}
		refused(reason)
	case trustdoc.D6:
		refused("parent")
	case trustdoc.D12:
		refused("file of another mesh")
	case trustdoc.D25:
		refused("stored signer below floor")
	case trustdoc.D26:
		refused("signer below floor")
	case trustdoc.D11, trustdoc.D13:
		refused(r.Failure)
		if r.duplicate != nil {
			attrs["family"] = "ipv6"
			if r.duplicate.Entry.Addr().Is4() {
				attrs["family"] = "ipv4"
			}
			attrs["owner"], attrs["other"] = r.duplicate.Owner, r.duplicate.Other
			r.Refused.Family, r.Refused.Owner, r.Refused.Other = attrs["family"], attrs["owner"], attrs["other"]
		}
	case trustdoc.D24:
		refused("stored signer compromised")
		attrs["stored_signer"] = keyFingerprint(before.Verified.Key.DER)
		for name, fact := range map[string]string{
			"floor_status": r.FloorStatus, "stored_height_status": r.StoredHeightStatus, "file_mesh_status": r.FileMeshStatus,
			"reset_ready": r.ResetReady, "reset_waits": r.ResetWaits,
		} {
			if fact != "" {
				attrs[name] = fact
			}
		}
	case trustdoc.C1, trustdoc.D16:
		r.Refused = &TrustRefusal{Reason: "config error", At: time.Now().UTC()}
	case trustdoc.D19:
		r.Refused = &TrustRefusal{Reason: "reload error", At: time.Now().UTC()}
		if r.Offered != nil {
			height := r.Offered.Verified.Payload.Height
			r.Refused.Height = &height
			r.Refused.Digest = hex.EncodeToString(r.Offered.Verified.Digest[:])
		}
	case trustdoc.D15:
		if !(r.Start && r.CanFallback && (r.Decision == trustdoc.D3 || r.Decision == trustdoc.D20)) {
			r.Refused = &TrustRefusal{Reason: r.Failure, At: time.Now().UTC()}
			if r.Offered != nil {
				height := r.Offered.Verified.Payload.Height
				r.Refused.Height = &height
				r.Refused.Digest = hex.EncodeToString(r.Offered.Verified.Digest[:])
			}
		}
	}
	if r.Row == trustdoc.D11 || r.Row == trustdoc.D22 || r.Row == trustdoc.D23 {
		if len(r.Events) != 0 && r.Events[len(r.Events)-1].Kind == "trust.refused" {
			r.Events[len(r.Events)-1].Attrs["stored_signer_status"] = signerNotListed
		}
	}
	if r.Failure == "" && r.Refused != nil {
		r.Failure = r.Refused.Reason
		if r.FileMeshStatus != "" {
			r.Failure += ", " + r.FileMeshStatus
		}
	}
	if r.FailureStage != "" && r.Row != trustdoc.D15 && r.Refused == nil {
		r.Refused = &TrustRefusal{Reason: r.Failure, At: time.Now().UTC()}
	}
	if r.Start && (rowRefuses(r.Row, true, before, r.Offered, floor, entry) || r.Row == trustdoc.D15 && !r.CanFallback) {
		r.Events = nil
	}
}

// judgeReset judges the reset facts of held, whose signer is compromised, after the writes of a load
func judgeReset(marker *TrustMarker, held, offered *TrustHeld, notPersisted []trustdoc.CompromisedKey, floor, entry uint64) resetFacts {
	var facts resetFacts
	facts.ResetReady, facts.ResetWaits = trustReadiness(marker, held, notPersisted)
	if floor == 0 {
		facts.FloorStatus = "floor not yet recorded"
	}
	facts.StoredHeightStatus = storedHeightStatus(held, entry)
	if offered != nil && held.Verified.Payload.Mesh != offered.Verified.Payload.Mesh {
		facts.FileMeshStatus = "file of another mesh"
	}
	return facts
}

// storedHeightStatus compares held, whose signer is compromised, with the height of that signer's auth.revoked entry, 0 for none
func storedHeightStatus(held *TrustHeld, entry uint64) string {
	if entry != 0 && held.Verified.Payload.Height > entry {
		return "stored height above the entry's"
	}
	return ""
}

func trustReadiness(marker *TrustMarker, held *TrustHeld, notPersisted []trustdoc.CompromisedKey) (ready, waits string) {
	if marker == nil || !marker.Synced {
		return "", "directory sync owed"
	}
	if !bytes.Equal(marker.Image.Signer.DER, held.Verified.Key.DER) {
		return "", "store's signer is " + keyFingerprint(marker.Image.Signer.DER)
	}
	if _, found := compromisedEntry(notPersisted, held.Verified.Key.DER); found {
		return "", keyFingerprint(held.Verified.Key.DER) + " not persisted"
	}
	return keyFingerprint(held.Verified.Key.DER), ""
}

// enrolledKeys is each key node's record enrolls, under key or keys
func enrolledKeys(node trustdoc.Node) []string {
	if node.Key == nil {
		return node.Keys
	}
	return append([]string{*node.Key}, node.Keys...)
}

// trustCounts counts document's records, their organizations and the records that hold a key another one holds
func trustCounts(document trustdoc.Document) (nodes, organizations, shared int) {
	holders := make(map[string]int)
	orgs := make(map[string]struct{})
	for _, node := range document.Nodes {
		nodes++
		name := node.Name
		for i := range name {
			if name[i] == '/' {
				orgs[name[:i]] = struct{}{}
				break
			}
		}
		for _, key := range enrolledKeys(node) {
			holders[key]++
		}
	}
	organizations = len(orgs)
	for _, node := range document.Nodes {
		if slices.ContainsFunc(enrolledKeys(node), func(key string) bool { return holders[key] > 1 }) {
			shared++
		}
	}
	return
}

func (r TrustResult) Status(cfg *config.Config) *control.TrustStatus {
	held := r.Held
	if r.Prepared != nil {
		held = r.Prepared
	}
	if r.Start && r.Row == trustdoc.D24 && held != nil && r.Offered != nil && held.Verified.Payload.Mesh != r.Offered.Verified.Payload.Mesh {
		return nil
	}
	if r.Start && (r.Row == trustdoc.C1 || r.Row == trustdoc.D1 || r.Row == trustdoc.D5 || r.Row == trustdoc.D6 || r.Row == trustdoc.D12 || r.Row == trustdoc.D14 || r.Row == trustdoc.D16 || r.Row == trustdoc.D19 || r.Row == trustdoc.D23 || r.Row == trustdoc.D25 || r.Row == trustdoc.D26 || r.Row == trustdoc.D15 && !r.CanFallback) {
		return nil
	}
	status := &control.TrustStatus{Path: cfg.Auth.Trust, Floor: cfg.Auth.Floor, Compromised: make([]control.TrustCompromised, 0)}
	if held != nil && cfg.Auth.Floor != "" {
		status.Family = held.Verified.Key.Family().String()
	}
	if held != nil {
		verified := held.Verified
		height := verified.Payload.Height
		status.Height = &height
		status.Digest = hex.EncodeToString(verified.Digest[:])
		if previous := verified.Payload.Previous; previous != nil {
			status.Previous = hex.EncodeToString(previous[:])
		}
		nodes, orgs, shared := trustCounts(verified.Payload.Document)
		status.Nodes, status.Organizations, status.Shared = &nodes, &orgs, &shared
		status.ReadAt = held.ReadAt.UTC().Format(time.RFC3339)
	}
	var compromised []trustdoc.CompromisedKey
	if r.Record != nil {
		compromised = r.Record.List
		for _, item := range r.Record.List {
			entry := control.TrustCompromised{Key: base64.StdEncoding.EncodeToString(item.Key.DER)}
			if item.Floor != 0 {
				floor := item.Floor
				entry.Floor = &floor
			}
			for _, configured := range cfg.Auth.Revoked {
				if configured.Key == entry.Key {
					entry.Entry = control.TrustEntry(configured.Height)
					// the facts of a refused load compare with that load's entry, which this status does not show
					if held != nil && bytes.Equal(item.Key.DER, held.Verified.Key.DER) {
						status.StoredHeightStatus = storedHeightStatus(held, configured.Height)
					}
					break
				}
			}
			status.Compromised = append(status.Compromised, entry)
		}
	}
	if held != nil && !signerListed(held.Verified.Key.DER, cfg.Auth.Authority, compromised) {
		status.StoredSignerStatus = signerNotListed
	}
	if r.FailureStage != "" {
		keys := make([]string, 0, len(r.NotPersisted))
		for _, entry := range r.NotPersisted {
			keys = append(keys, base64.StdEncoding.EncodeToString(entry.Key.DER))
		}
		status.NotPersisted = &control.TrustUnpersisted{Keys: keys, Stage: string(r.FailureStage)}
	}
	if r.resetFacts != (resetFacts{}) {
		status.Reset = &control.TrustReset{Ready: r.ResetReady, Waits: r.ResetWaits}
		status.FloorStatus, status.FileMeshStatus = r.FloorStatus, r.FileMeshStatus
	}
	if r.Refused != nil {
		status.Refused = &control.TrustRefusalView{
			Reason: r.Refused.Reason, At: r.Refused.At.UTC().Format(time.RFC3339),
			Height: r.Refused.Height, Digest: r.Refused.Digest,
			Family: r.Refused.Family, Owner: r.Refused.Owner, Other: r.Refused.Other,
		}
	}
	return status
}

func (r TrustResult) Debug(cfg *config.Config) *control.TrustDebug {
	status := r.Status(cfg)
	if status == nil {
		return nil
	}
	held := r.Held
	if r.Prepared != nil {
		held = r.Prepared
	}
	debug := &control.TrustDebug{
		Path: status.Path, Height: status.Height, Previous: status.Previous,
		Digest: status.Digest, ReadAt: status.ReadAt, Nodes: status.Nodes,
		Organizations: status.Organizations, Shared: status.Shared, Refused: status.Refused,
		Family: status.Family, Floor: status.Floor,
	}
	if held != nil {
		debug.Algorithm = held.Verified.Key.Algorithm.String()
		debug.Key = keyFingerprint(held.Verified.Key.DER)
		debug.Document = &held.Verified.Payload.Document
		if debug.Refused != nil {
			height := held.Verified.Payload.Height
			debug.Refused.HeldHeight = &height
			debug.Refused.HeldDigest = hex.EncodeToString(held.Verified.Digest[:])
		}
	}
	return debug
}

// ApplyFailure records a supplied pre-publication stage, without performing it.
func (r *TrustResult) ApplyFailure(stage string) {
	r.Row = trustdoc.D15
	r.Prepared = nil
	r.Applies = false
	r.Index = nil
	r.CanFallback = false
	r.Failure = "apply failed: " + stage
	r.Refused = &TrustRefusal{Reason: r.Failure, At: time.Now().UTC()}
	if r.Offered != nil {
		height := r.Offered.Verified.Payload.Height
		r.Refused.Height = &height
		r.Refused.Digest = hex.EncodeToString(r.Offered.Verified.Digest[:])
	}
	r.Events = slices.DeleteFunc(r.Events, func(event TrustEvent) bool {
		return event.Kind == "trust.accepted"
	})
}
