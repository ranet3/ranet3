// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

import (
	"encoding/json"
	"errors"
	"strconv"

	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// TrustStatus describes the last published verified snapshot and its latest
// diagnostic. A refused candidate never replaces the held snapshot.
type TrustStatus struct {
	Path          string             `json:"path,omitempty"`
	Height        *uint64            `json:"height,omitempty"`
	Previous      string             `json:"previous,omitempty"`
	Digest        string             `json:"digest,omitempty"`
	Nodes         *int               `json:"nodes,omitempty"`
	Organizations *int               `json:"organizations,omitempty"`
	Shared        *int               `json:"shared,omitempty"`
	ReadAt        string             `json:"read_at,omitempty"`
	Family        string             `json:"family,omitempty"`
	Floor         string             `json:"floor,omitempty"`
	Compromised   []TrustCompromised `json:"compromised"`
	NotPersisted  *TrustUnpersisted  `json:"not_persisted,omitempty"`
	Reset         *TrustReset        `json:"reset,omitempty"`
	Refused       *TrustRefusalView  `json:"refused,omitempty"`

	FloorStatus        string `json:"floor_status,omitempty"`
	StoredHeightStatus string `json:"stored_height_status,omitempty"`
	FileMeshStatus     string `json:"file_mesh_status,omitempty"`
	StoredSignerStatus string `json:"stored_signer_status,omitempty"`
}

type TrustCompromised struct {
	Key   string     `json:"key"`
	Floor *uint64    `json:"floor,omitempty"`
	Entry TrustEntry `json:"entry"`
}

// TrustEntry is a compromised key's configured height, or zero when its
// revocation was removed. JSON writes a number or "removed", respectively.
type TrustEntry uint64

func (e TrustEntry) MarshalJSON() ([]byte, error) {
	if e == 0 {
		return []byte(`"removed"`), nil
	}
	return strconv.AppendUint(nil, uint64(e), 10), nil
}

func (e *TrustEntry) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		var state string
		if err := json.Unmarshal(data, &state); err != nil {
			return err
		}
		if state == "removed" {
			*e = 0
			return nil
		}
	}
	if len(data) == 0 || data[0] < '1' || data[0] > '9' {
		return errors.New("trust: entry must be a positive height or \"removed\"")
	}
	height, err := strconv.ParseUint(string(data), 10, 64)
	if err != nil {
		return err
	}
	*e = TrustEntry(height)
	return nil
}

func (e TrustEntry) String() string {
	if e == 0 {
		return "removed"
	}
	return strconv.FormatUint(uint64(e), 10)
}

type TrustUnpersisted struct {
	Keys  []string `json:"keys"`
	Stage string   `json:"stage"`
}

type TrustReset struct {
	Ready string `json:"ready,omitempty"`
	Waits string `json:"waits,omitempty"`
}

type TrustRefusalView struct {
	Reason     string  `json:"reason"`
	At         string  `json:"at"`
	Height     *uint64 `json:"height,omitempty"`
	Digest     string  `json:"digest,omitempty"`
	HeldHeight *uint64 `json:"held_height,omitempty"`
	HeldDigest string  `json:"held_digest,omitempty"`
	Family     string  `json:"family,omitempty"`
	Owner      string  `json:"owner,omitempty"`
	Other      string  `json:"other,omitempty"`
}

// TrustDebug includes the verified document held by the daemon, not the
// candidate from a refused reload.
type TrustDebug struct {
	Path          string             `json:"path,omitempty"`
	Height        *uint64            `json:"height,omitempty"`
	Previous      string             `json:"previous,omitempty"`
	Digest        string             `json:"digest,omitempty"`
	Algorithm     string             `json:"algorithm,omitempty"`
	Key           string             `json:"key,omitempty"`
	Family        string             `json:"family,omitempty"`
	Floor         string             `json:"floor,omitempty"`
	ReadAt        string             `json:"read_at,omitempty"`
	Nodes         *int               `json:"nodes,omitempty"`
	Organizations *int               `json:"organizations,omitempty"`
	Shared        *int               `json:"shared,omitempty"`
	Document      *trustdoc.Document `json:"document,omitempty"`
	Refused       *TrustRefusalView  `json:"refused,omitempty"`
}
