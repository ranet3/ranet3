// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"encoding/base64"
	"encoding/hex"
	"log/slog"
	"slices"

	trustdoc "ranet3.com/pkgs/ranet3/trust"
)

// signerListed reports whether der is a configured authority key or a compromised one. A configured key is canonical padded
// base64, as trustdoc.ParseAuthorityKey requires, so equal keys are equal strings
func signerListed(der []byte, authority []string, compromised []trustdoc.CompromisedKey) bool {
	if slices.Contains(authority, base64.StdEncoding.EncodeToString(der)) {
		return true
	}
	_, found := compromisedEntry(compromised, der)
	return found
}

func warnUnlistedSigner(store string, held *TrustHeld, row trustdoc.Row) {
	slog.Warn("trust snapshot in force has a signer in neither auth.authority nor the compromised keys",
		"store", store, "row", string(row), "height", held.Verified.Payload.Height,
		"digest", hex.EncodeToString(held.Verified.Digest[:]), "signer", keyFingerprint(held.Verified.Key.DER))
}
