// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
)

// SignPayload signs a validated snapshot. Ed25519 and Go 1.27's ECDSA
// RFC 6979 signatures are deterministic, while ML-DSA signatures are hedged.
func SignPayload(payload Payload, signer crypto.Signer) ([]byte, error) {
	if err := payload.Validate(); err != nil {
		return nil, err
	}
	algorithm, err := authorityAlgorithm(signer.Public())
	if err != nil {
		return nil, err
	}
	profile, _ := algorithm.profile()
	body, err := encodePayload(payload)
	if err != nil {
		return nil, err
	}
	var width int
	var opts crypto.SignerOpts = crypto.Hash(0)
	switch algorithm {
	case algorithmESP256:
		width, opts = 32, crypto.SHA256
	case algorithmESP384:
		width, opts = 48, crypto.SHA384
	}
	file := make([]byte, 0, len(body)+len(profile.protected)+profile.signatureSize+16)
	file = append(file, 0xd2, 0x84)
	file = appendBstr(file, profile.protected)
	file = append(file, 0xa0)
	file = appendBstr(file, body)
	head := 2
	if profile.signatureSize >= 256 {
		head = 3
	}
	if len(file)+head+profile.signatureSize > MaxSignedBytes {
		return nil, errors.New("trust: signed file exceeds 64 MiB")
	}
	structure := signatureStructure(profile.protected, body)
	message := structure
	switch algorithm {
	case algorithmESP256:
		sum := sha256.Sum256(structure)
		message = sum[:]
	case algorithmESP384:
		sum := sha512.Sum384(structure)
		message = sum[:]
	}
	signature, err := signer.Sign(nil, message, opts)
	if err != nil {
		return nil, fmt.Errorf("trust: sign payload: %w", err)
	}
	if width != 0 {
		var pair struct{ R, S *big.Int }
		rest, err := asn1.Unmarshal(signature, &pair)
		if err != nil || len(rest) != 0 || pair.R == nil || pair.S == nil || pair.R.Sign() <= 0 || pair.S.Sign() <= 0 || pair.R.BitLen() > width*8 || pair.S.BitLen() > width*8 {
			return nil, errors.New("trust: invalid ECDSA signature")
		}
		signature = make([]byte, 2*width)
		pair.R.FillBytes(signature[:width])
		pair.S.FillBytes(signature[width:])
	}
	if len(signature) != profile.signatureSize {
		return nil, errors.New("trust: invalid signature length")
	}
	return appendBstr(file, signature), nil
}
