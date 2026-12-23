// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
)

// ErrNotSign1 means the signed file does not begin with a tag 18 COSE_Sign1 array.
var ErrNotSign1 = errors.New("trust: signed file is not tagged COSE_Sign1")

const mediaType = "application/vnd.ranet3.trust+cbor"

var protectedEd = append([]byte{0xa2, 0x01, 0x32, 0x03, 0x78, 0x21}, mediaType...)
var protectedP256 = append([]byte{0xa2, 0x01, 0x28, 0x03, 0x78, 0x21}, mediaType...)
var protectedP384 = append([]byte{0xa2, 0x01, 0x38, 0x32, 0x03, 0x78, 0x21}, mediaType...)
var protectedMLDSA44 = append([]byte{0xa2, 0x01, 0x38, 0x2f, 0x03, 0x78, 0x21}, mediaType...)
var protectedMLDSA65 = append([]byte{0xa2, 0x01, 0x38, 0x30, 0x03, 0x78, 0x21}, mediaType...)
var protectedMLDSA87 = append([]byte{0xa2, 0x01, 0x38, 0x31, 0x03, 0x78, 0x21}, mediaType...)

// COSEAlgorithm is a COSE signature algorithm identifier. Only the six of
// coseProfiles name an algorithm, and every other value verifies nothing.
type COSEAlgorithm int

// RFC 9964 section 8.1.1
const (
	algorithmMLDSA44 COSEAlgorithm = -48
	algorithmMLDSA65 COSEAlgorithm = -49
	algorithmMLDSA87 COSEAlgorithm = -50
)

// coseProfile is one algorithm's protected header, matched byte for byte, and
// its exact signature length. name is the registered COSE name and keyType the
// one a key is generated under. set is its ML-DSA parameter set, zero for a
// classical algorithm.
type coseProfile struct {
	algorithm     COSEAlgorithm
	name          string
	keyType       string
	protected     []byte
	signatureSize int
	set           DeviceAlgorithm
}

var coseProfiles = [...]coseProfile{
	{algorithm: algorithmEd25519, name: "Ed25519", keyType: "ed25519", protected: protectedEd, signatureSize: ed25519.SignatureSize},
	{algorithm: algorithmESP256, name: "ESP256", keyType: "p256", protected: protectedP256, signatureSize: 64},
	{algorithm: algorithmESP384, name: "ESP384", keyType: "p384", protected: protectedP384, signatureSize: 96},
	mldsaProfile(algorithmMLDSA44, "ML-DSA-44", protectedMLDSA44, MLDSA44),
	mldsaProfile(algorithmMLDSA65, "ML-DSA-65", protectedMLDSA65, MLDSA65),
	mldsaProfile(algorithmMLDSA87, "ML-DSA-87", protectedMLDSA87, MLDSA87),
}

func mldsaProfile(algorithm COSEAlgorithm, name string, protected []byte, set DeviceAlgorithm) coseProfile {
	info, err := set.Info()
	if err != nil {
		panic(err)
	}
	return coseProfile{algorithm: algorithm, name: name, keyType: info.Name, protected: protected, signatureSize: info.SignatureSize, set: set}
}

func (a COSEAlgorithm) profile() (coseProfile, bool) {
	for _, profile := range coseProfiles {
		if profile.algorithm == a {
			return profile, true
		}
	}
	return coseProfile{}, false
}

// String gives the registered COSE name, empty for a value that verifies nothing
func (a COSEAlgorithm) String() string {
	profile, _ := a.profile()
	return profile.name
}

// COSEAlgorithmNamed is the algorithm whose String is name, zero for any other name
func COSEAlgorithmNamed(name string) COSEAlgorithm {
	for _, profile := range coseProfiles {
		if profile.name == name {
			return profile.algorithm
		}
	}
	return 0
}

type signedEnvelope struct {
	Algorithm COSEAlgorithm
	Protected []byte
	Payload   []byte
	Signature []byte
}

var errSignedBytes = errors.New("trust: signed file exceeds 64 MiB")

func parseEnvelope(file []byte) (signedEnvelope, error) {
	if len(file) > MaxSignedBytes {
		return signedEnvelope{}, errSignedBytes
	}
	if len(file) < 2 || file[0] != 0xd2 || file[1] != 0x84 {
		return signedEnvelope{}, ErrNotSign1
	}
	at := 2
	protected, err := takeBstr(file, &at)
	if err != nil {
		return signedEnvelope{}, fmt.Errorf("trust: protected header: %w", err)
	}
	var profile coseProfile
	for _, candidate := range coseProfiles {
		if bytes.Equal(protected, candidate.protected) {
			profile = candidate
			break
		}
	}
	if profile.protected == nil {
		return signedEnvelope{}, errors.New("trust: unknown protected header")
	}
	if at >= len(file) || file[at] != 0xa0 {
		return signedEnvelope{}, errors.New("trust: unprotected header must be empty")
	}
	at++
	payload, err := takeBstr(file, &at)
	if err != nil {
		return signedEnvelope{}, fmt.Errorf("trust: payload: %w", err)
	}
	signature, err := takeBstr(file, &at)
	if err != nil {
		return signedEnvelope{}, fmt.Errorf("trust: signature: %w", err)
	}
	if at != len(file) {
		return signedEnvelope{}, errors.New("trust: bytes after signed file")
	}
	if len(signature) != profile.signatureSize {
		return signedEnvelope{}, fmt.Errorf("trust: signature has %d bytes, want %d", len(signature), profile.signatureSize)
	}
	return signedEnvelope{Algorithm: profile.algorithm, Protected: protected, Payload: payload, Signature: signature}, nil
}

// takeBstr borrows a definite canonical byte string directly from file.
func takeBstr(file []byte, at *int) ([]byte, error) {
	if *at >= len(file) || file[*at]>>5 != 2 {
		return nil, errors.New("expected byte string")
	}
	length := uint64(file[*at] & 0x1f)
	*at++
	switch length {
	case 24, 25, 26, 27:
		count := 1 << (length - 24)
		if count > len(file)-*at {
			return nil, errors.New("truncated length")
		}
		length = 0
		for i := range count {
			length = length<<8 | uint64(file[*at+i])
		}
		*at += count
		minimum := uint64(24)
		switch count {
		case 2:
			minimum = 256
		case 4:
			minimum = 65536
		case 8:
			minimum = 4294967296
		}
		if length < minimum {
			return nil, errors.New("nonminimal byte string length")
		}
	case 28, 29, 30, 31:
		return nil, errors.New("indefinite or reserved byte string length")
	}
	if length > uint64(len(file)-*at) {
		return nil, errors.New("truncated byte string")
	}
	data := file[*at : *at+int(length)]
	*at += int(length)
	return data, nil
}

func appendBstr(dst, data []byte) []byte {
	length := len(data)
	switch {
	case length < 24:
		dst = append(dst, 0x40|byte(length))
	case length < 256:
		dst = append(dst, 0x58, byte(length))
	case length < 65536:
		dst = append(dst, 0x59, byte(length>>8), byte(length))
	default:
		dst = append(dst, 0x5a, byte(length>>24), byte(length>>16), byte(length>>8), byte(length))
	}
	return append(dst, data...)
}

func signatureStructure(protected, payload []byte) []byte {
	structure := make([]byte, 0, len(payload)+len(protected)+32)
	structure = append(structure, 0x84, 0x6a)
	structure = append(structure, "Signature1"...)
	structure = appendBstr(structure, protected)
	structure = append(structure, 0x40)
	return appendBstr(structure, payload)
}
