// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"os"
	"slices"
)

// ErrSignature means no supplied authority key verified the signed bytes.
var ErrSignature = errors.New("trust: no authority key verifies the signature")

// ErrAlgorithm means no supplied authority key has the algorithm the protected
// header names, so no signature was checked. The daemon supplies only the keys
// that are not compromised, so a key of that algorithm may exist and not be
// eligible. It tells only that the header names one of a fixed set of
// algorithms that no eligible key has, and nothing else of the file.
var ErrAlgorithm = fmt.Errorf("%w: no eligible authority key has the protected header's algorithm", ErrSignature)

// Authenticated is an intact, strictly decoded file whose signature verified.
// Its document profile is checked separately after the authority overlap check.
type Authenticated struct {
	payload Payload
	digest  [32]byte
	key     AuthorityKey
}

func (a Authenticated) Payload() Payload { return a.payload }

// Verified contains only a fully validated payload authenticated by a supplied key.
type Verified struct {
	Payload Payload
	Digest  [32]byte
	Key     AuthorityKey
}

func (a Authenticated) Validate() (Verified, error) {
	if err := a.payload.Validate(); err != nil {
		return Verified{}, refuseSigned(fmt.Errorf("trust: signed payload: %w", err))
	}
	return Verified{Payload: a.payload, Digest: a.digest, Key: a.key}, nil
}

// VerifySignedFile authenticates before decoding any payload member.
func VerifySignedFile(file []byte, keys []AuthorityKey) (Verified, error) {
	authenticated, err := AuthenticateSignedFile(file, keys)
	if err != nil {
		return Verified{}, err
	}
	return authenticated.Validate()
}

// AuthenticateSignedFile performs load steps 5a and 5b, before the overlap
// check and the field validation of step 7.
func AuthenticateSignedFile(file []byte, keys []AuthorityKey) (Authenticated, error) {
	if len(file) > MaxSignedBytes {
		return Authenticated{}, errSignedBytes
	}
	envelope, err := parseEnvelope(file)
	if err != nil {
		return Authenticated{}, &envelopeRefusal{fault: err}
	}
	return authenticateParsedEnvelope(file, envelope, keys)
}

func authenticateParsedEnvelope(file []byte, envelope signedEnvelope, keys []AuthorityKey) (Authenticated, error) {
	if !slices.ContainsFunc(keys, func(key AuthorityKey) bool { return key.Algorithm == envelope.Algorithm }) {
		return Authenticated{}, ErrAlgorithm
	}
	key, ok := verifySignature(envelope, keys)
	if !ok {
		return Authenticated{}, ErrSignature
	}
	payload, err := decodePayloadUnvalidated(envelope.Payload)
	if err != nil {
		return Authenticated{}, refuseSigned(fmt.Errorf("trust: signed payload: %w", err))
	}
	canonical := make([]byte, 0, len(file))
	canonical = append(canonical, 0xd2, 0x84)
	canonical = appendBstr(canonical, envelope.Protected)
	canonical = append(canonical, 0xa0)
	canonical = appendBstr(canonical, envelope.Payload)
	canonical = appendBstr(canonical, envelope.Signature)
	if !bytes.Equal(canonical, file) {
		return Authenticated{}, errors.New("trust: signed file is not canonical")
	}
	return Authenticated{payload: payload, digest: sha256.Sum256(envelope.Payload), key: key}, nil
}

func verifySignature(envelope signedEnvelope, keys []AuthorityKey) (AuthorityKey, bool) {
	structure := signatureStructure(envelope.Protected, envelope.Payload)
	var digest []byte
	if envelope.Algorithm == algorithmESP256 {
		sum := sha256.Sum256(structure)
		digest = sum[:]
	} else if envelope.Algorithm == algorithmESP384 {
		sum := sha512.Sum384(structure)
		digest = sum[:]
	}
	var r, s big.Int
	if digest != nil {
		half := len(envelope.Signature) / 2
		r.SetBytes(envelope.Signature[:half])
		s.SetBytes(envelope.Signature[half:])
	}
	for _, key := range keys {
		if key.Algorithm != envelope.Algorithm {
			continue
		}
		switch public := key.Public.(type) {
		case ed25519.PublicKey:
			if envelope.Algorithm == algorithmEd25519 && ed25519.Verify(public, structure, envelope.Signature) {
				return key, true
			}
		case *ecdsa.PublicKey:
			if (envelope.Algorithm == algorithmESP256 && public.Curve == elliptic.P256() ||
				envelope.Algorithm == algorithmESP384 && public.Curve == elliptic.P384()) &&
				ecdsa.Verify(public, digest, &r, &s) {
				return key, true
			}
		case *mldsa.PublicKey:
			// RFC 9964 section 5 signs the Sig_structure with pure ML-DSA and an empty context
			profile, ok := mldsaAuthority(public)
			if ok && profile.algorithm == envelope.Algorithm && mldsa.Verify(public, structure, envelope.Signature, nil) == nil {
				return key, true
			}
		}
	}
	return AuthorityKey{}, false
}

// ReadSignedFile reads and fully validates a signed file under supplied keys.
func ReadSignedFile(path string, keys []AuthorityKey) (Verified, error) {
	authenticated, err := ReadAuthenticatedFile(path, keys)
	if err != nil {
		return Verified{}, err
	}
	return authenticated.Validate()
}

// ReadAuthenticatedFile caps the read even if a file grows after stat or is a FIFO.
func ReadAuthenticatedFile(path string, keys []AuthorityKey) (Authenticated, error) {
	body, err := ReadSignedBytes(path)
	if err != nil {
		return Authenticated{}, err
	}
	return AuthenticateSignedFile(body, keys)
}

// ReadError is a signed file that was not read whole. Its Reason is ReadAbsent,
// ReadOverLimit, or ReadUnreadable followed by the system's own text where the
// system gives one. It holds no path and nothing of the file, so an output that
// names the path apart repeats it bounded, and Unwrap gives the cause.
type ReadError struct {
	Reason string
	cause  error
}

func (e *ReadError) Error() string { return "trust: signed file " + e.Reason }

func (e *ReadError) Unwrap() error { return e.cause }

// ReadSignedBytes reads the signed file at path, refusing one longer than
// MaxSignedBytes whatever its size reads, as a stream's does.
func ReadSignedBytes(path string) ([]byte, error) {
	unread := func(cause error) error {
		reason := ReadUnreadable
		var system *fs.PathError
		if errors.Is(cause, fs.ErrNotExist) {
			reason = ReadAbsent
		} else if errors.As(cause, &system) {
			// the system's own text, such as "permission denied", without the path the PathError holds
			reason += ": " + system.Err.Error()
		}
		return &ReadError{Reason: reason, cause: cause}
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, unread(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, unread(err)
	}
	if info.Size() > MaxSignedBytes {
		return nil, &ReadError{Reason: ReadOverLimit, cause: errSignedBytes}
	}
	limited := io.LimitReader(file, MaxSignedBytes+1)
	body := make([]byte, 0, info.Size()+1)
	for {
		if len(body) == cap(body) {
			body = slices.Grow(body, min(len(body), MaxSignedBytes+1-len(body)))
		}
		n, err := limited.Read(body[len(body):cap(body)])
		body = body[:len(body)+n]
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, unread(err)
		}
	}
	if len(body) > MaxSignedBytes {
		return nil, &ReadError{Reason: ReadOverLimit, cause: errSignedBytes}
	}
	return body, nil
}
