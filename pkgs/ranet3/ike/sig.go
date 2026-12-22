// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"cmp"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"
	"slices"
	"strings"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/trust"
)

// ErrAuthUnmet ends a session one of whose AUTH payloads was signed under an algorithm cap.crypto.ike.sig in force leaves out
var ErrAuthUnmet = errors.New("ike: cap.crypto.ike.sig leaves out an algorithm an AUTH of the session was signed under")

// validSigner reports whether key holds a private key of the algorithm it names
func validSigner(key trust.DeviceSigner) bool {
	info, err := key.Algorithm.Info()
	if err != nil {
		return false
	}
	switch private := key.Key.(type) {
	case ed25519.PrivateKey:
		return key.Algorithm == trust.Ed25519 && len(private) == ed25519.PrivateKeySize
	case *mldsa.PrivateKey:
		return key.Algorithm != trust.Ed25519 && private.PublicKey().Parameters() == info.Parameters
	}
	return false
}

// validSigners refuses a key unlike the algorithm it names and two keys of one algorithm
func validSigners(keys []trust.DeviceSigner) error {
	for i, key := range keys {
		if !validSigner(key) {
			return fmt.Errorf("ike: invalid %s private key", algorithmName(key.Algorithm))
		}
		if slices.ContainsFunc(keys[:i], func(held trust.DeviceSigner) bool { return held.Algorithm == key.Algorithm }) {
			return fmt.Errorf("ike: two %s private keys", algorithmName(key.Algorithm))
		}
	}
	return nil
}

// Authority calls use with the keys this node may sign under toward peer and the keys that may authenticate peer, both as they are now, and returns its error
// it lets neither change before use returned, and leaves both slices as they are after that
type Authority func(peer identity.Identity, use func(local []trust.DeviceSigner, remote []trust.DeviceVerifier) error) error

// errAuthorityUnused ends a handshake that an Authority gave neither keys nor an error
var errAuthorityUnused = errors.New("ike: no keys were read for the AUTH")

// with is a itself, whose nil error counts only where use ran and returned nil as well, and a nil Authority uses local and remote
func (a Authority) with(peer identity.Identity, local []trust.DeviceSigner, remote []trust.DeviceVerifier, use func([]trust.DeviceSigner, []trust.DeviceVerifier) error) error {
	if a == nil {
		return use(local, remote)
	}
	used := errAuthorityUnused
	err := a(peer, func(local []trust.DeviceSigner, remote []trust.DeviceVerifier) error {
		used = use(local, remote)
		return used
	})
	return cmp.Or(err, used)
}

// signedAuth is an AUTH payload body, the algorithm it was signed under and the keys of the peer's record the choice was made among, which also judge the peer's AUTH
type signedAuth struct {
	body      []byte
	algorithm trust.DeviceAlgorithm
	remote    []trust.DeviceVerifier
}

// sign makes this end's AUTH over octets under the key lists.signer picks, and a holds the keys still from the choice to the signature
func (a Authority) sign(peer identity.Identity, local []trust.DeviceSigner, remote []trust.DeviceVerifier, lists Suites, announced []trust.DeviceAlgorithm, fragments bool, octets []byte) (signed signedAuth, err error) {
	err = a.with(peer, local, remote, func(local []trust.DeviceSigner, remote []trust.DeviceVerifier) error {
		signer, err := lists.signer(local, remote, announced, fragments)
		if err != nil {
			return err
		}
		body, err := BuildAuth(signer, octets)
		signed = signedAuth{body: body, algorithm: signer.Algorithm, remote: remote}
		return err
	})
	return signed, err
}

// algorithmName is how cap.crypto.ike.sig spells algorithm
func algorithmName(algorithm trust.DeviceAlgorithm) string {
	if info, err := algorithm.Info(); err == nil {
		return info.Name
	}
	return fmt.Sprintf("algorithm %d", algorithm)
}

// signer is the local key this end's AUTH is signed with, of the first algorithm of cap.crypto.ike.sig the peer's record enrolls a key of and announced, its SUPPORTED_AUTH_METHODS, names
// toward a peer that announced nothing, or nothing this end can sign under, the record alone chooses, and the peer's own list judges that AUTH
func (s Suites) signer(locals []trust.DeviceSigner, remotes []trust.DeviceVerifier, announced []trust.DeviceAlgorithm, fragments bool) (trust.DeviceSigner, error) {
	// first is the local key of the first algorithm of the list the record enrolls a key of and usable allows
	first := func(usable func(trust.DeviceAlgorithm) bool) (trust.DeviceSigner, bool) {
		for _, algorithm := range s.Sig() {
			at := slices.IndexFunc(locals, func(key trust.DeviceSigner) bool { return key.Algorithm == algorithm })
			if at >= 0 && slices.ContainsFunc(remotes, func(key trust.DeviceVerifier) bool { return key.Algorithm == algorithm }) && usable(algorithm) {
				return locals[at], true
			}
		}
		return trust.DeviceSigner{}, false
	}
	if signer, ok := first(func(algorithm trust.DeviceAlgorithm) bool {
		return slices.Contains(announced, algorithm) && (fragments || algorithm == trust.Ed25519)
	}); ok {
		return signer, nil
	}
	if signer, ok := first(func(trust.DeviceAlgorithm) bool { return true }); ok {
		return signer, authFits(signer, fragments)
	}
	names := func(algorithms []trust.DeviceAlgorithm) string {
		if len(algorithms) == 0 {
			return "none"
		}
		spelled := make([]string, len(algorithms))
		for i, algorithm := range algorithms {
			spelled[i] = algorithmName(algorithm)
		}
		return strings.Join(spelled, ", ")
	}
	local := make([]trust.DeviceAlgorithm, len(locals))
	for i, key := range locals {
		local[i] = key.Algorithm
	}
	remote := make([]trust.DeviceAlgorithm, len(remotes))
	for i, key := range remotes {
		remote[i] = key.Algorithm
	}
	return trust.DeviceSigner{}, fmt.Errorf("ike: cap.crypto.ike.sig %s holds no algorithm both of a local key and of a key in the peer's record, which this node holds of %s and the peer's record enrolls of %s",
		names(s.Sig()), names(local), names(remote))
}

// verifier is the key of the peer's record that must verify authBody, of the algorithm it names, which cap.crypto.ike.sig must list
// an AUTH under any other algorithm is refused before it is verified, and is never tried against another key
// draft-ietf-ipsecme-ikev2-pqc-auth-12 section 9: "Deployments requiring protection against such an attack MUST require authentication using a PQC signature algorithm and MUST NOT allow fallback to traditional signature algorithm authentication."
func (s Suites) verifier(remotes []trust.DeviceVerifier, authBody []byte) (trust.DeviceVerifier, error) {
	algorithm, _, err := authAlgorithm(authBody)
	if err != nil {
		return trust.DeviceVerifier{}, err
	}
	if !slices.Contains(s.Sig(), algorithm) {
		return trust.DeviceVerifier{}, fmt.Errorf("ike: the peer's AUTH is signed under %s, which cap.crypto.ike.sig leaves out", algorithmName(algorithm))
	}
	at := slices.IndexFunc(remotes, func(key trust.DeviceVerifier) bool { return key.Algorithm == algorithm })
	if at < 0 {
		return trust.DeviceVerifier{}, fmt.Errorf("ike: the peer's AUTH is signed under %s, and its record enrolls no %s key", algorithmName(algorithm), algorithmName(algorithm))
	}
	return remotes[at], nil
}

// authFits refuses an AUTH under signer where IKE fragmentation was not negotiated, which every ML-DSA AUTH needs
// an ML-DSA AUTH payload of 2442 octets or more passes the 1280 octets of the IPv6 floor and the 576 of the IPv4 one, and only Ed25519 fits a datagram whole
// draft-ietf-ipsecme-ikev2-pqc-auth-12 section 3.2.1: "IKEv2 peers supporting the PQC authentication mechanism defined in this specification MUST support IKEv2 message fragmentation [RFC7383], since PQC public keys and signatures can be significantly larger than those used in traditional algorithms."
func authFits(signer trust.DeviceSigner, fragments bool) error {
	if signer.Algorithm == trust.Ed25519 || fragments {
		return nil
	}
	return fmt.Errorf("ike: the peer did not send IKEV2_FRAGMENTATION_SUPPORTED, which an AUTH under %s needs", algorithmName(signer.Algorithm))
}

// Auth is the algorithms the AUTH payloads that authenticated the session were signed under, this end's and the peer's, which each IKE SA a rekey makes inherits
func (s *Session) Auth() (local, remote trust.DeviceAlgorithm) {
	return s.authLocal, s.peerKey.Algorithm
}

// PeerKey is the key of the peer's record that verified its AUTH
func (s *Session) PeerKey() trust.DeviceVerifier { return s.peerKey }

// AuthUnmet names the AUTH of the session cap.crypto.ike.sig in force leaves out the algorithm of, nil while it lists both
// a rekey signs nothing, so only a new session meets a narrower list
// every session the initial exchanges hand over holds both, and one made otherwise has nothing to judge
func (s *Session) AuthUnmet() error {
	if s.peerKey.Key == nil {
		return nil
	}
	sig := s.lists().Sig()
	if !slices.Contains(sig, s.authLocal) {
		return fmt.Errorf("%w: this end's AUTH, signed under %s", ErrAuthUnmet, algorithmName(s.authLocal))
	}
	if !slices.Contains(sig, s.peerKey.Algorithm) {
		return fmt.Errorf("%w: the peer's AUTH, signed under %s", ErrAuthUnmet, algorithmName(s.peerKey.Algorithm))
	}
	return nil
}
