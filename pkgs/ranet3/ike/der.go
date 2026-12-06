// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package ike

import "ranet3.com/pkgs/ranet3/trust"

// Ed25519AlgorithmIdentifier is the DER SEQUENCE{OID 1.3.101.112} of RFC 8410, without parameters
// it is both the RFC 7427 signature AlgorithmIdentifier and the one inside a SubjectPublicKeyInfo
func Ed25519AlgorithmIdentifier() []byte {
	return []byte{0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70}
}

// algorithmIdentifier is the DER AlgorithmIdentifier of RFC 7427 an AUTH signed under algorithm carries, nil for none
// draft-ietf-ipsecme-ikev2-pqc-auth-12 section 6: "The three security levels of ML-DSA are identified via AlgorithmIdentifier ASN.1 objects, as specified in NIST [CSOR] and referenced in PKIX Algorithm Identifiers for the ML-DSA [RFC9881]."
// RFC 9881 section 2 names id-ml-dsa-44, -65 and -87 as arcs 17, 18 and 19 under 2.16.840.1.101.3.4.3, and: "The contents of the parameters component for each algorithm MUST be absent."
func algorithmIdentifier(algorithm trust.DeviceAlgorithm) []byte {
	mldsa := func(arc byte) []byte {
		return []byte{0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, arc}
	}
	switch algorithm {
	case trust.Ed25519:
		return Ed25519AlgorithmIdentifier()
	case trust.MLDSA44:
		return mldsa(17)
	case trust.MLDSA65:
		return mldsa(18)
	case trust.MLDSA87:
		return mldsa(19)
	}
	return nil
}
