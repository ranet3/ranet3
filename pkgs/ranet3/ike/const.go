// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

// Package ike is an IKEv2 ([RFC 7296]) initiator and responder, negotiating a
// tunnel-mode Child SA that [ranet3.com/pkgs/ranet3/esp] then carries. It
// offers one set of transforms and no others: raw Ed25519 public key
// authentication ([RFC 7427] Digital Signature with an ASN1_DN identity, or an
// ID of another type [Aliases] names an endpoint by), a key exchange in X25519,
// P-384 or P-256, alone or followed by ML-KEM-768 or ML-KEM-1024 in an
// IKE_INTERMEDIATE exchange at setup and an IKE_FOLLOWUP_KE exchange at a
// rekey, as [RFC 9370] runs them, encryption in AES-GCM or ChaCha20-Poly1305, a
// PRF in HMAC-SHA2-384 or HMAC-SHA2-256, UDP encapsulation forced on, and
// 0.0.0.0/0 with ::/0 as the traffic selectors. A message larger than the path
// goes in the Encrypted Fragment payloads of [RFC 7383] to a peer that
// announced them, and such a peer's fragments are reassembled. [Suites] is the
// part of that set a session offers and accepts, in the order it prefers. It
// interoperates with a strongSwan responder configured the same way.
//
// Certificates, EAP, MOBIKE and the legacy transforms, CBC ciphers, MODP
// groups and SHA-1 or MD5, are left out rather than unfinished, and a peer
// proposing only those is refused.
//
// # What a caller uses
//
// Both roles run over a [ranet3.com/pkgs/ranet3/transport] hub, which
// the caller binds and hands in, because IKE and the ESP it negotiates share
// one UDP port.
//
//   - Dialing. [InitiateContext] takes a [PeerConfig] naming both
//     identities and both keys, and returns a [Session] holding the negotiated
//     [ChildSA]. [Session.Run] then drives that SA for its lifetime, answering
//     the peer's liveness checks and deletes and rekeying before a key
//     expires. [Session.SetChildHandler], [Session.SetChildRetireHandler] and
//     [Session.SetChildReplacementHandler] are where a rekey hands the caller
//     the replacement keys, tells it when outbound traffic moves to them and
//     takes the old SPI back.
//   - Answering. [NewResponder] takes a [ResponderConfig] whose [Trust]
//     gives the key that has to verify an initiator's asserted identity,
//     and [Responder.Serve] calls back with a [Session] and an [Accepted]
//     for each peer that authenticates. One responder serves every peer. Each
//     IKE_SA_INIT it accepts holds a half-open slot, a mux and the keys it
//     derived until IKE_AUTH completes or the handshake timeout passes. The
//     slots are bounded in total and for each source address, and under load,
//     or once its address holds two of them, an IKE_SA_INIT is answered with a
//     cookie before anything is held.
//   - Timing and transforms. [Crypto] is the cap.crypto capability, carrying
//     yaml, json and toml tags and the replay window alongside the rekey
//     intervals, since a session captures all of them when it is set up, and
//     the lists [Crypto.Suites] resolves, which a session reads at each
//     exchange. Its durations come from [ranet3.com/pkgs/ranet3/schema], and
//     the Default constants below give the values an absent block runs with.
//
// The message, payload and transform codecs are exported beside those, so a
// caller can build or read one exchange without driving a session. The
// constants here are numbered by [RFC 7296] and by the documents that add to
// it, [RFC 7383], [RFC 9242], [RFC 9370] and
// [draft-ietf-ipsecme-ikev2-mlkem-09], and each declaration names its section.
//
// [draft-ietf-ipsecme-ikev2-mlkem-09]: https://datatracker.ietf.org/doc/html/draft-ietf-ipsecme-ikev2-mlkem-09
// [RFC 7296]: https://www.rfc-editor.org/rfc/rfc7296
// [RFC 7383]: https://www.rfc-editor.org/rfc/rfc7383
// [RFC 7427]: https://www.rfc-editor.org/rfc/rfc7427
// [RFC 9242]: https://www.rfc-editor.org/rfc/rfc9242
// [RFC 9370]: https://www.rfc-editor.org/rfc/rfc9370
package ike

// Exchange types, RFC 7296 section 3.1.
type ExchangeType uint8

const (
	IKE_SA_INIT     ExchangeType = 34
	IKE_AUTH        ExchangeType = 35
	CREATE_CHILD_SA ExchangeType = 36
	INFORMATIONAL   ExchangeType = 37
	// RFC 9242 section 3.2 of IKE_INTERMEDIATE: "its Exchange Type is 43."
	IKE_INTERMEDIATE ExchangeType = 43
	// RFC 9370 section 2.2.4 of IKE_FOLLOWUP_KE: "Its Exchange Type value is 44."
	IKE_FOLLOWUP_KE ExchangeType = 44
)

// IKE header flags, RFC 7296 section 3.1.
const (
	FlagInitiator uint8 = 1 << 3
	FlagVersion   uint8 = 1 << 4
	FlagResponse  uint8 = 1 << 5
)

// Payload types, RFC 7296 section 3.2.
type PayloadType uint8

const (
	PayloadNone    PayloadType = 0
	PayloadSA      PayloadType = 33
	PayloadKE      PayloadType = 34
	PayloadIDi     PayloadType = 35
	PayloadIDr     PayloadType = 36
	PayloadCERT    PayloadType = 37
	PayloadCERTREQ PayloadType = 38
	PayloadAUTH    PayloadType = 39
	PayloadNonce   PayloadType = 40
	PayloadN       PayloadType = 41
	PayloadD       PayloadType = 42
	PayloadV       PayloadType = 43
	PayloadTSi     PayloadType = 44
	PayloadTSr     PayloadType = 45
	PayloadSK      PayloadType = 46
	PayloadCP      PayloadType = 47
	PayloadEAP     PayloadType = 48
	// RFC 7383 section 2.5: "The Encrypted Fragment payload is denoted SKF{...}, and its payload type is 53."
	PayloadSKF PayloadType = 53
)

// Protocol IDs, RFC 7296 section 3.3.1.
type ProtocolID uint8

const (
	ProtoIKE ProtocolID = 1
	ProtoAH  ProtocolID = 2
	ProtoESP ProtocolID = 3
)

// Transform types, RFC 7296 section 3.3.2.
type TransformType uint8

const (
	TransEncr  TransformType = 1
	TransPRF   TransformType = 2
	TransInteg TransformType = 3
	TransDH    TransformType = 4
	TransESN   TransformType = 5
	// RFC 9370 section 2.2.1: "seven new transform types are defined: Additional Key Exchange 1 (ADDKE1) with IANA-assigned value 6, Additional Key Exchange 2 (ADDKE2) (7), Additional Key Exchange 3 (ADDKE3) (8), Additional Key Exchange 4 (ADDKE4) (9), Additional Key Exchange 5 (ADDKE5) (10), Additional Key Exchange 6 (ADDKE6) (11), and Additional Key Exchange 7 (ADDKE7) (12)."
	TransADDKE1 TransformType = 6
	TransADDKE7 TransformType = 12
)

// RFC 9370 section 2.2.1: "The allowed Transform IDs for these transform types are the same as the IDs for Transform Type 4, so they all share a single IANA registry for Transform IDs."
func additional(t TransformType) bool { return t >= TransADDKE1 && t <= TransADDKE7 }

// Transform IDs we actually use (modern only). RFC 8247 / IANA IKEv2 registry.
const (
	// Encryption (Transform Type 1)
	ENCR_AES_GCM_16        uint16 = 20 // AEAD, 16-byte ICV, key length via attribute
	ENCR_CHACHA20_POLY1305 uint16 = 28 // AEAD, fixed 32-byte key + 4-byte salt

	// PRF (Transform Type 2)
	PRF_HMAC_SHA2_256 uint16 = 5
	PRF_HMAC_SHA2_384 uint16 = 6

	// Integrity (Transform Type 3). An AEAD cipher needs none, and RFC 7296
	// section 3.3.2's registry gives algorithm 0 the name NONE, so a peer may
	// say so either by omitting the transform or by offering that.
	INTEG_NONE uint16 = 0

	// DH groups (Transform Type 4)
	DH_ECP_256    uint16 = 19
	DH_ECP_384    uint16 = 20
	DH_CURVE25519 uint16 = 31

	// ML-KEM, which a Transform Type 4 ID names and an ADDKE type carries, draft-ietf-ipsecme-ikev2-mlkem-09 section 4 Table 2
	ML_KEM_768  uint16 = 36
	ML_KEM_1024 uint16 = 37

	// ESN (Transform Type 5)
	ESN_NO  uint16 = 0
	ESN_YES uint16 = 1
)

// Transform attribute types, RFC 7296 section 3.3.5.
const (
	AttrKeyLength uint16 = 14 // TV format, value in bits
)

// Notify message types we care about, RFC 7296 section 3.10.1.
type NotifyType uint16

const (
	N_NAT_DETECTION_SOURCE_IP      NotifyType = 16388
	N_NAT_DETECTION_DESTINATION_IP NotifyType = 16389

	N_UNSUPPORTED_CRITICAL_PAYLOAD NotifyType = 1
	N_INVALID_MAJOR_VERSION        NotifyType = 5
	N_INVALID_SYNTAX               NotifyType = 7
	N_INVALID_SPI                  NotifyType = 11
	N_AUTHENTICATION_FAILED        NotifyType = 24
	N_NO_PROPOSAL_CHOSEN           NotifyType = 14
	N_INVALID_KE_PAYLOAD           NotifyType = 17
	N_NO_ADDITIONAL_SAS            NotifyType = 35
	N_TS_UNACCEPTABLE              NotifyType = 38
	N_TEMPORARY_FAILURE            NotifyType = 43
	N_CHILD_SA_NOT_FOUND           NotifyType = 44
	// RFC 9370 section 2.2.4 of STATE_NOT_FOUND: "Its Notify Message Type value is 47, its Protocol ID and SPI Size are both set to 0, and the data is empty."
	N_STATE_NOT_FOUND NotifyType = 47
	N_REKEY_SA        NotifyType = 16393
	N_INITIAL_CONTACT NotifyType = 16384
	N_SET_WINDOW_SIZE NotifyType = 16385
	N_COOKIE          NotifyType = 16390
	// RFC 4555 section 4.2.5 of COOKIE2: "The Notify Message Type for this message is 16401."
	N_COOKIE2 NotifyType = 16401

	// N_SIGNATURE_HASH_ALGORITHMS, RFC 7427 section 4: without this in IKE_SA_INIT,
	// strongSwan assumes the peer only understands the classic RSA/ECDSA
	// AUTH methods and signs its own IKE_AUTH with those instead of RFC 7427
	// Digital Signature, which fails outright for an Ed25519 key (charon's
	// sign_classic() only handles KEY_RSA/KEY_ECDSA).
	N_SIGNATURE_HASH_ALGORITHMS NotifyType = 16431
	// RFC 7383 section 2.3: "Notify Message Type (2 octets) - MUST be 16430, the value assigned for the IKEV2_FRAGMENTATION_SUPPORTED notification."
	N_IKEV2_FRAGMENTATION_SUPPORTED NotifyType = 16430
	// RFC 9242 section 3.1: "The INTERMEDIATE_EXCHANGE_SUPPORTED is a Status Type IKEv2 notification with Notify Message Type 16438."
	N_INTERMEDIATE_EXCHANGE_SUPPORTED NotifyType = 16438
	// RFC 9593 section 3.2: "the Notify Message Type is set to 16443."
	N_SUPPORTED_AUTH_METHODS NotifyType = 16443
	// RFC 9370 section 2.2.4 of ADDITIONAL_KEY_EXCHANGE: "Its Notify Message Type value is 16441, and the Protocol ID and SPI Size are both set to 0."
	N_ADDITIONAL_KEY_EXCHANGE NotifyType = 16441
	// N_SEEN_ADDRESS is a status type of the private range in the IANA registry of IKEv2 Notify Message Status Types, 40960 to 65535, away from the range's start where other implementations number theirs
	// only a peer whose IKE_AUTH carried peerAddressVendor is asked with it, and its meaning is read from such a peer alone
	N_SEEN_ADDRESS NotifyType = 49152
	// N_LINK_QUESTION and N_LINK_ANSWER are the question of a link exchange and its answer, beside N_SEEN_ADDRESS in that range
	// only a peer whose IKE_AUTH carried linkAddressVendor is asked, and the types mean this between two such ends alone
	N_LINK_QUESTION NotifyType = 49153
	N_LINK_ANSWER   NotifyType = 49154
	// N_LINK_TAG ends an IKE_SA_INIT message between two ends that a link exchange gave a TagKey
	N_LINK_TAG NotifyType = 49155
)

// HashIdentity is RFC 8420's hash algorithm ID for the SIGNATURE_HASH_ALGORITHMS
// notify data (RFC 7427 section 3), for signature algorithms that hash the
// message themselves, which is how EdDSA is advertised.
const HashIdentity uint16 = 5

// Authentication methods, RFC 7296 section 3.8, extended by RFC 7427.
const (
	AuthDigitalSignature uint8 = 14 // RFC 7427 "Digital Signature"
)

// ID types, RFC 7296 section 3.5.
type IDType uint8

const (
	ID_IPV4_ADDR   IDType = 1
	ID_FQDN        IDType = 2
	ID_RFC822_ADDR IDType = 3
	ID_IPV6_ADDR   IDType = 5
	ID_DER_ASN1_DN IDType = 9
	ID_KEY_ID      IDType = 11
)

const NonESPMarkerLen = 4
