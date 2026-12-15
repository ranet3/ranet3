// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package trust

const (
	MaxSignedBytes       = 64 << 20
	MaxStoreBytes        = MaxSignedBytes + 192<<10 // Room beside a signed file at the limit for an ML-DSA-87 signer and 64 ML-DSA-87 compromised keys at the greatest floor, which take 170884 bytes.
	MaxConflictBytes     = 2*MaxStoreBytes + 16
	MaxJSONBytes         = 256 << 20
	MaxEntries           = 131072
	MaxHostAddresses     = 2 * MaxEntries
	MaxEndpoints         = 4 * MaxEntries
	MaxHeight            = 1<<53 - 1
	maxRefusalBytes      = 512      // A duplicate entry's text, the longest check that names two nodes, keeps each name of up to 183 bytes whole.
	maxAuthorityPEMBytes = 64 << 10 // Whole signing-key file cap before parsing, above unpadded PKCS8 PEMs for every key type.
	algorithmEd25519     = -19
	algorithmESP256      = -9
	algorithmESP384      = -51
)

// The reasons a ReadError gives. ReadUnreadable is followed by the system's own
// text, such as ": permission denied", where the system gives one.
const (
	ReadAbsent     = "absent"
	ReadOverLimit  = "over 64 MiB"
	ReadUnreadable = "unreadable"
)
