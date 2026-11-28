// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package control

const PathDebugTrust = PathDebug + "trust"

func init() { debugRead(PathDebugTrust, "trust", TrustSource.DebugTrust) }

// TrustSource reports the daemon's published verified snapshot and diagnostic.
type TrustSource interface {
	DebugTrust() TrustDebug
}

func (c *Client) Trust() (TrustDebug, error) { return read[TrustDebug](c, PathDebugTrust) }
