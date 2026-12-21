// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

// cookie2 is a COOKIE2 notify of data
// RFC 4555 section 4.2.5: "The Protocol ID and SPI Size fields are set to zero."
func cookie2(data []byte) RawPayload {
	return RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_COOKIE2, Data: data})}
}

// copiedCookies is the COOKIE2 notifies the answer to an INFORMATIONAL request of inner carries, one with the data of each the request holds
// RFC 4555 section 3.7: "the recipient of an INFORMATIONAL request MUST copy the notification as-is to the response."
// section 4.2.5: "The data associated with this notification MUST be between 8 and 64 octets in length (inclusive)"
// RFC 7296 section 3.10 on the Protocol ID: "If the SPI field is empty, this field MUST be sent as zero and MUST be ignored on receipt."
// so a COOKIE2 of another length or with an SPI is passed over as an unknown status notify is
func copiedCookies(inner []RawPayload) []RawPayload {
	var copied []RawPayload
	for _, p := range inner {
		if p.Type != PayloadN {
			continue
		}
		notify, err := DecodeNotify(p.Body)
		if err != nil || notify.Type != N_COOKIE2 || len(notify.SPI) != 0 || len(notify.Data) < minCookie2Len || len(notify.Data) > maxCookie2Len {
			continue
		}
		copied = append(copied, cookie2(notify.Data))
	}
	return copied
}
