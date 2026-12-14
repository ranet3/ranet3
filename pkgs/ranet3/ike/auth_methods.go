// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"slices"

	"ranet3.com/pkgs/ranet3/trust"
)

// authMethods carries the configured Digital Signature algorithms in preference order.
func authMethods(order []trust.DeviceAlgorithm) RawPayload {
	data := make([]byte, 0, len(order)*16)
	for _, algorithm := range order {
		identifier := algorithmIdentifier(algorithm)
		data = append(data, byte(3+len(identifier)), AuthDigitalSignature, 0)
		data = append(data, identifier...)
	}
	return RawPayload{Type: PayloadN, Body: EncodeNotify(Notify{Type: N_SUPPORTED_AUTH_METHODS, Data: data})}
}

// announcedMethods returns each algorithm once in the order first announced, an empty list where this end knows none of those announced, and nil where payloads announce nothing or are malformed
// a notification without data announces nothing, so a deferral whose list never comes leaves the peer's record to choose by
// certificates tells whether the peer sent this end a CERTREQ payload
// RFC 9593 section 3.2.2: "If the Cert Link field contains a non-zero value N, it means that the announced authentication method is intended to be used only with the N-th trust anchor (CA certificate) from the Certificate Request payload(s) sent by this peer."
// and: "If no Certificate Request payload were received, the content of this field MUST be ignored and treated as zero."
// this end presents no certificate under any trust anchor, so an announcement linked to one offers it nothing and is passed over
func announcedMethods(payloads []RawPayload, certificates bool) []trust.DeviceAlgorithm {
	var announced []trust.DeviceAlgorithm
	for _, payload := range payloads {
		if !authMethodsNotify(payload) {
			continue
		}
		notify, err := DecodeNotify(payload.Body)
		if err != nil || len(notify.SPI) != 0 {
			return nil
		}
		if announced == nil && len(notify.Data) > 0 {
			announced = make([]trust.DeviceAlgorithm, 0, len(deviceAlgorithms))
		}
		for data := notify.Data; len(data) > 0; {
			length := int(data[0])
			if length < 2 || length > len(data) {
				return nil
			}
			if length > 3 && data[1] == AuthDigitalSignature && (data[2] == 0 || !certificates) {
				identifier := data[3:length]
				for _, algorithm := range deviceAlgorithms {
					if bytes.Equal(identifier, algorithmIdentifier(algorithm)) && !slices.Contains(announced, algorithm) {
						announced = append(announced, algorithm)
						break
					}
				}
			}
			data = data[length:]
		}
	}
	return announced
}

func authMethodsNotify(payload RawPayload) bool {
	return payload.Type == PayloadN && len(payload.Body) >= 4 && NotifyType(binary.BigEndian.Uint16(payload.Body[2:4])) == N_SUPPORTED_AUTH_METHODS
}

// requestRoom is the octets of IKE message within which a request sent whole keeps its SUPPORTED_AUTH_METHODS notification, what a datagram at the floor of the peer's family carries, or less where the host knows a narrower path
// a path MTU above the floor widens nothing, since the host may have it from its interface alone and a request sent whole is resent as it was sealed
func (s *Session) requestRoom() int {
	_, room := s.floor()
	if mtu, err := s.knownMTU(); err == nil {
		room = min(room, mtu-around(s.mux.Endpoint().AddrPort()))
	}
	return room
}

// authRequest seals the IKE_AUTH request of inner with the SUPPORTED_AUTH_METHODS notification of methods at index at, where methods holds any, and readies it for its first send
// without IKE fragmentation the request goes whole, so where it passes requestRoom with the notification it goes without it, and ike.auth_methods.omitted records its size on the wire
func (s *Session) authRequest(header Header, inner []RawPayload, at int, methods []trust.DeviceAlgorithm) (*transmission, error) {
	if len(methods) == 0 {
		return s.sealRequest(s.current, header, inner)
	}
	request, err := s.sealRequest(s.current, header, slices.Insert(slices.Clone(inner), at, authMethods(methods)))
	if err != nil || s.fragments || len(request.message.whole) <= s.requestRoom() {
		return request, err
	}
	bare, err := s.sealRequest(s.current, header, inner)
	if err != nil {
		return nil, err
	}
	s.emit("ike.auth_methods.omitted", slog.Int("size", onWire(s.mux.Endpoint(), 1, len(bare.message.whole))))
	return bare, nil
}
