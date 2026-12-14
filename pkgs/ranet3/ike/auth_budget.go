// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"fmt"
	"maps"
	"slices"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/trust"
)

// authMethodsLen is the octets of the SUPPORTED_AUTH_METHODS notification a message carries for order, its generic header with them
func authMethodsLen(order []trust.DeviceAlgorithm) int {
	return genericPayloadHeaderLen + len(authMethods(order).Body)
}

// authPayloadLen is the octets of an AUTH payload signed under algorithm, its generic header with them
func authPayloadLen(algorithm trust.DeviceAlgorithm) int {
	info, err := algorithm.Info()
	if err != nil {
		return 0
	}
	return genericPayloadHeaderLen + 5 + len(algorithmIdentifier(algorithm)) + info.SignatureSize
}

// CheckAuthBudget refuses aliases under which an IKE_AUTH request this node sends would pass the reassemblyLimit of its peer at the floor
// a request presents an IDi alias to an endpoint an auth.aliases.local entry covers and asks for an IDr alias only where exactly one auth.aliases.remote entry names the endpoint, and every payload else it holds has a fixed length
// so the two alias data lengths, the largest AUTH payload this node signs under lists with keys and the SUPPORTED_AUTH_METHODS notification of the lists' sig list must stay within authBudgetIPv4, or within authBudgetIPv6 where ipv4 is false and no endpoint of this node is of IPv4
// an Ed25519 or ML-DSA-44 node always fits, since two aliases of maxAliasDataLen, either AUTH and the notification of all four algorithms stay within authBudgetIPv4
func (a Aliases) CheckAuthBudget(lists Suites, keys []trust.DeviceSigner, ipv4 bool) error {
	largest, signer := 0, trust.DeviceAlgorithm(0)
	for _, algorithm := range lists.Sig() {
		if slices.ContainsFunc(keys, func(key trust.DeviceSigner) bool { return key.Algorithm == algorithm }) && authPayloadLen(algorithm) > largest {
			largest, signer = authPayloadLen(algorithm), algorithm
		}
	}
	announced := authMethodsLen(lists.Sig())
	budget, floor := authBudgetIPv6, "IPv6 floor of 1280"
	if ipv4 {
		budget, floor = authBudgetIPv4, "IPv4 floor of 576"
	}
	var endpoints []identity.Identity
	for _, kind := range aliasKinds {
		table := a.Remote.table(kind)
		for _, written := range slices.Sorted(maps.Keys(table)) {
			if !slices.Contains(endpoints, table[written]) {
				endpoints = append(endpoints, table[written])
			}
		}
	}
	for _, endpoint := range endpoints {
		idi, err := a.presented(endpoint)
		if err != nil {
			return err
		}
		asking, err := a.Remote.naming(endpoint)
		if err != nil {
			return err
		}
		if idi == nil || len(asking) != 1 {
			continue
		}
		// each ID payload body opens with the ID Type and three reserved octets before its data
		presentedData, askedData := len(idi)-4, len(asking[0])-4
		if presentedData+askedData+largest+announced > budget {
			return fmt.Errorf("ike: auth.aliases present %s with %d octets of IDi data and ask it for %d of IDr data, which with the %d-octet AUTH payload of %s and the %d-octet SUPPORTED_AUTH_METHODS notification pass the %d octets an IKE_AUTH request carries at the %s within the reassembly limit of %d",
				endpoint, presentedData, askedData, largest, algorithmName(signer), announced, budget, floor, reassemblyLimit)
		}
	}
	return nil
}
