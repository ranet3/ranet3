// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"slices"
)

func (p *netlinkPlatform) disarmSourcedPeers(r *Reconciler) error {
	p.sourcedVerified = false
	v := sourcedRuleView{p: p}
	if err := v.read(); err != nil {
		return err
	}
	var processed []Rule
	var debts []error
	for _, held := range v.rules {
		peer, retiring := r.sourcedRetiringPeer(held, r.table.Sourced, p.table.Proto)
		if !retiring || slices.Contains(processed, peer) {
			continue
		}
		processed = append(processed, peer)
		guard := sourcedGuardRule(peer.To, peer.From.Prefix)
		if sourcedAmbiguous(v.rules, peer, p.table.Proto) {
			if err := v.add(guard); err != nil {
				debts = append(debts, err)
			}
		}
		if sourcedShadowed(v.rules, peer, p.table.Proto) {
			continue
		}
		if err := v.remove(peer); err != nil {
			debts = append(debts, errors.Join(err, v.add(guard)))
		}
	}
	return errors.Join(debts...)
}
