// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"ranet3.com/pkgs/ranet3/identity"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/trust"
)

// document holds what one end reads of a trust document that a test changes, the keys the end signs under and those of its peer
type document struct {
	mu     sync.Mutex
	peer   identity.Identity
	local  []trust.DeviceSigner
	remote []trust.DeviceVerifier
}

func (d *document) set(local, remote []trust.DeviceSigner) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.local, d.remote = local, publics(remote)
}

func (d *document) authority(peer identity.Identity, use func([]trust.DeviceSigner, []trust.DeviceVerifier) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if peer != d.peer {
		return fmt.Errorf("the document was asked for %s", peer)
	}
	return use(d.local, d.remote)
}

// documentedPair is signedPair with a document at each end, each holding every key of both
func documentedPair(t *testing.T, dialing, answering []trust.DeviceSigner, lists Suites) (cfg PeerConfig, h *responderHarness, dial, answer *document, sent func() int32) {
	t.Helper()
	cfg, h, _, counted := signedPair(t, dialing, answering, lists, lists)
	dial, answer = &document{peer: cfg.Remote}, &document{peer: cfg.Local}
	dial.set(dialing, answering)
	answer.set(answering, dialing)
	cfg.Authority, h.responder.cfg.Authority = dial.authority, answer.authority
	return cfg, h, dial, answer, counted[0].Load
}

// each end holds an Ed25519 key another record holds too and an ML-DSA-87 key of its own, and its document counts the second alone
// whatever order the list has them in, both ends sign under ML-DSA-87
func TestAuthorityLeavesASharedKeyUnused(t *testing.T) {
	near := []trust.DeviceSigner{fixedKey(t, trust.Ed25519, 1), fixedKey(t, trust.MLDSA87, 2)}
	far := []trust.DeviceSigner{fixedKey(t, trust.Ed25519, 3), fixedKey(t, trust.MLDSA87, 4)}
	for _, order := range [][]trust.DeviceAlgorithm{{trust.Ed25519, trust.MLDSA87}, {trust.MLDSA87, trust.Ed25519}} {
		t.Run(algorithmName(order[0])+" first", bubble.Run(func(t *testing.T) {
			cfg, h, dial, answer, _ := documentedPair(t, near, far, sigLists(false, order...))
			dial.set(near[1:], far[1:])
			answer.set(far[1:], near[1:])
			initiator, responder := dialPaused(t, h, cfg)
			defer initiator.Mux().Close()
			defer responder.Mux().Close()
			for name, s := range map[string]*Session{"dialed": initiator, "answered": responder} {
				if local, remote := s.Auth(); local != trust.MLDSA87 || remote != trust.MLDSA87 {
					t.Errorf("the session this end %s authenticated under %s and %s, want mldsa87 both", name, algorithmName(local), algorithmName(remote))
				}
			}
		}))
	}
}

// documentChange is a change of the documents at the two ends between the IKE_SA_INIT and the AUTH a key would sign or judge
type documentChange struct {
	name string
	// near and far hold the keys of each end as the handshake starts
	near, far []trust.DeviceSigner
	change    func(dial, answer *document)
	// sent is how many IKE_AUTH requests leave
	sent int32
}

// documentChanges has a key stop counting at each end, since another record holds it now
func documentChanges(t *testing.T) []documentChange {
	near := []trust.DeviceSigner{fixedKey(t, trust.Ed25519, 1), fixedKey(t, trust.MLDSA87, 2)}
	far := []trust.DeviceSigner{fixedKey(t, trust.Ed25519, 3), fixedKey(t, trust.MLDSA87, 4)}
	another := fixedKey(t, trust.Ed25519, 5)
	return []documentChange{
		{"the dialing end's own", near[:1], far, func(dial, _ *document) { dial.set(nil, far) }, 0},
		{"the answering end's at the dialing end", near[:1], far[:1], func(dial, _ *document) { dial.set(near[:1], nil) }, 0},
		{"the answering end's own", near, far[:1], func(_, answer *document) { answer.set(nil, near) }, 1},
		{"the one that verified the dialing end", near, far, func(_, answer *document) { answer.set(far, near[1:]) }, 1},
		{"the one that verified the dialing end, with another of its algorithm", near, far,
			func(_, answer *document) { answer.set(far, []trust.DeviceSigner{another, near[1]}) }, 1},
	}
}

// a key that stops counting signs and judges nothing, and no AUTH leaves
func TestKeyThatStopsCountingSignsAndJudgesNothing(t *testing.T) {
	for _, test := range documentChanges(t) {
		t.Run(test.name, bubble.Run(func(t *testing.T) {
			cfg, h, dial, answer, sent := documentedPair(t, test.near, test.far, sigLists(false, trust.Ed25519, trust.MLDSA87))
			cfg.RemotePort = relay(t, cfg.RemotePort, func(fromInitiator bool, header *Header, _ []byte) bool {
				if !fromInitiator && header.ExchangeType == IKE_SA_INIT {
					test.change(dial, answer)
				}
				return true
			})
			err := dialRefused(t, cfg)
			if got := sent(); got != test.sent {
				t.Errorf("the dialing end sent %d IKE_AUTH requests, want %d", got, test.sent)
			}
			if refused := strings.Contains(err.Error(), fmt.Sprintf("notify type %d", N_AUTHENTICATION_FAILED)); refused != (test.sent == 1) {
				t.Errorf("the dial ended with %v, want AUTHENTICATION_FAILED %v", err, test.sent == 1)
			}
			if len(h.sessions) != 0 {
				t.Error("the answering end handed over a session")
			}
		}))
	}
}

// an end that signs under a key its record holds and another holds too is refused at either end, though that signature verifies
func TestSignatureUnderASharedKeyIsRefused(t *testing.T) {
	near := []trust.DeviceSigner{fixedKey(t, trust.Ed25519, 1), fixedKey(t, trust.MLDSA87, 2)}
	far := []trust.DeviceSigner{fixedKey(t, trust.Ed25519, 3), fixedKey(t, trust.MLDSA87, 4)}
	lists := sigLists(false, trust.Ed25519, trust.MLDSA87)
	t.Run("answering end", bubble.Run(func(t *testing.T) {
		cfg, h, dial, _, sent := documentedPair(t, near, far, lists)
		dial.set(near[1:], far[1:])
		// the answering end reads no document and signs under the first algorithm of its list
		h.responder.cfg.Authority = nil
		err := dialRefused(t, cfg)
		if want := "the peer's AUTH is signed under ed25519, and its record enrolls no ed25519 key"; sent() == 0 || !strings.Contains(err.Error(), want) {
			t.Errorf("the dial ended with %v after %d IKE_AUTH requests, want %q", err, sent(), want)
		}
	}))
	t.Run("dialing end", bubble.Run(func(t *testing.T) {
		cfg, h, _, _, _ := documentedPair(t, near, far, lists)
		ring, refused := new(keyring), new(failures)
		exclusive := publics(near[1:])
		ring.keys.Store(&exclusive)
		h.responder.cfg.Trust, h.responder.cfg.Events = ring, refused.record
		if err := dialRefused(t, cfg); !strings.Contains(err.Error(), fmt.Sprintf("notify type %d", N_AUTHENTICATION_FAILED)) {
			t.Errorf("the dial ended with %v, want AUTHENTICATION_FAILED", err)
		}
		refused.awaitFailure(t, "the peer's AUTH is signed under ed25519, and its record enrolls no ed25519 key")
	}))
}

// an Authority that returns nil though it never used the keys, or keeps the error of that use to itself, has no AUTH leave at either end
func TestAuthorityThatHidesItsFailureSendsNoAUTH(t *testing.T) {
	near, far := []trust.DeviceSigner{fixedKey(t, trust.Ed25519, 1)}, []trust.DeviceSigner{fixedKey(t, trust.Ed25519, 3)}
	// after is a with every call past the first n replaced by hidden, which returns nil
	after := func(a Authority, n int32, hidden func(use func([]trust.DeviceSigner, []trust.DeviceVerifier) error)) Authority {
		var calls atomic.Int32
		return func(peer identity.Identity, use func([]trust.DeviceSigner, []trust.DeviceVerifier) error) error {
			if calls.Add(1) <= n {
				return a(peer, use)
			}
			hidden(use)
			return nil
		}
	}
	peers := publics(slices.Concat(near, far))
	for _, hiding := range []struct {
		name   string
		hidden func(use func([]trust.DeviceSigner, []trust.DeviceVerifier) error)
		want   string
		// signs is set where the choice of the key passes, which is all a dial asks ahead of its first message
		signs bool
	}{
		{"unused", func(func([]trust.DeviceSigner, []trust.DeviceVerifier) error) {}, errAuthorityUnused.Error(), false},
		{"error of the choice kept", func(use func([]trust.DeviceSigner, []trust.DeviceVerifier) error) { _ = use(nil, peers) },
			"holds no algorithm both of a local key and of a key in the peer's record", false},
		{"error of the signature kept", func(use func([]trust.DeviceSigner, []trust.DeviceVerifier) error) {
			_ = use([]trust.DeviceSigner{{Algorithm: trust.Ed25519}}, peers)
		}, "invalid ed25519 private key", true},
	} {
		for _, test := range []struct {
			name   string
			change func(cfg *PeerConfig, h *responderHarness)
			// sent is how many messages the dialing end sends, of which the second is its IKE_AUTH request
			sent int32
		}{
			{"ahead of the dial", func(cfg *PeerConfig, _ *responderHarness) { cfg.Authority = after(cfg.Authority, 0, hiding.hidden) }, 0},
			{"dialing end", func(cfg *PeerConfig, _ *responderHarness) { cfg.Authority = after(cfg.Authority, 1, hiding.hidden) }, 1},
			{"answering end", func(_ *PeerConfig, h *responderHarness) {
				h.responder.cfg.Authority = after(h.responder.cfg.Authority, 0, hiding.hidden)
			}, 2},
		} {
			if hiding.signs && test.sent == 0 {
				continue
			}
			t.Run(hiding.name+", "+test.name, bubble.Run(func(t *testing.T) {
				cfg, h, _, _, _ := documentedPair(t, near, far, sigLists(false, trust.Ed25519))
				refused, sent := new(failures), atomic.Int32{}
				h.responder.cfg.Events = refused.record
				test.change(&cfg, h)
				cfg.RemotePort = relay(t, cfg.RemotePort, func(fromInitiator bool, _ *Header, _ []byte) bool {
					if fromInitiator {
						sent.Add(1)
					}
					return true
				})
				err, want := dialRefused(t, cfg), hiding.want
				if test.name == "answering end" {
					refused.awaitFailure(t, want)
					want = fmt.Sprintf("notify type %d", N_AUTHENTICATION_FAILED)
				}
				if !strings.Contains(err.Error(), want) || sent.Load() != test.sent || len(h.sessions) != 0 {
					t.Errorf("the dial ended with %v after %d messages and the answering end handed over %d sessions, want %q after %d and none", err, sent.Load(), len(h.sessions), want, test.sent)
				}
			}))
		}
	}
}

// a dial its document gives no key for sends nothing at all
func TestDialWithoutAKeyThatCountsSendsNothing(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		near, far := []trust.DeviceSigner{fixedKey(t, trust.Ed25519, 1)}, []trust.DeviceSigner{fixedKey(t, trust.Ed25519, 3)}
		cfg, _, dial, _, _ := documentedPair(t, near, far, sigLists(false, trust.Ed25519))
		dial.set(nil, far)
		var sent []ExchangeType
		cfg.RemotePort = relay(t, cfg.RemotePort, func(_ bool, header *Header, _ []byte) bool {
			sent = append(sent, header.ExchangeType)
			return true
		})
		if err := dialRefused(t, cfg); !strings.Contains(err.Error(), "holds no algorithm both of a local key and of a key in the peer's record") || len(sent) != 0 {
			t.Errorf("the dial ended with %v after sending %v, want no message", err, sent)
		}
	})(t)
}
