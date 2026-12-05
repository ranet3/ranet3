// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"bytes"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/esp"
	"ranet3.com/pkgs/ranet3/internal/bubble"
	"ranet3.com/pkgs/ranet3/internal/logtest"
)

func TestChildByteLimitReachesInstalledSA(t *testing.T) {
	mux, _ := lifecycleMuxes(t)
	s := &Session{mux: mux, timing: RekeyTiming{ChildByteLimit: 72}}
	var installed ChildSA
	s.SetChildHandler(func(child ChildSA) error {
		installed = child
		return nil
	})
	if err := s.replaceChild(ChildSA{LocalSPI: 7}); err != nil {
		t.Fatal(err)
	}
	if installed.ByteLimit != 72 || s.Child().ByteLimit != 72 {
		t.Fatalf("the installed Child SA has byte limits %d and %d, want 72", installed.ByteLimit, s.Child().ByteLimit)
	}
}

func TestTimeAndByteLifetimesUseTheEarlierLimit(t *testing.T) {
	started := time.Now()
	child := ChildSA{
		EncrID: esp.ENCRAESGCM16, EncrKeyBits: 128,
		LocalSPI: 7, RemoteSPI: 8,
		OutboundKey: make([]byte, 20), InboundKey: make([]byte, 20),
		ByteLimit: 72,
	}
	for _, tc := range []struct {
		name      string
		byteFirst bool
	}{
		{"bytes first", true}, {"time first", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Session{child: child, childEstablished: started, childSpent: make(chan struct{}, 1),
				timing: RekeyTiming{ChildRekeyInterval: time.Hour, ChildByteLimit: child.ByteLimit}}
			keys := newDataplane(s)
			if tc.byteFirst {
				out, err := esp.NewOutbound(s.Child())
				if err != nil {
					t.Fatal(err)
				}
				for range 2 {
					if _, err := out.Seal(nil, esp.NextHeaderIPv4); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := out.Seal(nil, esp.NextHeaderIPv4); !errors.Is(err, esp.ErrByteLimit) {
					t.Fatalf("byte limit did not stop sending: %v", err)
				}
				s.ChildBytesSpent(child.LocalSPI)
				if !s.currentChildSpent() {
					t.Fatal("the byte lifetime did not end the Child SA")
				}
				if err := s.expireChild(started.Add(time.Minute)); err != nil {
					t.Fatal(err)
				}
				if len(keys.recorded()) != 0 {
					t.Fatal("the later time lifetime withdrew keys before its deadline")
				}
				return
			}
			if err := s.expireChild(started.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			if changes := keys.recorded(); len(changes) != 1 || !changes[0].removed || changes[0].spi != child.LocalSPI {
				t.Fatalf("time lifetime did not withdraw keys before the byte limit: %+v", changes)
			}
		})
	}
}

// RFC 7296 section 2.8: "If an SA has expired or is about to expire and rekeying attempts using the mechanisms described here fail, an implementation MUST close the IKE SA and any associated Child SAs and then MAY start new ones."
// the current Child SA's byte lifetime runs out and then the draining SA it replaced reports its own, both before Run reads either, as one receive batch over both SAs does, and with no rekey running the session closes the IKE SA
func TestSpentChildSAClosesTheIKESAThoughTheSAItReplacedReportsAfterIt(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		pair := dialRefusing(t, func(cfg *PeerConfig) {
			cfg.ChildRekeyInterval = time.Hour
			cfg.RekeyRetryInitial, cfg.RekeyRetryMax = time.Hour, time.Hour
		}, func(*Session, *Session) {})
		old := pair.initiator.Child()
		if err := pair.initiator.RekeyChildProactively(); err != nil {
			t.Fatalf("the Child SA rekey ended with %v", err)
		}
		for deadline := time.Now().Add(answerBudget); !draining(pair.initiator, old.LocalSPI); time.Sleep(recordPoll) {
			if time.Now().After(deadline) {
				t.Fatal("the replaced Child SA never began to drain")
			}
		}
		made := pair.initiator.Child()
		// Run reads the marks under childMu, so holding it puts both reports ahead of Run's read
		pair.initiator.childMu.Lock()
		pair.initiator.ChildBytesSpent(made.LocalSPI)
		pair.initiator.ChildBytesSpent(old.LocalSPI)
		pair.initiator.childMu.Unlock()
		err := pair.ended(t, "the session went on with its Child SA's bytes spent and no rekey running once the SA it replaced reported its own")
		if err == nil || !strings.Contains(err.Error(), "before a rekey replaced it") {
			t.Errorf("the session ended with %v, want its spent Child SA closing the IKE SA", err)
		}
	})(t)
}

// draining reports whether s retired the replaced SA whose inbound SPI is spi and still lets its inbound half drain
func draining(s *Session, spi uint32) bool {
	s.childMu.RLock()
	defer s.childMu.RUnlock()
	return s.retiring.LocalSPI == 0 && slices.ContainsFunc(s.retired, func(r childRetirement) bool { return r.spi == spi })
}

// a replaced SA that reports its bytes spent while the peer's rekey waits on it is read as spent once the peer's Delete of the new SA makes it current again, however often Run read the marks before
func TestReplacedSAMadeCurrentAgainStaysSpent(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		s, _, _, old, made, _ := heldSession(t)
		s.ChildBytesSpent(old.LocalSPI)
		if s.currentChildSpent() {
			t.Fatal("the session reads the new SA as spent once the SA it replaced reported its own")
		}
		if spis, err := s.deleteChildren([]uint32{made.RemoteSPI}); err != nil || !slices.Equal(spis, []uint32{made.LocalSPI}) {
			t.Fatalf("the peer's Delete of the SA its rekey made was answered with %08x, %v, want that SA's SPI", spis, err)
		}
		if !s.currentChildSpent() {
			t.Error("the replaced SA made current again lost its spent mark")
		}
	})(t)
}

// a draining SA that goes on refusing packets past its byte lifetime is logged and wakes Run once, however often Run reads the marks between its reports
func TestDrainingSAPastItsByteLifetimeIsLoggedOnce(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		var logged bytes.Buffer
		logtest.SetDefault(t, slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
		mux, _ := lifecycleMuxes(t)
		current, drained := ChildSA{LocalSPI: 0x10203040}, ChildSA{LocalSPI: 0x11213141}
		s := &Session{mux: mux, child: current, retired: []childRetirement{{drained.LocalSPI, time.Now().Add(childRetireDelay)}}, childSpent: make(chan struct{}, 1)}
		wakes := 0
		for range 3 {
			s.ChildBytesSpent(drained.LocalSPI)
			select {
			case <-s.childSpent:
				wakes++
			default:
			}
			if s.currentChildSpent() {
				t.Fatal("the session reads its current SA as spent once a draining SA reported its own")
			}
		}
		if lines := strings.Count(logged.String(), `msg="ike Child SA reached its byte lifetime"`); lines != 1 || wakes != 1 {
			t.Errorf("the draining SA was logged %d times and woke Run %d times, want once each", lines, wakes)
		}
	})(t)
}

// a mark lasts no longer than the session holds its SA, so a later Child SA under a spent SA's SPI starts unspent
func TestLaterChildSAUnderASpentSAsSPIStartsUnspent(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		mux, _ := lifecycleMuxes(t)
		first, second := ChildSA{LocalSPI: 0x10203040, RemoteSPI: 0x50607080}, ChildSA{LocalSPI: 0x11213141, RemoteSPI: 0x51617181}
		s := &Session{mux: mux, child: first, childSpent: make(chan struct{}, 1)}
		s.ChildBytesSpent(first.LocalSPI)
		if !s.currentChildSpent() {
			t.Fatal("the session does not read its spent Child SA as spent")
		}
		s.child = second
		if s.currentChildSpent() {
			t.Fatal("the session reads a new Child SA as spent once the one before it was")
		}
		s.child = ChildSA{LocalSPI: first.LocalSPI, RemoteSPI: 0x52627282}
		if s.currentChildSpent() {
			t.Error("a later Child SA under a spent SA's SPI reads as spent")
		}
	})(t)
}
