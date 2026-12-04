// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package ike

import (
	"errors"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/esp"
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
