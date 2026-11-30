// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build darwin && !ios

package dns

import (
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// TestNativeDarwinPathsReachTheLoopbackListener is rows Mc1 and Mc2: dig over
// UDP and over TCP reaches the listener on each loopback address, on a port of
// its own standing in for 53, and every query arrives on the loopback
func TestNativeDarwinPathsReachTheLoopbackListener(t *testing.T) {
	if os.Getenv("RANET3_DARWIN_NETTEST") != "1" {
		t.Skip("set RANET3_DARWIN_NETTEST=1 to run the native resolver rows")
	}
	dig, err := exec.LookPath("dig")
	if err != nil {
		t.Fatalf("the native rows need dig: %v", err)
	}
	for _, address := range listenAddresses {
		var datagrams, streams atomic.Int32
		drops := &Drops{}
		l := listenFree(t, address, fixedAnswer(&datagrams, &streams), drops)
		for _, transport := range []string{"+notcp", "+tcp"} {
			for kind, want := range map[string]netip.Addr{"A": fixedMember[dnsmessage.TypeA], "AAAA": fixedMember[dnsmessage.TypeAAAA]} {
				out, err := exec.Command(dig, "@"+address.String(), "-p", strconv.Itoa(int(l.address.Port())), transport, "+short", "+tries=1", "+time=2", "db."+fixedZone, kind).CombinedOutput()
				if err != nil || strings.TrimSpace(string(out)) != want.String() {
					t.Errorf("dig %s %s at %s answered %q, %v, want %s", transport, kind, address, out, err, want)
				}
			}
		}
		if datagrams.Load() != 2 || streams.Load() != 2 || drops.OffHost.Load() != 0 || drops.Unreported.Load() != 0 {
			t.Errorf("at %s: %d answered over UDP and %d over TCP, %d refused off-host and %d unreported", address, datagrams.Load(), streams.Load(), drops.OffHost.Load(), drops.Unreported.Load())
		}
	}
}
