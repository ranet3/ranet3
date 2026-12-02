// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package dns

import (
	"fmt"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netnstest"
)

const (
	// serveLink is the link the VM's resolver routes the fixed zone over, the tun's default name
	serveLink = "ranet3"
	// serveFor bounds how long the VM check may take to drive the native resolver paths
	serveFor = 5 * time.Minute
)

// TestServeForNativePaths serves the fixed zone on port 53 of each listen
// address, beside a tun that stands for the mesh's and stays open, so its link
// has the carrier a resolver needs to route a zone over it. It runs only in
// the VM check of the native resolver paths, which names its report file in
// RANET3_DNS_REPORT, ends it by creating that file's name with .stop added, and
// reads what each listener answered from the report.
func TestServeForNativePaths(t *testing.T) {
	report := os.Getenv("RANET3_DNS_REPORT")
	if report == "" {
		t.Skip("the VM check of the native resolver paths runs this, naming its report file in RANET3_DNS_REPORT")
	}
	tun, err := openTUN(serveLink)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(tun)
	link, err := netnstest.OpenNetlink()
	if err != nil {
		t.Fatal(err)
	}
	defer link.Close()
	if err := link.AddAddresses(serveLink, netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("2001:db8::1/64")); err != nil {
		t.Fatal(err)
	}
	drops := &Drops{}
	type counts struct{ datagrams, streams atomic.Int32 }
	answered := map[netip.Addr]*counts{}
	for _, address := range listenAddresses {
		answered[address] = &counts{}
		l, err := listen(netip.AddrPortFrom(address, 53), fixedAnswer(&answered[address].datagrams, &answered[address].streams), drops)
		if err != nil {
			t.Fatal(err)
		}
		defer l.close()
	}
	if err := os.WriteFile(report, fmt.Appendf(nil, "listening\npid %d\n", os.Getpid()), 0o644); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(serveFor)
	for {
		if _, err := os.Stat(report + ".stop"); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no stop within %v", serveFor)
		}
		time.Sleep(100 * time.Millisecond)
	}
	text := ""
	for _, address := range listenAddresses {
		text += fmt.Sprintf("answered %s udp %d tcp %d\n", address, answered[address].datagrams.Load(), answered[address].streams.Load())
	}
	text += fmt.Sprintf("refused offhost %d unreported %d busy %d\n", drops.OffHost.Load(), drops.Unreported.Load(), drops.Busy.Load())
	if err := os.WriteFile(report, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}
