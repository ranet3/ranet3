// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"errors"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
	"ranet3.com/pkgs/ranet3/internal/netnstest"
)

// ownedName is a table OwnTable makes in these tests
const ownedName = "ranet3owned"

// decodeOwner reads the owner flag among a dumped table's others and the owner's port in network order, and neither from an
// attribute of another length
func TestDecodeOwnerReadsTheFlagAndThePort(t *testing.T) {
	message := func(attrs func(body []byte) []byte) netlink.Message {
		return netlink.Message{Data: attrs(netlink.PutAttrString(PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_TABLE_NAME, ownedName))}
	}
	for _, c := range []struct {
		name  string
		attrs func(body []byte) []byte
		owned bool
		port  uint32
	}{
		{"no flags", func(body []byte) []byte { return body }, false, 0},
		{"dormant", func(body []byte) []byte { return PutAttrBE32(body, unix.NFTA_TABLE_FLAGS, unix.NFT_TABLE_F_DORMANT) }, false, 0},
		{"owned", func(body []byte) []byte {
			return PutAttrBE32(PutAttrBE32(body, unix.NFTA_TABLE_FLAGS, tableOwner|unix.NFT_TABLE_F_DORMANT), tableOwnerPort, 0x01020304)
		}, true, 0x01020304},
		{"short attributes", func(body []byte) []byte {
			return netlink.PutAttr(netlink.PutAttr(body, unix.NFTA_TABLE_FLAGS, []byte{0, tableOwner}), tableOwnerPort, []byte{1})
		}, false, 0},
	} {
		if name, owned, port := decodeOwner(message(c.attrs)); name != ownedName || owned != c.owned || port != c.port {
			t.Errorf("%s: the table reads as %q, owned %v by port %#x, want %q, %v and %#x", c.name, name, owned, port, ownedName, c.owned, c.port)
		}
	}
}

// ownership reads who owns ownedName through conn
func ownership(t *testing.T, conn *Conn) Ownership {
	t.Helper()
	read, err := TableOwnership(conn, unix.NFPROTO_INET, ownedName)
	if err != nil {
		t.Fatal(err)
	}
	return read
}

// One socket at a time owns a table OwnTable made. The kernel refuses another's make and delete of it with EPERM, leaves it out of
// another's flush of the ruleset, and deletes it as the owner's socket closes. Beside a table that nobody owns it refuses the make
// with EEXIST.
func TestNftablesOwnedTableHasOneOwnerAndGoesWithItsSocket(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	owner, another := dial(t), dial(t)
	own := []Request{OwnTable(unix.NFPROTO_INET, ownedName)}
	if read := ownership(t, another); read != (Ownership{}) {
		t.Fatalf("precondition: before its make the table reads %+v", read)
	}
	if err := owner.Batch(own); err != nil {
		t.Fatalf("make the owned table: %v", err)
	}
	if read := ownership(t, owner); read != (Ownership{Held: true, Owned: true, Ours: true}) {
		t.Errorf("its owner reads the table as %+v, want it held, owned and its own", read)
	}
	if read := ownership(t, another); read != (Ownership{Held: true, Owned: true}) {
		t.Errorf("another socket reads the table as %+v, want it held and owned by somebody else", read)
	}
	for what, requests := range map[string][]Request{"make": own, "delete": {DeleteTable(unix.NFPROTO_INET, ownedName)}} {
		if err := another.Batch(requests); !errors.Is(err, unix.EPERM) {
			t.Errorf("another socket's %s of the owned table answered %v, want EPERM", what, err)
		}
	}
	// a delete that names no table is nft flush ruleset
	if err := another.Batch([]Request{{Kind: Command(unix.NFT_MSG_DELTABLE), Body: PutNfgenmsg(nil, unix.NFPROTO_UNSPEC)}}); err != nil {
		t.Errorf("another socket's flush of the ruleset beside the owned table: %v", err)
	}
	if read := ownership(t, owner); !read.Ours {
		t.Errorf("past another socket's flush of the ruleset its owner reads the table as %+v, want it kept", read)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	if read := ownership(t, another); read.Held {
		t.Errorf("once its owner's socket closed the table reads %+v, want it gone", read)
	}

	if err := another.Batch([]Request{NewTable(unix.NFPROTO_INET, ownedName)}); err != nil {
		t.Fatal(err)
	}
	if err := dial(t).Batch(own); !errors.Is(err, unix.EEXIST) {
		t.Errorf("the make beside a table that nobody owns answered %v, want EEXIST", err)
	}
	if read := ownership(t, another); read != (Ownership{Held: true}) {
		t.Errorf("a table that nobody owns reads %+v, want it held alone", read)
	}
}

// WithdrawIf hands the judge the table's chains and rules as listed, and removes nothing on its refusal, which it returns, whether
// or not another owner's hold would keep the table
func TestNftablesJudgedWithdrawalRemovesNothingOnARefusal(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	for name, holding := range map[string][]int{"beside other holders": {0, 1, 2}, "as the last holder": {2}} {
		t.Run(name, func(t *testing.T) {
			netnstest.EnterEmptyLoopbackDown(t)
			conn := dial(t)
			hs := writeOwners(t, conn, true)
			for owner := range hs {
				if !slices.Contains(holding, owner) {
					if _, err := hs[owner].Withdraw(conn, ownerScope(owner)); err != nil {
						t.Fatal(err)
					}
				}
			}
			before, refusal := held(t, conn), errors.New("refused for the test")
			var judged []string
			removed, err := hs[2].WithdrawIf(conn, ownerScope(2), func(chains []string, _ []Installed) error {
				judged = slices.Clone(chains)
				return refusal
			})
			if removed || !errors.Is(err, refusal) || !slices.Contains(judged, "fallback") {
				t.Errorf("the refused withdrawal answered %v, %v over the chains %q, want the refusal over the kill switch's", removed, err, judged)
			}
			if got := held(t, conn); !slices.Equal(got, before) || counted(t, conn) != len(holding) {
				t.Errorf("the refused withdrawal left %q with %d holders, want %q with %d", got, counted(t, conn), before, len(holding))
			}
			if removed, err := hs[2].WithdrawIf(conn, ownerScope(2), func([]string, []Installed) error { return nil }); !removed || err != nil {
				t.Errorf("the withdrawal its judge allows answered %v, %v", removed, err)
			}
			if got := held(t, conn); slices.Contains(got, "fallback") {
				t.Errorf("the withdrawal its judge allows left %q", got)
			}
		})
	}
}

// A judged withdrawal is judged anew where another transaction followed its listing, so it never deletes what the judge has not
// seen
func TestNftablesJudgedWithdrawalJudgesAChangeAnew(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn, another := dial(t), dial(t)
	hs := writeOwners(t, conn, true)
	refusal := errors.New("refused for the late chain")
	judged := 0
	removed, err := hs[2].WithdrawIf(conn, ownerScope(2), func(chains []string, _ []Installed) error {
		judged++
		if slices.Contains(chains, "late") {
			return refusal
		}
		return another.Batch([]Request{Chain{Table: Table, Name: "late", Hook: NoHook}.Create(unix.NFPROTO_INET)})
	})
	if removed || !errors.Is(err, refusal) || judged != 2 {
		t.Errorf("the withdrawal beside a transaction of another writer's answered %v, %v after %d judgments, want the second's refusal", removed, err, judged)
	}
	if got := held(t, conn); !slices.Contains(got, "fallback") {
		t.Errorf("the withdrawal beside a transaction of another writer's left %q, want the kill switch's chain among them", got)
	}
}

// A judged withdrawal the kernel refuses with nothing changed since its listing fails, keeps its hold and leaves the table as it was
func TestNftablesJudgedWithdrawalReportsTheKernelsRefusal(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("the real nftables path needs root on linux")
	}
	netnstest.EnterEmptyLoopbackDown(t)
	conn := dial(t)
	hs := writeOwners(t, conn, true, "other")
	rule, err := Chain{Table: Table, Name: "other"}.Rule(unix.NFPROTO_INET, "another writer's",
		slices.Concat(NFProto(unix.NFPROTO_IPV4), [][]byte{DestinationLoad(unix.NFPROTO_IPV4), Lookup(Set{Table: Table, Name: "lan4"}, false), Verdict(Accept)}))
	if err != nil {
		t.Fatal(err)
	}
	if err := dial(t).Batch([]Request{rule}); err != nil {
		t.Fatalf("another writer's rule looking lan4 up: %v", err)
	}
	before, holding := held(t, conn), counted(t, conn)
	removed, err := hs[2].WithdrawIf(conn, ownerScope(2), func([]string, []Installed) error { return nil })
	if removed || !errors.Is(err, unix.EBUSY) {
		t.Errorf("the withdrawal of a set another writer's rule looks up answered %v, %v, want EBUSY", removed, err)
	}
	if got := held(t, conn); !slices.Equal(got, before) || counted(t, conn) != holding {
		t.Errorf("the withdrawal the kernel refused left %q with %d holders, want %q with %d", got, counted(t, conn), before, holding)
	}
}
