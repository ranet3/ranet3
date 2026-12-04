// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
)

// Scope names the objects one owner writes in Table: its chains, those whose
// name runs past Prefix among them, its named sets and its ct timeout
// objects. Its monitor watches the chains and the sets, never a timeout
// object, whose change the owner's next read finds, and Hold.Withdraw
// removes all of them. AnyChain has the monitor take every chain made or
// deleted in Table whatever its name, as one of Chains renamed out of them
// carries its new name from the rename on.
type Scope struct {
	Chains   []string
	Prefix   string
	Sets     []string
	Timeouts []string
	AnyChain bool
}

func (s Scope) chain(name string) bool {
	return slices.Contains(s.Chains, name) || s.Prefix != "" && len(name) > len(s.Prefix) && strings.HasPrefix(name, s.Prefix)
}

func (s Scope) set(name string) bool { return slices.Contains(s.Sets, name) }

// Monitor wakes its owner for another writer's change to Table or to its
// scope. A NixOS firewall reload flushes the whole ruleset, which takes every
// chain an owner wrote with it until its next pass, and a rule another writer
// adds, or a table it sets dormant, bypasses the chain as surely. A table
// message reaches every owner unless it is a NEWTABLE whose flags are 0: a
// table so made holds no owner's chain, and one so cleared bypasses no chain,
// so the owner that makes the table again first after a flush wakes no other,
// and a reload wakes each owner once.
//
// nf_tables sends a transaction's notifications as one run of datagrams that
// no other transaction's interleaves and ends the run with NFT_MSG_NEWGEN.
// Changed wakes at that message, once the change is whole, so once for each
// transaction whose change to the scope it reads. Missed wakes at each loss,
// an overflow, a datagram it cannot parse or a read error. A read error
// reopens the subscription, and Missed wakes again after rejoining so a
// change during the gap is read back. A loss may take a transaction's end,
// so it wakes Changed as well for a change read before it. An overflow
// congests the socket: the kernel reports it ahead of the datagrams still
// queued and drops every datagram it sends until a read leaves the queue
// empty. So the end of any transaction in that backlog may be gone, and
// from a loss to the next read that finds the queue already empty and returns
// EAGAIN, each change read wakes Changed at once. A transaction read in that
// span can wake Changed more than once. A transaction the kernel sends while
// the socket is congested is lost in whole or in part, so in that span each
// datagram read wakes Missed as well, and the EAGAIN read that ends it wakes Missed once
// more: the kernel clears the congestion in the read that empties the queue,
// so whatever it dropped was committed before that EAGAIN, and the owner's
// pass it wakes reads what changed.
type Monitor struct {
	mu   sync.Mutex
	file *os.File
	// read returns one datagram, or unix.EAGAIN once each time it finds the
	// queue empty
	read    func([]byte) (int, error)
	reopen  func() error
	pid     uint32
	scope   Scope
	changed chan struct{}
	missed  chan struct{}
	done    chan struct{}
	stop    chan struct{}
	closing atomic.Bool
}

// OpenMonitor joins the nf_tables notification group. owner is the socket
// the scope's owner writes through, whose own changes the kernel stamps with
// its port and which are not another writer's.
func OpenMonitor(owner *Conn, scope Scope) (*Monitor, error) {
	m, err := openMonitor(owner, scope)
	if err != nil {
		return nil, err
	}
	go m.run()
	return m, nil
}

// openMonitor is OpenMonitor's monitor with its socket open and its read
// installed, before its reads start
func openMonitor(owner *Conn, scope Scope) (*Monitor, error) {
	m := &Monitor{
		pid:     owner.link.Pid(),
		scope:   scope,
		changed: make(chan struct{}, 1),
		missed:  make(chan struct{}, 1),
		done:    make(chan struct{}),
		stop:    make(chan struct{}),
	}
	m.reopen = m.subscribe
	if err := m.subscribe(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Monitor) subscribe() error {
	file, err := netlink.Subscribe("nftables-monitor", unix.NETLINK_NETFILTER, 1<<(unix.NFNLGRP_NFTABLES-1), receiveBuffer)
	if err != nil {
		return err
	}
	raw, err := file.SyscallConn()
	if err != nil {
		_ = file.Close()
		return fmt.Errorf("nftables: read netfilter notification socket: %w", err)
	}
	m.mu.Lock()
	if m.closing.Load() {
		m.mu.Unlock()
		_ = file.Close()
		return os.ErrClosed
	}
	m.file = file
	m.read = m.drainingRead(raw)
	m.mu.Unlock()
	return nil
}

// drainingRead reads one datagram from raw at each call. The first time it
// finds the queue empty, and the first time after each datagram or error, it
// returns unix.EAGAIN, and the call after that waits for the next datagram.
func (m *Monitor) drainingRead(raw syscall.RawConn) func([]byte) (int, error) {
	told := false
	return func(buf []byte) (n int, err error) {
		waited := raw.Read(func(fd uintptr) bool {
			// a nonblocking read never sleeps, so no signal interrupts it
			n, err = unix.Read(int(fd), buf)
			return !errors.Is(err, unix.EAGAIN) || !told
		})
		switch {
		case waited != nil && m.closing.Load():
			return 0, os.ErrClosed
		case waited != nil:
			return 0, waited
		case err != nil:
			n = 0
		}
		told = errors.Is(err, unix.EAGAIN)
		return n, err
	}
}

func (m *Monitor) Changed() <-chan struct{} { return m.changed }

func (m *Monitor) Missed() <-chan struct{} { return m.missed }

// Done is closed once the monitor has stopped reading at Close, after which
// nothing wakes Changed or Missed
func (m *Monitor) Done() <-chan struct{} { return m.done }

func (m *Monitor) run() {
	defer close(m.done)
	buf := make([]byte, notificationReadSize)
	pending, lost := false, false
	end := func() {
		if pending {
			notify(m.changed)
		}
		pending = false
	}
	loss := func() {
		end()
		lost = true
		notify(m.missed)
	}
	for {
		n, err := m.read(buf)
		switch {
		case errors.Is(err, os.ErrClosed) && m.closing.Load():
			return
		case errors.Is(err, unix.EAGAIN):
			if lost {
				notify(m.missed)
			}
			lost = false
			continue
		case errors.Is(err, unix.ENOBUFS):
			loss()
			continue
		case err != nil:
			slog.Warn("nf_tables notification read failed, reconnecting", "table", Table, "chains", m.scope.Chains, "err", err)
			loss()
			m.mu.Lock()
			if m.file != nil {
				_ = m.file.Close()
				m.file = nil
			}
			m.mu.Unlock()
			delay := monitorRetryMin
			for {
				timer := time.NewTimer(delay)
				select {
				case <-m.stop:
					timer.Stop()
					return
				case <-timer.C:
				}
				if err := m.reopen(); err == nil {
					notify(m.missed)
					lost = false
					break
				} else if errors.Is(err, os.ErrClosed) && m.closing.Load() {
					return
				} else {
					slog.Warn("nf_tables notification subscription failed, retrying", "table", Table, "chains", m.scope.Chains, "err", err)
				}
				delay = min(2*delay, monitorRetryMax)
			}
			continue
		}
		if lost {
			notify(m.missed)
		}
		messages, err := netlink.ParseMessages(buf[:n])
		if err != nil {
			loss()
			continue
		}
		for _, message := range messages {
			switch {
			case message.Kind == Command(unix.NFT_MSG_NEWGEN):
				end()
			case m.scope.ChangedByAnother(message, m.pid):
				pending = true
				if lost {
					end()
				}
			}
		}
	}
}

func notify(signal chan<- struct{}) {
	select {
	case signal <- struct{}{}:
	default:
	}
}

func (m *Monitor) Close() error {
	// the poller fails a raw read on a closed file with an error os does not
	// export, so the read knows a close by this
	if m.closing.CompareAndSwap(false, true) {
		close(m.stop)
	}
	m.mu.Lock()
	var err error
	if m.file != nil {
		err = m.file.Close()
		m.file = nil
	}
	m.mu.Unlock()
	<-m.done
	return err
}

// ChangedByAnother is whether message is a change to Table, or to one of s's
// chains, any chain where s.AnyChain, a rule in one of s's chains, one of its
// sets or a set's elements, written through a socket other than pid. The
// table's deletion reaches every owner, and so does a NEWTABLE that sets a
// flag or carries no NFTA_TABLE_FLAGS. A NEWTABLE whose flags are 0 reaches
// none: it makes the table, which holds no chain until another message names
// one, or clears its flags, which takes no owner's chain and leaves nothing
// Contents.Read faults. The kernel puts the flags in every NEWTABLE
// (nf_tables_fill_table_info), notifies an element only from a transaction,
// never from a set's garbage collection or a packet's dynset, and notifies
// nothing for an owner's NewTable over the table as it stands
// (nf_tables_updtable).
func (s Scope) ChangedByAnother(message netlink.Message, pid uint32) bool {
	if message.Pid == pid || message.Kind>>8 != unix.NFNL_SUBSYS_NFTABLES || len(message.Data) < SizeofNfgenmsg || message.Data[0] != unix.NFPROTO_INET {
		return false
	}
	var table, name uint16
	var own func(string) bool
	switch message.Kind & 0xff {
	case unix.NFT_MSG_NEWTABLE, unix.NFT_MSG_DELTABLE:
		table = unix.NFTA_TABLE_NAME
	case unix.NFT_MSG_NEWCHAIN, unix.NFT_MSG_DELCHAIN:
		table, name, own = unix.NFTA_CHAIN_TABLE, unix.NFTA_CHAIN_NAME, s.chain
		if s.AnyChain {
			own = nil
		}
	case unix.NFT_MSG_NEWRULE, unix.NFT_MSG_DELRULE:
		table, name, own = unix.NFTA_RULE_TABLE, unix.NFTA_RULE_CHAIN, s.chain
	case unix.NFT_MSG_NEWSET, unix.NFT_MSG_DELSET:
		table, name, own = unix.NFTA_SET_TABLE, unix.NFTA_SET_NAME, s.set
	case unix.NFT_MSG_NEWSETELEM, unix.NFT_MSG_DELSETELEM:
		table, name, own = unix.NFTA_SET_ELEM_LIST_TABLE, unix.NFTA_SET_ELEM_LIST_SET, s.set
	default:
		return false
	}
	inTable, named, unflagged := false, own == nil, false
	for kind, value := range message.Attributes(SizeofNfgenmsg) {
		switch {
		case kind == table:
			inTable = unix.ByteSliceToString(value) == Table
		case kind == name && own != nil:
			named = own(unix.ByteSliceToString(value))
		case message.Kind&0xff == unix.NFT_MSG_NEWTABLE && kind == unix.NFTA_TABLE_FLAGS:
			unflagged = len(value) == 4 && binary.BigEndian.Uint32(value) == 0
		}
	}
	return inTable && named && !unflagged
}
