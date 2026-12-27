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
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
)

// Scope names the objects one owner writes in Table: its chains, its named
// sets and its ct timeout objects. Its monitor watches the chains and the
// sets, never a timeout object, whose change the owner's next read finds, and
// Hold.Withdraw removes all of them. AnyChain has the monitor take every chain
// made or deleted in Table whatever its name. Without it the monitor still
// takes one of Chains renamed out of them, by its handle, as Monitor says.
type Scope struct {
	Chains   []string
	Sets     []string
	Timeouts []string
	AnyChain bool
}

func (s Scope) chain(name string) bool { return slices.Contains(s.Chains, name) }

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
// A chain keeps its handle across a rename, and nf_tables notifies the rename
// as a NEWCHAIN naming the new name alone, which no name of the scope matches,
// nor the rules of the chain under that name after it. So the monitor follows
// the handle of each chain of Table that carries one of the scope's names, as
// a dump read each time its socket has joined the group finds them and each
// NEWCHAIN and DELCHAIN after it changes them, whoever wrote it, and another
// writer's rename of such a chain out of the scope's names wakes Changed. The
// chain leaves the scope with that rename, and a handle the monitor does not
// hold is another owner's chain or none, which wakes nothing. A chain made
// again while the subscription was down, or whose notifications a loss took,
// carries a handle the monitor never held, so the monitor reads the handles
// again at each rejoin and at the read that ends each loss, before it wakes
// Missed, and reconnects while it cannot read them.
//
// nf_tables sends a transaction's notifications as one run of datagrams that
// no other transaction's interleaves and ends the run with NFT_MSG_NEWGEN.
// Changed wakes at that message, once the change is whole, so once for each
// transaction whose change to the scope it reads. Missed wakes at each loss,
// an overflow, a datagram it cannot parse or a read error. Reading is false
// from each loss until the read that ends it has read the handles again, and
// from a read error until the rejoin. A read error reopens the subscription,
// and Missed wakes again after rejoining so a change during the gap is read
// back. A loss may take a transaction's end,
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
//
// A socket that makes the table with the owner flag owns it: nf_tables refuses
// every other socket's change to it, and at that socket's close deletes the
// table, or clears the flag where the persist flag keeps it, with no
// notification (nft_rcv_nl_event in nf_tables_api.c). From each NEWTABLE of
// the table carrying the flag, from a read at the start that finds it, and from
// each wake of Missed, since a loss may take such a NEWTABLE, the monitor reads
// the table's flags each ownedPoll until a read finds the table gone or the
// flag cleared. That read wakes Changed, and the owner's pass then reads the
// table as the close left it. After a loss while no socket owns the table, the
// first read finds the flag clear and wakes Changed once more, a poll after the
// loss.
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
	// state counts each stop of reading and each return to it, odd from a loss
	// or a read error until the monitor has read the handles again on a
	// subscription that has lost nothing since, and only run writes it
	state atomic.Uint64
	// ended is the generation of the last transaction whose end the monitor
	// read, and made of the last that MadeSince tells of, each 0 before the
	// first, which the kernel never counts. Only run writes them, made ahead of
	// ended.
	ended, made atomic.Uint32
	// dump is run's own socket for reading the handles, opened where owner was
	// so it is in owner's namespace, as only the owner's goroutine uses owner
	dump    *Conn
	handles func(Scope) (chainHandles, error)
	// held is the handles of the scope's chains, which only run reads or
	// writes once it starts
	held chainHandles
	// owned has watch read the table's flags until it finds the owner flag
	// cleared, poll is watch's own socket, opened where owner was, and
	// watching holds run's return until watch has returned
	owned    chan struct{}
	poll     *Conn
	watching sync.WaitGroup
}

// OpenMonitor joins the nf_tables notification group. owner is the socket
// the scope's owner writes through, whose own changes the kernel stamps with
// its port and which are not another writer's.
func OpenMonitor(owner *Conn, scope Scope) (*Monitor, error) {
	m, err := openMonitor(owner, scope)
	if err != nil {
		return nil, err
	}
	m.watching.Add(1)
	go m.watch(func() (map[uint8]uint32, error) { return Tables(m.poll, Table) })
	go m.run()
	return m, nil
}

// openMonitor is OpenMonitor's monitor with its socket open, the handles of
// its scope's chains read through owner and its read installed, before its
// reads start
func openMonitor(owner *Conn, scope Scope) (*Monitor, error) {
	m := &Monitor{
		pid:     owner.link.Pid(),
		scope:   scope,
		changed: make(chan struct{}, 1),
		missed:  make(chan struct{}, 1),
		done:    make(chan struct{}),
		stop:    make(chan struct{}),
		owned:   make(chan struct{}, 1),
	}
	m.reopen = m.subscribe
	if err := m.subscribe(); err != nil {
		return nil, err
	}
	// read once the socket has joined the group, so a chain made, renamed or
	// deleted after the read reaches run as a notification
	held, err := heldHandles(owner, scope)
	if err != nil {
		_ = m.file.Close()
		return nil, err
	}
	m.held = held
	// a read that fails takes the owner flag as set, which watch reads again
	if tables, err := Tables(owner, Table); err != nil || tables[unix.NFPROTO_INET]&tableOwner != 0 {
		notify(m.owned)
	}
	if m.dump, err = Dial(); err != nil {
		_ = m.file.Close()
		return nil, err
	}
	if m.poll, err = Dial(); err != nil {
		_ = m.file.Close()
		_ = m.dump.Close()
		return nil, err
	}
	m.handles = func(s Scope) (chainHandles, error) { return heldHandles(m.dump, s) }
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

// reconnect closes the subscription and rejoins with bounded exponential
// delay, then wakes Missed, and reports false once Close stops it
func (m *Monitor) reconnect() bool {
	m.lapse()
	m.unsubscribe()
	delay := monitorRetryMin
	for {
		timer := time.NewTimer(delay)
		select {
		case <-m.stop:
			timer.Stop()
			return false
		case <-timer.C:
		}
		err := m.rejoin()
		if err == nil {
			m.resume()
			m.miss()
			return true
		}
		if errors.Is(err, os.ErrClosed) && m.closing.Load() {
			return false
		}
		slog.Warn("nf_tables notification subscription failed, retrying", "table", Table, "chains", m.scope.Chains, "err", err)
		delay = min(2*delay, monitorRetryMax)
	}
}

// rejoin subscribes again, then reads the handles of the scope's chains, so a
// chain made, renamed or deleted after the read reaches run as a notification
func (m *Monitor) rejoin() error {
	if err := m.reopen(); err != nil {
		return err
	}
	if err := m.refresh(); err != nil {
		m.unsubscribe()
		return err
	}
	return nil
}

// refresh replaces the handles the monitor holds with those a dump finds. run
// applies the notifications queued since before the dump after it, in order,
// so each chain ends as the last of them leaves it, and one older than the
// dump costs at most an extra wake of Changed.
func (m *Monitor) refresh() error {
	held, err := m.handles(m.scope)
	if err != nil {
		return err
	}
	m.held = held
	return nil
}

func (m *Monitor) unsubscribe() {
	m.mu.Lock()
	if m.file != nil {
		_ = m.file.Close()
		m.file = nil
	}
	m.mu.Unlock()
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

// Reading is whether another writer's change to the scope reaches Changed now,
// false from a loss or a read error until the monitor has read the handles
// again on a subscription that lost nothing since, and from Close, with a count
// that moves at each stop and each return, so that an owner finding it moved
// knows the monitor read nothing for a while
func (m *Monitor) Reading() (uint64, bool) {
	state := m.state.Load()
	return state, state%2 == 0 && !m.closing.Load()
}

// Ended is whether the monitor has read the end of the transaction that made
// generation, or of a later one, waiting for it at most within. The kernel
// notifies the end behind everything the transaction changes, which a dump can
// still miss while the generation already reads as moved (Generation), so a
// dump made behind Ended misses nothing of it.
func (m *Monitor) Ended(generation uint32, within time.Duration) bool {
	for deadline := time.Now().Add(within); ; time.Sleep(endedPoll) {
		if since(m.ended.Load(), generation) {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
	}
}

// MadeSince is whether the monitor read another writer make or change a chain,
// a rule, a set or an element under the scope's names, or rename a chain out of
// them, in the transaction that made generation or a later one, once it has read
// the end of that one or of one behind it. A deletion does not count. It misses
// what a loss took, which moves Reading's count.
func (m *Monitor) MadeSince(generation uint32) bool { return since(m.made.Load(), generation) }

func (m *Monitor) lapse() {
	if state := m.state.Load(); state%2 == 0 {
		m.state.Store(state + 1)
	}
}

func (m *Monitor) resume() {
	if state := m.state.Load(); state%2 == 1 {
		m.state.Store(state + 1)
	}
}

// Done is closed once the monitor has stopped reading at Close, after which
// nothing wakes Changed or Missed
func (m *Monitor) Done() <-chan struct{} { return m.done }

func (m *Monitor) run() {
	defer close(m.done)
	if m.dump != nil {
		defer func() { _ = m.dump.Close() }()
	}
	if m.poll != nil {
		defer func() { _ = m.poll.Close() }()
	}
	// watch returns once Close stops it, as run does, and run waits for it here, which keeps every wake of Changed before done
	defer m.watching.Wait()
	buf := make([]byte, notificationReadSize)
	pending, made, lost := false, false, false
	// a loss can take the end of the transaction that set made, so the next end read can be of a later one
	var stamp uint16
	end := func() {
		if pending {
			notify(m.changed)
		}
		pending = false
	}
	// a loss stops the reading before it wakes the owner, whose pass then
	// finds it stopped
	loss := func() {
		end()
		lost = true
		m.lapse()
		m.miss()
	}
	for {
		n, err := m.read(buf)
		switch {
		case errors.Is(err, os.ErrClosed) && m.closing.Load():
			return
		case errors.Is(err, unix.EAGAIN):
			if lost {
				// this read ended the congestion, so a dump now finds every chain a
				// lost notification named
				if err := m.refresh(); err == nil {
					m.resume()
					m.miss()
				} else {
					slog.Warn("nf_tables chain handles unread after a loss, reconnecting", "table", Table, "chains", m.scope.Chains, "err", err)
					if !m.reconnect() {
						return
					}
				}
			}
			lost = false
			continue
		case errors.Is(err, unix.ENOBUFS):
			loss()
			continue
		case err != nil:
			slog.Warn("nf_tables notification read failed, reconnecting", "table", Table, "chains", m.scope.Chains, "err", err)
			loss()
			if !m.reconnect() {
				return
			}
			lost = false
			continue
		}
		if lost {
			m.miss()
		}
		messages, err := netlink.ParseMessages(buf[:n])
		if err != nil {
			loss()
			continue
		}
		for _, message := range messages {
			// tracked for every message, the owner's own included, whose
			// writes make the scope's chains
			renamed := m.held.track(m.scope, message, m.pid)
			if ownerFlagged(message) {
				notify(m.owned)
			}
			switch {
			case message.Kind == Command(unix.NFT_MSG_NEWGEN):
				if generation, ok := generationOf(message); ok {
					if made {
						m.made.Store(stamped(stamp, generation))
					}
					m.ended.Store(generation)
				}
				made = false
				end()
			case renamed || m.scope.ChangedByAnother(message, m.pid):
				pending = true
				if makes(message) {
					made, stamp = true, stampOf(message)
				}
				if lost {
					end()
				}
			}
		}
	}
}

// miss wakes Missed, and has watch read the table's flags until it finds the
// owner flag cleared, since the loss may have taken a NEWTABLE that set it
func (m *Monitor) miss() {
	notify(m.missed)
	notify(m.owned)
}

// watch reads the table's flags through tables each ownedPoll from a wake of
// owned, and wakes Changed at the first read that finds the table gone or the
// owner flag cleared. A failed read polls on, and a wake of owned while it
// polls keeps it polling, which reads a flag set again after the clear.
func (m *Monitor) watch(tables func() (map[uint8]uint32, error)) {
	defer m.watching.Done()
	var poll <-chan time.Time
	for {
		select {
		case <-m.stop:
			return
		case <-m.owned:
			if poll == nil {
				poll = time.After(ownedPoll)
			}
			continue
		case <-poll:
		}
		held, err := tables()
		if err != nil || held[unix.NFPROTO_INET]&tableOwner != 0 {
			poll = time.After(ownedPoll)
			continue
		}
		poll = nil
		notify(m.changed)
	}
}

// makes is whether message tells of a chain, a rule, a set or an element made
// or changed, a chain's rename among them, and of no deletion
func makes(message netlink.Message) bool {
	switch message.Kind & 0xff {
	case unix.NFT_MSG_NEWCHAIN, unix.NFT_MSG_NEWRULE, unix.NFT_MSG_NEWSET, unix.NFT_MSG_NEWSETELEM:
		return true
	}
	return false
}

// ownerFlagged is whether message is a NEWTABLE of Table in inet that carries
// the owner flag
func ownerFlagged(message netlink.Message) bool {
	if message.Kind != Command(unix.NFT_MSG_NEWTABLE) || len(message.Data) < SizeofNfgenmsg || message.Data[0] != unix.NFPROTO_INET {
		return false
	}
	named, flagged := false, false
	for kind, value := range message.Attributes(SizeofNfgenmsg) {
		switch kind {
		case unix.NFTA_TABLE_NAME:
			named = unix.ByteSliceToString(value) == Table
		case unix.NFTA_TABLE_FLAGS:
			flagged = len(value) == 4 && binary.BigEndian.Uint32(value)&tableOwner != 0
		}
	}
	return named && flagged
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

// chainHandles is the handle of each chain of Table that carries one of a
// scope's names. nf_tables gives a chain its handle when it makes it, unique in
// its table, and keeps it across a rename.
type chainHandles map[uint64]bool

// track follows message's change to the chains of Table, whoever wrote it: a
// NEWCHAIN naming one of s's chains records its handle, and a NEWCHAIN naming
// a chain outside them, as a rename does, or a DELCHAIN forgets it. It reports
// whether message is another writer's NEWCHAIN or DELCHAIN of a chain whose
// handle it held that no longer carries one of s's names, which
// ChangedByAnother does not find by name.
func (h chainHandles) track(s Scope, message netlink.Message, pid uint32) bool {
	command := message.Kind & 0xff
	if message.Kind>>8 != unix.NFNL_SUBSYS_NFTABLES || command != unix.NFT_MSG_NEWCHAIN && command != unix.NFT_MSG_DELCHAIN ||
		len(message.Data) < SizeofNfgenmsg || message.Data[0] != unix.NFPROTO_INET {
		return false
	}
	table, name, handle, ok := chainHandle(message)
	if !ok || table != Table {
		return false
	}
	held := h[handle]
	if command == unix.NFT_MSG_NEWCHAIN && s.chain(name) {
		h[handle] = true
		return false
	}
	delete(h, handle)
	return held && message.Pid != pid
}

// chainHandle is the table, the name and the handle a chain's notification or
// dump carries, ok where it carries a handle, which the kernel puts in every
// one (nf_tables_fill_chain_info)
func chainHandle(message netlink.Message) (table, name string, handle uint64, ok bool) {
	for kind, value := range message.Attributes(SizeofNfgenmsg) {
		switch {
		case kind == unix.NFTA_CHAIN_TABLE:
			table = unix.ByteSliceToString(value)
		case kind == unix.NFTA_CHAIN_NAME:
			name = unix.ByteSliceToString(value)
		case kind == unix.NFTA_CHAIN_HANDLE && len(value) == 8:
			handle, ok = binary.BigEndian.Uint64(value), true
		}
	}
	return table, name, handle, ok
}

// heldHandles is the handle of each chain of Table carrying one of s's names,
// as a dump through conn finds them
func heldHandles(conn *Conn, s Scope) (chainHandles, error) {
	replies, err := conn.Dump(Command(unix.NFT_MSG_GETCHAIN), PutNfgenmsg(nil, unix.NFPROTO_INET))
	if err != nil {
		return nil, fmt.Errorf("nftables: dump chains: %w", err)
	}
	held := chainHandles{}
	for _, reply := range replies {
		if table, name, handle, ok := chainHandle(reply); ok && table == Table && s.chain(name) {
			held[handle] = true
		}
	}
	return held, nil
}
