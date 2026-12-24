// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package nftables

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
)

// holders counts this process's Holds by network namespace. The lock covers
// first writes, withdrawals and count changes, but cannot stop other writers.
var holders = struct {
	sync.Mutex
	held map[namespace]*share
}{held: map[namespace]*share{}}

// share counts a namespace's Holds and pins its descriptor until they all
// leave. kept records a Release without a withdrawal.
type share struct {
	count int
	kept  bool
	pin   *os.File
}

// namespace is a network namespace by its nsfs device and inode, the zero
// value none
type namespace struct {
	dev, ino uint64
}

// soleNamespace is the key namespace gives where it names no namespace, on a
// device no nsfs has
var soleNamespace = namespace{dev: math.MaxUint64}

// namespace names the network namespace c's socket was opened in, and opens it.
// The socket is asked only where the process's /proc showed a network
// namespace of its own at the process's first ask, whose answer stands for the
// process. Where it showed none, which is a kernel built without network
// namespaces and a process that cannot read it, the key is soleNamespace with
// nothing to open: before Linux 5.13 such a kernel answers the ask with a
// descriptor whose use oopses. A socket that answers the ask EINVAL, which on
// a kernel with network namespaces only a filter on the ioctl does, is keyed
// soleNamespace too, so its owner writes on. A key that joins namespaces
// counts their Holds together. If a namespace's Holds split between keys, a
// last holder under one key may remove the table only when its guarded listing
// finds no object belonging to the other.
func (c *Conn) namespace() (namespace, *os.File, error) {
	if !procShowsNetNamespace() {
		return soleNamespace, nil, nil
	}
	fd, err := unix.IoctlRetInt(c.link.Fd(), unix.SIOCGSKNS)
	if errors.Is(err, unix.EINVAL) {
		return soleNamespace, nil, nil
	}
	if err != nil {
		return namespace{}, nil, fmt.Errorf("nftables: open the socket's network namespace: %w", err)
	}
	pin := os.NewFile(uintptr(fd), "netns")
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = pin.Close()
		return namespace{}, nil, fmt.Errorf("nftables: read the socket's network namespace: %w", err)
	}
	return namespace{dev: uint64(st.Dev), ino: uint64(st.Ino)}, pin, nil
}

// netNamespaceShown is whether the process's /proc shows a network namespace of
// its own, as a stat of /proc/self/ns/net answered err: /proc/self/ns lists net
// only on a kernel built with network namespaces, and a stat that fails for
// any other reason tells nothing of the kernel and shows none
func netNamespaceShown(err error) bool {
	return err == nil
}

// procShowsNetNamespace is whether the process's /proc showed a network
// namespace of its own, read at the process's first ask and not at init, and
// kept for the process
var procShowsNetNamespace = sync.OnceValue(func() bool {
	_, err := os.Stat("/proc/self/ns/net")
	return netNamespaceShown(err)
})

// Hold is one owner's place among those holding Table, the zero value holding
// nothing. It holds from the commit of its first write, or from a read of its
// owner's that finds the owner's objects in the table, until a withdrawal of
// its own commits, finds no table, or finds nothing of its owner's in it, or
// until its owner ends and releases it. A write or a withdrawal that fails
// leaves it as it was, a first write whose transaction committed but whose
// answer was lost among them, which counts from the next read that finds what
// it wrote. Its owner writes and withdraws one Scope through it, from one
// goroutine at a time, which alone reads and changes what it holds.
type Hold struct {
	// ns is the namespace of the table held, the zero value where it holds
	// none. Its owner's goroutine alone reads it, and holders' lock is held
	// wherever it changes.
	ns namespace
}

// Write sends requests, a transaction that writes the owner's objects in
// Table, through conn
func (h *Hold) Write(conn *Conn, requests []Request) error {
	return h.write(conn, func() error { return conn.Batch(requests) })
}

// WriteAt is Write of requests the kernel refuses whole, with ERESTART, where
// any transaction followed generation
func (h *Hold) WriteAt(conn *Conn, requests []Request, generation uint32) error {
	return h.write(conn, func() error { return conn.batchAtGeneration(requests, generation) })
}

func (h *Hold) write(conn *Conn, send func() error) error {
	if h.ns != (namespace{}) {
		return send()
	}
	holders.Lock()
	defer holders.Unlock()
	// the first write commits under the lock, so no withdrawal finds itself the last between this commit and the count
	ns, pin, err := conn.namespace()
	if err != nil {
		return err
	}
	if err := send(); err != nil {
		_ = pin.Close()
		return err
	}
	h.hold(ns, pin)
	return nil
}

// Rewrite writes through conn as Write does the transaction build makes over
// stale, sets being the owner's. nf_tables refuses with EEXIST to make a set
// of a name its table holds in a shape no dump shows, a concatenation of one
// field, so where it refuses the transaction so, build makes it once more over
// stale with its sets replaced by each of sets the table holds, and its result
// is the pass's.
func (h *Hold) Rewrite(conn *Conn, sets []Set, stale Contents, build func(stale Contents) ([]Request, error)) error {
	requests, err := build(stale)
	if err != nil {
		return err
	}
	if err := h.Write(conn, requests); !errors.Is(err, unix.EEXIST) {
		return err
	}
	dumped, err := conn.Dump(Command(unix.NFT_MSG_GETSET), netlink.PutAttrString(PutNfgenmsg(nil, unix.NFPROTO_INET), unix.NFTA_SET_TABLE, Table))
	if err != nil {
		return fmt.Errorf("nftables: dump sets: %w", err)
	}
	stale.Sets = heldSets(sets, dumped)
	if requests, err = build(stale); err != nil {
		return err
	}
	return h.Write(conn, requests)
}

// heldSets is each of sets a dump of Table's sets under inet holds by name,
// which nf_tables answers with that table's alone, and not flagged anonymous,
// which Set.Fault says the owner does not delete
func heldSets(sets []Set, dumped []netlink.Message) []Set {
	return slices.DeleteFunc(slices.Clone(sets), func(set Set) bool {
		return !slices.ContainsFunc(dumped, func(reply netlink.Message) bool {
			held := DecodeSet(reply)
			return held.Name == set.Name && held.Flags&unix.NFT_SET_ANONYMOUS == 0
		})
	})
}

// Found makes h hold the table, as a write does, where its owner's read
// through conn found any of the owner's objects in it, which a start that
// takes an earlier instance's objects over keeps without a write
func (h *Hold) Found(conn *Conn) error {
	if h.ns != (namespace{}) {
		return nil
	}
	holders.Lock()
	defer holders.Unlock()
	ns, pin, err := conn.namespace()
	if err != nil {
		return err
	}
	h.hold(ns, pin)
	return nil
}

// hold counts h among ns's holders, pin being ns's descriptor, under holders'
// lock
func (h *Hold) hold(ns namespace, pin *os.File) {
	h.ns = ns
	if s, ok := holders.held[ns]; ok {
		s.count++
		_ = pin.Close()
		return
	}
	holders.held[ns] = &share{count: 1, pin: pin}
}

// Unread is a deletion that could not read the table or open a socket to it, so
// whether the scope's objects stand is not known
type Unread struct{ Err error }

func (e *Unread) Error() string { return e.Err.Error() }

func (e *Unread) Unwrap() error { return e.Err }

// Withdraw removes the scope's objects in one transaction. The last holder
// also deletes an own-only table, guarded by the generation of its listing.
// A changed generation requires a new listing before another delete attempt.
// A listing that fails is an Unread.
func (h *Hold) Withdraw(conn *Conn, s Scope) (removed bool, err error) {
	return h.withdraw(conn, s, nil, conn.Generation)
}

// WithdrawIf is Withdraw where judge, over the table's chains and rules as
// listed, answers no error, and otherwise removes nothing and returns that
// error. The kernel refuses the transaction where any other followed the
// listing, which is then judged anew.
func (h *Hold) WithdrawIf(conn *Conn, s Scope, judge func(chains []string, rules []Installed) error) (removed bool, err error) {
	return h.withdraw(conn, s, judge, conn.Generation)
}

func (h *Hold) withdraw(conn *Conn, s Scope, judge func(chains []string, rules []Installed) error, getGeneration func() (uint32, error)) (removed bool, err error) {
	holders.Lock()
	defer holders.Unlock()
	if h.last() {
		if err := conn.link.SetDeadline(time.Now().Add(withdrawalBudget)); err != nil {
			return false, err
		}
		defer func() {
			err = errors.Join(err, conn.link.SetDeadline(time.Time{}))
			if errors.Is(err, os.ErrDeadlineExceeded) {
				err = fmt.Errorf("nftables: withdrawal timed out: %w", err)
			}
		}()
	}
	tries := withdrawalTries
	if judge != nil {
		tries = judgedTries
	}
	for range tries {
		last := h.last()
		var generation uint32
		if last || judge != nil {
			if generation, err = getGeneration(); err != nil {
				return false, &Unread{Err: err}
			}
		}
		tables, err := Tables(conn, Table)
		if err != nil {
			return false, &Unread{Err: err}
		}
		flags, held := tables[unix.NFPROTO_INET]
		if !held {
			h.release()
			return false, nil
		}
		l, err := list(conn)
		if err != nil {
			return false, &Unread{Err: err}
		}
		l.flags = flags
		if judge != nil {
			if err := judge(l.chains, l.rules); err != nil {
				return false, err
			}
		}
		requests := h.withdrawal(l, s)
		deleting := last && len(requests) > 0 && requests[len(requests)-1].Kind == Command(unix.NFT_MSG_DELTABLE)
		if deleting || judge != nil && len(requests) > 0 {
			current, readErr := getGeneration()
			if readErr != nil {
				return false, readErr
			}
			if current != generation {
				continue
			}
			// the err past this block, so a refusal at an unchanged generation is the withdrawal's
			err = conn.batchAtGeneration(requests, generation)
			var unknown *CommitUnknown
			if errors.As(err, &unknown) {
				return false, err
			}
			if err != nil {
				current, readErr := getGeneration()
				if readErr != nil {
					return false, errors.Join(err, readErr)
				}
				if current != generation {
					continue
				}
			}
		} else {
			err = conn.Batch(requests)
		}
		if err != nil {
			return false, err
		}
		if last && !deleting {
			warnKeptTable(l, s)
		}
		h.release()
		return len(requests) > 0, nil
	}
	return false, fmt.Errorf("nftables: withdrawal generation kept moving: %w", unix.EAGAIN)
}

// warnKeptTable reports why a completed withdrawal left the table in place.
func warnKeptTable(l listing, s Scope) {
	if why := l.ownOnly(s); why != "" {
		slog.Warn("kept the nftables table after withdrawal", "reason", why)
	}
}

// Release ends a hold without withdrawing its owner's objects.
func (h *Hold) Release() {
	holders.Lock()
	defer holders.Unlock()
	if share, ok := holders.held[h.ns]; ok {
		share.kept = true
	}
	h.release()
}

// last reports whether this holder can remove the table in its namespace,
// under holders' lock.
func (h *Hold) last() bool {
	share, ok := holders.held[h.ns]
	return h.ns != (namespace{}) && ok && share.count == 1 && !share.kept
}

// withdrawal builds the transaction under holders' lock.
func (h *Hold) withdrawal(l listing, s Scope) []Request {
	requests := s.withdrawal(l)
	if h.last() && l.ownOnly(s) == "" {
		requests = append(requests, DeleteTable(unix.NFPROTO_INET, Table))
	}
	return requests
}

// release ends h's hold, under holders' lock
func (h *Hold) release() {
	if h.ns == (namespace{}) {
		return
	}
	s := holders.held[h.ns]
	if s.count--; s.count == 0 {
		_ = s.pin.Close()
		delete(holders.held, h.ns)
	}
	h.ns = namespace{}
}
