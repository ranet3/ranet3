// SPDX-FileCopyrightText: 2026 Nick Cao
// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: MIT AND FSL-1.1-ALv2

package ike

import (
	"encoding/binary"
	"fmt"
	"log/slog"
	"slices"
	"time"
)

// SetChildHandler installs a Child SA's ESP SAs with outbound traffic moved to
// it: one this end's own exchange made, and one a peer's exchange made where no
// replacement handler is set, which is then installed before Run acknowledges
// the exchange, as required by RFC 7296 section 2.8.
func (s *Session) SetChildHandler(fn func(ChildSA) error) {
	s.handlerMu.Lock()
	s.onChild = fn
	s.handlerMu.Unlock()
}

// SetChildRetireHandler removes a Child SA's ESP keys, named by its inbound
// SPI: the inbound SA, and the outbound SA paired with it, whose place a
// replacement waiting on it takes. Replaced SAs are removed after the overlap
// period, while an active SA deleted without replacement or reaching its
// lifetime is removed immediately.
func (s *Session) SetChildRetireHandler(fn func(uint32) error) {
	s.handlerMu.Lock()
	s.onRetire = fn
	s.handlerMu.Unlock()
}

// SetChildReplacementHandler installs the Child SA a peer's exchange made
// before Run acknowledges it, with outbound traffic left on the SA it replaces
// until the session or the dataplane moves it, as RFC 7296 section 2.8 has the
// responder do. hold installs it, take moves outbound traffic to it by its
// inbound SPI, and cancel removes it where outbound traffic has not moved to it
// and reports whether it did. The dataplane also moves outbound traffic to it
// on its own, at a packet that authenticates on it, at the retirement of the
// SA it replaces and when that SA runs out of sequence numbers.
func (s *Session) SetChildReplacementHandler(hold func(ChildSA) error, take func(uint32), cancel func(uint32) bool) {
	s.handlerMu.Lock()
	s.onHold, s.onTake, s.onCancel = hold, take, cancel
	s.handlerMu.Unlock()
}

// canReplaceChild reports why a replacement could not be installed, so a
// negotiation can refuse before it puts a proposal the peer will act on onto
// the wire.
func (s *Session) canReplaceChild(localSPI uint32, generation uint64) error {
	s.childMu.RLock()
	defer s.childMu.RUnlock()
	// a restore, or a Child SA the peer installed by a creation or by a rekey this end began answering before its own rekey took the slot, moved the generation since the negotiation read its SA, and a rekey would name an SA the peer may have deleted
	// a peer's rekey that reaches its check after the slot is taken is refused, and a Delete of the current SA moves no generation
	if s.childGeneration != generation {
		return errChildReplaced
	}
	return s.canReplaceChildLocked(localSPI)
}

func (s *Session) canReplaceChildLocked(localSPI uint32) error {
	if s.retiring.LocalSPI != 0 {
		return fmt.Errorf("ike: Child SA %08x is still awaiting retirement", s.retiring.LocalSPI)
	}
	if localSPI == s.child.LocalSPI {
		return fmt.Errorf("ike: Child SA SPI %08x is already active", localSPI)
	}
	for _, retired := range s.retired {
		if localSPI == retired.spi {
			return fmt.Errorf("ike: Child SA SPI %08x is still draining", localSPI)
		}
	}
	if slices.Contains(s.halfClosed, localSPI) {
		return fmt.Errorf("ike: Child SA SPI %08x names a pair the peer refused to delete", localSPI)
	}
	return nil
}

// halfClosedBy reads the peer's answer to this end's Delete of the Child SA whose inbound SPI is spi, and reports whether the peer refused it
// RFC 7296 section 1.4.1 on the pair the peer then holds: "A node MAY refuse to accept incoming data on half-closed connections but MUST NOT unilaterally close them and reuse the SPIs."
// so this end keeps its SAs of the pair down, keeps spi from every later Child SA of the session, and does not ask again
func (s *Session) halfClosedBy(answer []RawPayload, spi uint32) bool {
	refused := refusal("INFORMATIONAL", answer)
	if refused == nil {
		return false
	}
	s.childMu.Lock()
	s.halfClosed = append(s.halfClosed, spi)
	s.childMu.Unlock()
	slog.Warn("ike the peer refused to delete a Child SA, whose pair stays half closed", "spi", spi, "err", refused)
	return true
}

// replaceChild installs child, keyed from the SK_d of an IKE SA of keying alone
func (s *Session) replaceChild(child ChildSA, keying kexEntry) error {
	return s.replaceKeyedChild(child, keying, kexEntry{}, false)
}

// replaceKeyedChild installs child keyed from the SK_d of an IKE SA of keying and the key exchanges of entry
// the zero entry is a Child SA SK_d alone keyed
// a Child SA the lists in force refuse under pq required is never installed, and the session checks its SAs against them
func (s *Session) replaceKeyedChild(child ChildSA, keying, entry kexEntry, held bool) error {
	s.childMu.Lock()
	defer s.childMu.Unlock()
	// read under childMu, which PQUnmet takes once a reload has stored its lists, so a Child SA either meets the lists that reload stored or is in place for its check of the session
	if keyed := (keyedEntry{spi: child.LocalSPI, entry: entry, keying: keying}); !s.lists().meetsChild(keying, entry) {
		s.SuitesChanged()
		return fmt.Errorf("%w: a new Child SA keyed by %s", ErrPQUnmet, keyedBy(keyed))
	}
	if held && child.LocalSPI == s.pendingChildSPI {
		return fmt.Errorf("ike: Child SA SPI %08x is reserved by a local exchange", child.LocalSPI)
	}
	child.ByteLimit = s.timing.ChildByteLimit
	// generations only grow, so the one an SA is installed under tells it from every SA before it under its SPI
	child.Serial = s.childGeneration + 1
	if err := s.canReplaceChildLocked(child.LocalSPI); err != nil {
		return err
	}
	if err := s.mux.RegisterESP(child.LocalSPI); err != nil {
		return err
	}
	s.handlerMu.RLock()
	fn := s.onChild
	if held && s.onHold != nil {
		fn = s.onHold
	}
	s.handlerMu.RUnlock()
	if fn != nil {
		if err := fn(child); err != nil {
			s.mux.UnregisterESP(child.LocalSPI)
			return err
		}
	}
	if !held && child.LocalSPI == s.pendingChildSPI {
		s.pendingChildSPI = 0
	}
	old, oldEnds, oldKex := s.child, s.childEstablished.Add(s.timing.ChildRekeyInterval), s.childKex
	s.child, s.childEstablished, s.childGeneration = child, time.Now(), s.childGeneration+1
	s.childKex = keyedEntry{spi: child.LocalSPI, entry: entry, keying: keying}
	if old.LocalSPI != 0 {
		s.retiring, s.retiringEnds, s.retiringKex = old, oldEnds, oldKex
		// The peer owes a Delete for it, and a peer is free not to send one.
		// Nothing else bounds this, and while it is set every rekey in both
		// directions is refused, so it has a deadline of its own, past which
		// this end deletes the SA itself.
		s.retiringBy = time.Now().Add(retirementDeadline)
	}
	return nil
}

// Child is the live Child SA, read under the lock a rekey replaces it beneath
func (s *Session) Child() ChildSA {
	s.childMu.RLock()
	defer s.childMu.RUnlock()
	return s.child
}

func (s *Session) retiringChild() ChildSA {
	s.childMu.RLock()
	defer s.childMu.RUnlock()
	return s.retiring
}

func (s *Session) retireChild(remoteSPI uint32) error {
	s.childMu.Lock()
	defer s.childMu.Unlock()
	retiring := s.retiring
	if retiring.LocalSPI == 0 {
		// the peer's Delete came before this end's went out, and deleteChildren already retired the SA
		return nil
	}
	if retiring.RemoteSPI != remoteSPI {
		return fmt.Errorf("ike: no retiring Child SA with remote SPI %08x", remoteSPI)
	}
	if err := s.retireInboundLocked(retiring.LocalSPI, retiring.Serial, true); err != nil {
		return err
	}
	s.retiring, s.retiringDeleting = ChildSA{}, false
	return nil
}

// set before this end's Delete for the replaced SA goes out, so a crossing Delete never finds it unmarked
func (s *Session) deletingRetiring(remoteSPI uint32) {
	s.childMu.Lock()
	defer s.childMu.Unlock()
	if s.retiring.LocalSPI != 0 && s.retiring.RemoteSPI == remoteSPI {
		s.retiringDeleting = true
	}
}

// the mark it sets keeps a second Delete for the same SA from following the first
func (s *Session) overdueRetiring(now time.Time) (ChildSA, bool) {
	s.childMu.Lock()
	defer s.childMu.Unlock()
	if s.retiring.LocalSPI == 0 || s.retiringDeleting || now.Before(s.retiringBy) {
		return ChildSA{}, false
	}
	s.retiringDeleting = true
	// the outbound SA leaves the replaced SA before the Delete goes out, so a crossing Delete of the peer's finds its outgoing half stopped
	s.takeReplacementLocked()
	return s.retiring, true
}

func (s *Session) takeReplacementLocked() {
	s.handlerMu.RLock()
	fn := s.onTake
	s.handlerMu.RUnlock()
	if fn != nil && s.child.LocalSPI != 0 {
		fn(s.child.LocalSPI)
	}
}

// restoreReplacedLocked makes the replaced SA current again where the current Child SA is canceled before outbound traffic moved to it, and reports whether it did
// the replaced SA keeps its lifetime and its kex entry, and takes a generation no SA had, so nothing counted from the canceled SA counts it, and Run puts the Child SA schedule back on its rekey
func (s *Session) restoreReplacedLocked() bool {
	if s.retiring.LocalSPI == 0 {
		return false
	}
	s.handlerMu.RLock()
	fn := s.onCancel
	s.handlerMu.RUnlock()
	if fn == nil || !fn(s.child.LocalSPI) {
		return false
	}
	s.mux.UnregisterESP(s.child.LocalSPI)
	s.child, s.childEstablished, s.childGeneration, s.childKex = s.retiring, s.retiringEnds.Add(-s.timing.ChildRekeyInterval), s.childGeneration+1, s.retiringKex
	s.retiring, s.retiringEnds, s.retiringBy, s.retiringDeleting = ChildSA{}, time.Time{}, time.Time{}, false
	s.childRestored = true
	return true
}

// RFC 7296 section 2.4: "If an IKE endpoint chooses to delete Child SAs, it MUST send Delete payloads to the other end notifying it of the deletion."
// section 2.25.1: "If a peer receives a request to close a Child SA that does not exist, it SHOULD reply without a Delete payload."
// so the SA retires whatever comes back, and a peer that does not answer leaves nothing to wait for
func (s *Session) deleteOverdueChild(child ChildSA) {
	// the wait began at the install of its replacement
	replaced, _ := s.childEstablishedAt()
	slog.Warn("ike deleting a replaced Child SA the peer never deleted", "spi", child.LocalSPI, "after", time.Since(replaced).Round(time.Millisecond))
	spi := binary.BigEndian.AppendUint32(nil, child.LocalSPI)
	if answer, err := s.request(INFORMATIONAL, []RawPayload{{Type: PayloadD, Body: EncodeDelete(Delete{Protocol: ProtoESP, SPIs: [][]byte{spi}})}}); err != nil {
		slog.Warn("ike could not delete a replaced Child SA the peer never deleted", "spi", child.LocalSPI, "err", err)
	} else {
		s.halfClosedBy(answer, child.LocalSPI)
	}
	if err := s.retireChild(child.RemoteSPI); err != nil {
		slog.Warn("ike could not retire a replaced Child SA", "spi", child.LocalSPI, "err", err)
		s.ChildFailed(err)
	}
}

// ChildFailed tells the session that its Child SA's dataplane refused a change, which closes the IKE SA with a Delete for it, and never blocks
func (s *Session) ChildFailed(err error) {
	select {
	case s.childFailed <- err:
	default:
	}
}

type childRetirement struct {
	spi       uint32
	serial    uint64
	expiresAt time.Time
	// keyed is the replaced SA's kex record and suite names its ESP transforms
	// pq required judges them until the drain ends, as the inbound keys take ESP until then
	keyed keyedEntry
	suite string
}

// RFC 7296 section 1.4.1: "When an SA is closed, both members of the pair MUST be closed (that is, deleted). Each endpoint MUST close its incoming SAs and allow the other endpoint to close the other SA in each pair."
// the SA's keys leave the dataplane at its lifetime whatever exchange is outstanding, and its SPI stays registered until a Delete, its rekey's or the IKE SA's, closes the pair
// each SPI and the start of its lifetime are read under one lock, so a rekey's swap never pairs one SA's SPI with the other's start
func (s *Session) expireChild(now time.Time) error {
	if s.timing.ChildRekeyInterval == 0 {
		return nil
	}
	s.childMu.Lock()
	defer s.childMu.Unlock()
	for _, sa := range []struct {
		child ChildSA
		ends  time.Time
	}{{s.child, s.childEstablished.Add(s.timing.ChildRekeyInterval)}, {s.retiring, s.retiringEnds}} {
		spi := sa.child.LocalSPI
		if spi == 0 || now.Before(sa.ends) || slices.Contains(s.withdrawn, spi) {
			continue
		}
		slog.Warn("ike stopping ESP on a Child SA past its lifetime", "spi", spi, "lifetime", s.timing.ChildRekeyInterval)
		s.handlerMu.RLock()
		fn := s.onRetire
		s.handlerMu.RUnlock()
		if fn != nil {
			if err := fn(spi); err != nil {
				return fmt.Errorf("ike: withdraw the expired Child SA: %w", err)
			}
		}
		s.withdrawn = append(s.withdrawn, spi)
		s.emit("ike.sa.expired", slog.String("sa", "child"), slog.String("spi_in", fmt.Sprintf("%08x", spi)), slog.String("spi_out", fmt.Sprintf("%08x", sa.child.RemoteSPI)))
	}
	return nil
}

// cutRetiring holds the wait for the peer's Delete of a replaced Child SA to unlistedDeadline from its replacement's install where this end's lists leave the SA out or the replacement has other transforms
// a rekey between two RANet3 ends keeps the transforms while both ends' lists hold them, so others tell of the peer's lists
// a peer of another make that changes them by itself gets the shorter wait too
func (s *Session) cutRetiring(lists Suites) {
	s.childMu.Lock()
	defer s.childMu.Unlock()
	if s.suites == nil || s.retiring.LocalSPI == 0 {
		return
	}
	kept := wireCipher(s.child) == wireCipher(s.retiring) && s.childEntryLocked() == s.retiringKex.entry
	if kept && lists.holdsChild(s.retiring, s.retiringKex.entry) {
		return
	}
	if by := s.childEstablished.Add(unlistedDeadline); by.Before(s.retiringBy) {
		s.retiringBy = by
	}
}

// ChildSequenceSpent tells the session that the outbound SA of the Child SA whose inbound SPI is spi and whose serial is serial has no sequence number left, and never blocks
// RFC 4303 section 3.3.3: "An attempt to transmit a packet that would result in sequence number overflow is an auditable event."
// the log line carries its own time, and an SA without ESN has spent its sequence space when a packet needs number 2^32
func (s *Session) ChildSequenceSpent(spi uint32, serial uint64) {
	if !s.markSpent(spentChild{spi, serial}) {
		return
	}
	var out uint32
	s.childMu.RLock()
	for _, child := range []ChildSA{s.child, s.retiring} {
		if child.LocalSPI == spi && child.Serial == serial {
			out = child.RemoteSPI
		}
	}
	s.childMu.RUnlock()
	slog.Warn("ike Child SA ran out of sequence numbers", "spi", fmt.Sprintf("%08x", out), "spi_in", fmt.Sprintf("%08x", spi),
		"local", s.local.String(), "remote", s.remote.String(), "src", s.mux.LocalAddr().String(), "dst", s.mux.Endpoint().String(), "seq", uint64(1)<<32)
	select {
	case s.childSpent <- struct{}{}:
	default:
	}
}

// ChildInboundSequenceSpent tells the session that the inbound SA of the Child SA whose inbound SPI is spi and whose serial is serial took 2^32-1, the last sequence number its peer can send without ESN, and never blocks
// it names the SA by its inbound SPI alone, since a receive batch holding the inbound SA's replay lock never waits on childMu
func (s *Session) ChildInboundSequenceSpent(spi uint32, serial uint64) {
	if !s.markSpent(spentChild{spi, serial}) {
		return
	}
	slog.Warn("ike Child SA received its last sequence number", "spi_in", fmt.Sprintf("%08x", spi), "local", s.local.String(), "remote", s.remote.String(), "seq", uint64(0xffffffff))
	select {
	case s.childSpent <- struct{}{}:
	default:
	}
}

// ChildBytesSpent tells the session that the Child SA whose inbound SPI is spi and whose serial is serial refused a packet past its byte lifetime, in either direction, and never blocks
func (s *Session) ChildBytesSpent(spi uint32, serial uint64) {
	if !s.markSpent(spentChild{spi, serial}) {
		return
	}
	slog.Warn("ike Child SA reached its byte lifetime", "spi_in", fmt.Sprintf("%08x", spi), "bytes", s.timing.ChildByteLimit)
	select {
	case s.childSpent <- struct{}{}:
	default:
	}
}

// spentChild names a spent Child SA by its inbound SPI and its serial, which no later SA under that SPI shares
type spentChild struct {
	spi    uint32
	serial uint64
}

// markSpent records sa as spent and reports whether it was not recorded yet
// it takes spentMu alone, so a receive batch holding an inbound SA's replay lock never waits on childMu
func (s *Session) markSpent(sa spentChild) bool {
	s.spentMu.Lock()
	defer s.spentMu.Unlock()
	if slices.Contains(s.spentSAs, sa) {
		return false
	}
	s.spentSAs = append(s.spentSAs, sa)
	return true
}

// RFC 7296 section 2.8: "IKE, ESP, and AH Security Associations use secret keys that should be used only for a limited amount of time and to protect a limited amount of data." and "This limits the lifetime of the entire Security Association."
// RFC 4303 section 3.3.3: "the sender MUST NOT send a packet on an SA if doing so would cause the sequence number to cycle."
// a Child SA whose sequence or byte space is spent has reached the limit on its data, which ends its lifetime as its interval does
// each SA keeps its own mark, so a report on a replaced or draining SA never hides the current one's, and a late report from a retired SA never marks a later SA under its SPI
// a mark lasts while the session holds its SA, by SPI and serial, since a replaced SA can be made current again and a draining one goes on refusing packets
func (s *Session) currentChildSpent() bool {
	s.childMu.RLock()
	defer s.childMu.RUnlock()
	s.spentMu.Lock()
	defer s.spentMu.Unlock()
	s.spentSAs = slices.DeleteFunc(s.spentSAs, func(sa spentChild) bool {
		return sa != spentChild{s.child.LocalSPI, s.child.Serial} && sa != spentChild{s.retiring.LocalSPI, s.retiring.Serial} && !slices.ContainsFunc(s.retired, func(r childRetirement) bool { return sa == spentChild{r.spi, r.serial} })
	})
	return s.child.LocalSPI != 0 && slices.Contains(s.spentSAs, spentChild{s.child.LocalSPI, s.child.Serial})
}

func (s *Session) childWithdrawn() bool {
	s.childMu.RLock()
	defer s.childMu.RUnlock()
	return slices.Contains(s.withdrawn, s.child.LocalSPI)
}

// childMu is held across the callback and registration change, so an SPI
// cannot be reused while removal of its previous keys is still in progress.
func (s *Session) retireInboundLocked(spi uint32, serial uint64, replaced bool) error {
	// its keys left at its lifetime, so there is nothing to drain and only the registration to drop
	if i := slices.Index(s.withdrawn, spi); i >= 0 {
		s.withdrawn = slices.Delete(s.withdrawn, i, i+1)
		s.mux.UnregisterESP(spi)
		return nil
	}
	// a replaced SA drains no longer than its lifetime, which the drains of later SAs end after, so the list stays in order
	if replaced && s.childRetireDelay > 0 {
		until := time.Now().Add(s.childRetireDelay)
		if s.timing.ChildRekeyInterval > 0 && s.retiringEnds.Before(until) {
			until = s.retiringEnds
		}
		if time.Now().Before(until) {
			// a replaced SA is the retiring one, whose kex record it takes along
			cipher, kex := childSuite(s.retiring, s.retiringKex.entry)
			s.retired = append(s.retired, childRetirement{spi: spi, serial: serial, expiresAt: until, keyed: s.retiringKex, suite: Suite{ESPCipher: cipher, ESPKex: kex}.ESP()})
			return nil
		}
	}
	s.handlerMu.RLock()
	fn := s.onRetire
	s.handlerMu.RUnlock()
	if fn != nil {
		if err := fn(spi); err != nil {
			return err
		}
	}
	s.mux.UnregisterESP(spi)
	return nil
}

// nextRetirement is when the earliest replaced inbound SA may be dropped, so
// the control loop can wait for it rather than poll for it. The SA waiting for
// the peer's Delete counts too: nothing else would wake the loop to give up on
// a Delete that is not coming. Once this end's own Delete for it is out, the
// answer wakes the loop, and its deadline would only wake it to do nothing.
// now is the reading the loop swept by, so a lifetime the sweep did not reach
// is offered.
func (s *Session) nextRetirement(now time.Time) (time.Time, bool) {
	s.childMu.Lock()
	defer s.childMu.Unlock()
	var earliest time.Time
	sooner := func(at time.Time) {
		if earliest.IsZero() || at.Before(earliest) {
			earliest = at
		}
	}
	if len(s.retired) > 0 {
		sooner(s.retired[0].expiresAt)
	}
	if s.retiring.LocalSPI != 0 && !s.retiringDeleting {
		sooner(s.retiringBy)
	}
	if s.retiring.LocalSPI != 0 && s.timing.ChildRekeyInterval > 0 && !slices.Contains(s.withdrawn, s.retiring.LocalSPI) && now.Before(s.retiringEnds) {
		sooner(s.retiringEnds)
	}
	return earliest, !earliest.IsZero()
}

func (s *Session) expireRetiredChildren(now time.Time) error {
	s.childMu.Lock()
	defer s.childMu.Unlock()
	// one whose retirement is refused leaves the list too, or its deadline, already past, would wake the loop at once forever
	for len(s.retired) > 0 && !now.Before(s.retired[0].expiresAt) {
		spi, serial := s.retired[0].spi, s.retired[0].serial
		s.retired = s.retired[1:]
		if err := s.retireInboundLocked(spi, serial, false); err != nil {
			return fmt.Errorf("ike: expire retired Child SA: %w", err)
		}
	}
	return nil
}

func (s *Session) forgetChild(child ChildSA) error {
	s.childMu.Lock()
	defer s.childMu.Unlock()
	if s.child.LocalSPI == 0 {
		return nil
	}
	if s.child.LocalSPI != child.LocalSPI || s.child.RemoteSPI != child.RemoteSPI {
		return fmt.Errorf("ike: Child SA changed while handling CHILD_SA_NOT_FOUND")
	}
	if err := s.retireInboundLocked(child.LocalSPI, child.Serial, false); err != nil {
		return err
	}
	s.child = ChildSA{}
	return nil
}

// deleteChildren closes every locally known Child SA designated by the peer's
// inbound SPIs and returns our paired inbound SPIs for the Delete response
// (RFC 7296 section 1.4.1). Unknown SPIs are ignored, and so is a replaced SA
// this end's own Delete is out for. A refusal stops it, and it returns the
// SPIs of the SAs it closed before that one with the refusal.
func (s *Session) deleteChildren(remoteSPIs []uint32) ([]uint32, error) {
	s.childMu.Lock()
	defer s.childMu.Unlock()
	localSPIs := make([]uint32, 0, len(remoteSPIs))
	// a Delete that names the replaced SA as well closes it first, as the peer's Delete of it alone does, so it drains and its replacement is closed and not canceled
	if i := slices.Index(remoteSPIs, s.retiring.RemoteSPI); s.retiring.LocalSPI != 0 && i > 0 {
		remoteSPIs = slices.Concat(remoteSPIs[i:i+1], remoteSPIs[:i], remoteSPIs[i+1:])
	}
	for _, remoteSPI := range remoteSPIs {
		var child *ChildSA
		switch {
		case s.child.LocalSPI != 0 && s.child.RemoteSPI == remoteSPI:
			if canceled := s.child.LocalSPI; s.restoreReplacedLocked() {
				localSPIs = append(localSPIs, canceled)
				continue
			}
			child = &s.child
		case s.retiring.LocalSPI != 0 && s.retiring.RemoteSPI == remoteSPI:
			// RFC 7296 section 1.4.1: "If a node receives a delete request for SAs for which it has already issued a delete request, it MUST delete the outgoing SAs while processing the request and the incoming SAs while processing the response. In that case, the responses MUST NOT include Delete payloads for the deleted SAs, since that would result in duplicate deletion and could in theory delete the wrong SA."
			// its outgoing half stopped carrying traffic before this end's own Delete went out, and its incoming half goes when that Delete is answered
			if s.retiringDeleting {
				continue
			}
			// RFC 7296 section 2.8: "the new SA rekeys an existing SA and it receives an IKE request to close the replaced SA"
			s.takeReplacementLocked()
			child = &s.retiring
		default:
			continue
		}
		if err := s.retireInboundLocked(child.LocalSPI, child.Serial, child == &s.retiring); err != nil {
			return localSPIs, err
		}
		localSPIs = append(localSPIs, child.LocalSPI)
		s.bareRekey = s.bareRekey || child == &s.child && s.pendingChildSPI != 0
		*child = ChildSA{}
	}
	return localSPIs, nil
}
