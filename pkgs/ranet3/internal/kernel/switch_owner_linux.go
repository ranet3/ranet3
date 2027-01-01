// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/nftables"
)

// switchTable is the empty table whose owner manages the kill switch of its
// network namespace. The kernel deletes it as the owner's socket closes,
// after SIGKILL too, while the switch's chains stay.
const switchTable = "ranet3switch"

// unmarkedDrop is the comment of each chain's last line as a version that takes no ownership writes it, where fallbackDrop is this
// version's, so chains with the one and none with the other were written by a process that managed the switch
const unmarkedDrop = "counter drop"

// lockWhere names the table a refusal and a warning point at
const lockWhere = "nftables table inet " + switchTable

// switchConflict is why a process neither writes nor deletes the kill switch
// that stands, and what an operator does about it
type switchConflict struct{ why, fix string }

func (c *switchConflict) Error() string { return "kernel: " + c.why + ": " + c.fix }

func (c *switchConflict) warn() {
	slog.Warn("kernel is leaving the kill switch there alone, since "+c.why, "where", tableForm.where, "fix", c.fix)
}

// writersRules is unlistedRules for a switch another instance wrote, whose protocol this process does not know
var writersRules = rulesUnder("N") + fmt.Sprintf(", where N is %d or the cap.table.proto of the file that instance ran with", DefaultProtocol)

var (
	errOwned = &switchConflict{
		why: "another instance owns the kill switch, by " + lockWhere,
		fix: "stop the other instance, whose stop deletes its switch, or where this one is refused for it, run it with cap.exit fallback = \"uplink\" or without cap.exit",
	}
	errOwnerless = &switchConflict{
		why: lockWhere + " stands with no owner, which no instance leaves, so whether one manages the kill switch is not known",
		fix: "once no other instance runs, nft delete table inet " + switchTable,
	}
	errUnmarked = &switchConflict{
		why: "the kill switch that stands, " + tableForm.where + ", does not carry this version's mark, so an older version that wrote it may still run, " +
			"and its chains and the rules at 5450 and 5445 stay as they are",
		fix: "once no other instance runs, " + pastUnmarked(writersRules, tableForm.fix, DefaultProtocol),
	}
	errEnded = &switchConflict{
		why: "the kill switch of an instance that has ended stands, " + tableForm.where + ", and this one leaves it to that instance's next start",
		fix: "start RANet3 again, which takes the switch over or deletes it, or " + openByHand + rulesThenChains(writersRules, tableForm.fix, DefaultProtocol),
	}
)

// switchMark is the writer of the switch's chains, read from their last lines
type switchMark int

const (
	// switchAbsent is none of the switch's chains
	switchAbsent switchMark = iota
	// switchMarked is a chain with fallbackDrop and none with unmarkedDrop
	switchMarked
	// switchOlder is a chain with unmarkedDrop
	switchOlder
	// switchBare is chains with neither, as another writer's flush leaves them
	switchBare
)

// markOf reads the mark of the switch among a table's chains and rules. An
// older version's last line counts without its chain too, since the rules are
// dumped behind the chains and that version can have written both in between.
func markOf(chains []string, rules []nftables.Installed) switchMark {
	mark := switchBare
	for _, rule := range rules {
		if !holdsSwitch([]string{rule.Chain}) {
			continue
		}
		switch rule.Spec {
		case unmarkedDrop:
			return switchOlder
		case fallbackDrop:
			mark = switchMarked
		}
	}
	if !holdsSwitch(chains) {
		return switchAbsent
	}
	return mark
}

// readMark is markOf over conn's namespace. The chains and the rules are two
// dumps, and a delete of the switch between them reads as switchBare, so that
// answer is read twice. A kernel without nf_tables holds no switch.
func readMark(conn *nftables.Conn) (mark switchMark, err error) {
	for range 2 {
		chains, err := nftables.TableChains(conn, unix.NFPROTO_INET, nftables.Table)
		if err != nil && withoutNFTables(nftables.Dial, (*nftables.Conn).Generation) {
			return switchAbsent, nil
		}
		if err != nil {
			return switchBare, err
		}
		rules, err := nftables.TableRules(conn, unix.NFPROTO_INET, nftables.Table)
		if err != nil && !errors.Is(err, unix.ENOENT) {
			return switchBare, err
		}
		if mark = markOf(chains, rules); mark != switchBare {
			break
		}
	}
	return mark, nil
}

// SwitchOwner is a process's part in the kill switch of the network namespace
// it was opened in. One process at a time manages the switch: it holds
// switchTable, and it alone writes and deletes the switch's chains and the
// rules at 5445 and 5450. A process whose exit asks for the switch takes it
// ahead of its first write and holds it until a pass whose exit asks for none
// has deleted it, or to its end. Any other takes it only to delete a switch
// that stands, and lets it go once nothing of one is left.
//
// The start, a reload's caller and the reconciler share one, each from a
// goroutine of its own.
type SwitchOwner struct {
	mu sync.Mutex
	// conn is the socket that owns switchTable while held, nil where it did
	// not open, for unopened, which reopen tries again
	conn     *nftables.Conn
	unopened error
	held     bool
	// doubted says held is not known, since the answer to the lock's delete and the listing behind it were both lost (holds)
	doubted bool
	// reserved says a reload took the switch and no pass that asks for it has begun since, so this process manages nothing by it
	reserved bool
	// barred says a process that holds the lock takes nothing of the switch away, since its last read found an unmarked one or it has read
	// none since it took the lock (mark)
	barred bool
	// left says this process has warned of a switch it leaves alone. Where its exit asks for none it looks for one no more, or it
	// would delete another instance's between that one's crash and its restart.
	left bool
	// released says that release went through once, behind which it looks for no switch any more, for the same reason
	released bool
}

// OpenSwitch opens a SwitchOwner in the calling thread's network namespace. It
// takes nothing, and a socket that does not open is Take's to report.
func OpenSwitch() *SwitchOwner {
	conn, err := nftables.Dial()
	return &SwitchOwner{conn: conn, unopened: err}
}

// reopen opens the socket that did not open before, as for want of a file
// descriptor, in the calling thread's network namespace, the daemon's own. One
// that is closed stays so, and a kernel without nf_tables is not asked again.
func (o *SwitchOwner) reopen() {
	if o.unopened == nil || errors.Is(o.unopened, net.ErrClosed) || lacksNFTables(o.unopened) {
		return
	}
	o.conn, o.unopened = nftables.Dial()
}

// holds is whether this process holds the lock, which it reads again where that is not known. Until that read is answered it counts as
// another's.
func (o *SwitchOwner) holds() bool {
	if !o.doubted {
		return o.held
	}
	lock, err := nftables.TableOwnership(o.conn, unix.NFPROTO_INET, switchTable)
	if err != nil {
		return false
	}
	if o.doubted = false; !lock.Ours {
		o.held, o.barred, o.reserved = false, false, false
	}
	return o.held
}

// bars is whether a process that holds the lock leaves a switch of mark alone:
// an older version's, and what is left of one once its last lines are gone,
// since that version may still run. Chains without a comment are otherwise the
// holder's own, which another writer flushed, as no version writes any without.
func (o *SwitchOwner) bars(mark switchMark) bool {
	return mark == switchOlder || o.barred && mark == switchBare
}

// mark reads the mark of the switch that stands. While this process holds the
// lock each such read decides whether it leaves that switch alone (bars), so
// none finds an older version's and forgets it. One that fails cannot tell, is
// an nftables.Unread, and what the last one found stands. The passes read the
// chains by themselves, and hand over what they find (sees).
func (o *SwitchOwner) mark() (switchMark, error) {
	mark, err := readMark(o.conn)
	if err != nil {
		return mark, &nftables.Unread{Err: err}
	}
	if o.held {
		o.barred = o.bars(mark)
	}
	return mark, nil
}

// sees bars the switch where a pass's own read of the chains finds an older
// version's while this process holds the lock. It never lifts the bar, which an
// owner's read (mark) may have set since that read.
func (o *SwitchOwner) sees(mark switchMark) {
	if o == nil || mark != switchOlder {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.barred = o.barred || o.held
}

// Take has this process manage the switch, for an exit that asks for it, and
// refuses where another process does, where a switch stands that no process
// with an owner wrote, and where the kernel has no owned table. It writes and
// deletes nothing of the switch, and one that holds it already keeps it. Where
// it left an unmarked one alone it manages none until that one is gone.
func (o *SwitchOwner) Take() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.take()
}

func (o *SwitchOwner) take() error {
	if o.holds() {
		o.reserved = false
		if o.barred {
			// a read that fails cannot tell, so the switch stays another's
			_, _ = o.mark()
		}
		o.left = o.left && o.barred
		return nil
	}
	if err := o.lock(); err != nil {
		return err
	}
	mark, err := o.mark()
	if err == nil && mark != switchAbsent && mark != switchMarked {
		err = errUnmarked
	}
	if err != nil {
		return errors.Join(err, o.unlock())
	}
	o.left = false
	return nil
}

// reserve is Take for a reload the reconciler has yet to adopt. The switch that
// stands stays the one of the process that ended until a pass that asks for it
// begins, and settle lets it go as it stands where none does, after a reload
// that is refused or superseded. asked says that the exit in force asks for the
// switch already. One that begins to is refused beside unmarked chains, also
// where this process has yet to let the lock go.
func (o *SwitchOwner) reserve(asked bool) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.holds() {
		if asked {
			return nil
		}
		_, err := o.mark()
		if err == nil && o.barred {
			err = errUnmarked
		}
		return err
	}
	left := o.left
	err := o.take()
	// an unlock that failed behind a refusal is settle's to try again
	o.left, o.reserved = left, o.held
	return err
}

// writable is Take for a write of the switch, which refuses beside an unmarked
// switch that came to stand since and warns of it once
func (o *SwitchOwner) writable() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.holds() {
		if err := o.take(); err != nil {
			return err
		}
	}
	o.reserved = false
	if _, err := o.mark(); err != nil {
		return err
	}
	if o.barred {
		o.leave(errUnmarked)
		return errUnmarked
	}
	return nil
}

// claim is whether this process may delete the switch and its rules, alone
// finding the conflict those rules are where no chain stands (rulesAlone), nil
// for a caller that looks for none. It is asked only there, so rules that cannot
// be listed keep no chain. Where this process does not manage the switch and
// something of one stands, it takes the switch if its owner is gone, and
// otherwise warns once and leaves it.
func (o *SwitchOwner) claim(alone func() (*switchConflict, error)) (bool, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	// a reload that waits changes nothing of a switch left alone
	if o.left && (!o.held || o.reserved) {
		return false, nil
	}
	o.reopen()
	if o.holds() {
		o.reserved = false
		if _, err := o.mark(); err != nil {
			return false, err
		}
		if o.barred {
			o.leave(errUnmarked)
		}
		return !o.barred, nil
	}
	mark := switchAbsent
	switch {
	case o.conn != nil:
		var err error
		if mark, err = o.mark(); err != nil {
			return false, err
		}
	case !lacksNFTables(o.unopened):
		return false, &nftables.Unread{Err: o.unopened}
	}
	var rules *switchConflict
	if mark == switchAbsent && alone != nil {
		var err error
		if rules, err = alone(); err != nil {
			return false, err
		}
	}
	if mark == switchAbsent && rules == nil {
		return false, nil
	}
	if conflict := o.conflict(mark, rules); conflict != nil {
		o.leave(conflict)
		return false, nil
	}
	err := o.lock()
	if conflict, taken := errors.AsType[*switchConflict](err); taken {
		o.leave(conflict)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// the owner may have ended its own stop between the read and the lock
	if mark, err = o.mark(); err == nil && mark == switchMarked {
		return true, nil
	}
	if err == nil && mark != switchAbsent {
		o.leave(errUnmarked)
	}
	return false, errors.Join(err, o.unlock())
}

// conflict is why a process that does not manage the switch leaves one of mark
// alone, nil where it may take it. Rules that stand without a chain carry no
// mark, and alone is their conflict.
func (o *SwitchOwner) conflict(mark switchMark, alone *switchConflict) *switchConflict {
	if o.conn != nil {
		lock, err := nftables.TableOwnership(o.conn, unix.NFPROTO_INET, switchTable)
		switch {
		case err != nil || lock.Ours:
			// a lock of this process's own whose answer was lost is no other instance's, and the take behind this finds it
		case lock.Owned:
			return errOwned
		case lock.Held:
			return errOwnerless
		}
	}
	switch mark {
	case switchMarked:
		return nil
	case switchAbsent:
		return alone
	}
	return errUnmarked
}

// Conflict is why no start takes the switch that stands over or deletes it, nor
// the process that holds the lock, nil where one does, where none stands and
// where it cannot tell
func (o *SwitchOwner) Conflict() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.conn == nil {
		return nil
	}
	mark, err := o.mark()
	held := o.holds()
	if err != nil || mark == switchAbsent || held && !o.barred {
		return nil
	}
	if held {
		return errUnmarked
	}
	if conflict := o.conflict(mark, nil); conflict != nil {
		return conflict
	}
	return nil
}

// remains is why chains of a switch still stand behind this process's delete,
// which leaves another's alone (claim), nil where none does. It takes nothing and
// looks each time it is asked, so it also tells of their end.
func (o *SwitchOwner) remains() error {
	if o == nil {
		return nil
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.conn == nil {
		if lacksNFTables(o.unopened) {
			return nil
		}
		return &nftables.Unread{Err: o.unopened}
	}
	mark, err := o.mark()
	if err != nil || mark == switchAbsent {
		return err
	}
	if conflict := o.conflict(mark, nil); conflict != nil {
		return foreignRefusal{text: conflict.Error(), fix: conflict.fix, told: o.left}
	}
	return foreignRefusal{text: errEnded.Error(), fix: errEnded.fix}
}

// manages is whether this process holds the switch and may delete it, which a
// platform opened with no part in it, as the sourced preflight's, does not, nor
// one that holds it for a reload that waits
func (o *SwitchOwner) manages() bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.holds() && !o.barred && !o.reserved
}

// waits is whether this process holds the lock for a reload that waits alone
func (o *SwitchOwner) waits() bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.holds() && o.reserved
}

// elsewhere is whether another process holds the lock, false where that does not
// read
func (o *SwitchOwner) elsewhere() bool {
	if o == nil {
		return false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.conn == nil {
		return false
	}
	lock, err := nftables.TableOwnership(o.conn, unix.NFPROTO_INET, switchTable)
	return err == nil && lock.Owned && !lock.Ours
}

// chains is whether chains of a switch stand, also where that does not read,
// and whether they read as ones no start takes, for want of this version's mark
// and of nothing else
func (o *SwitchOwner) chains() (stand, older bool) {
	if o == nil {
		return true, false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.conn == nil {
		return !lacksNFTables(o.unopened), false
	}
	mark, err := o.mark()
	if err != nil {
		return true, false
	}
	return mark != switchAbsent, o.conflict(mark, nil) == errUnmarked
}

// giveUp has this process leave alone a switch that stopped being its own
// between the claim and the delete
func (o *SwitchOwner) giveUp(conflict *switchConflict) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.barred = true
	o.leave(conflict)
}

func (o *SwitchOwner) leave(conflict *switchConflict) {
	if !o.left {
		conflict.warn()
	}
	o.left = true
}

// release deletes the switch's chains where this process may, for a start that
// may run no pass, and is whether it deleted any, behind which alone the
// switch's rules may go. alone comes from rulesAlone. It keeps the switch,
// for those rules and the pass or the Close behind them. Asked again past an
// answer without an error, as a node with no reconciler does while a rule goes on
// refusing the host's traffic, it only lets the switch go for the next instance.
func (o *SwitchOwner) release(alone *switchConflict) (gone bool, err error) {
	o.mu.Lock()
	released := o.released
	o.mu.Unlock()
	if released {
		return false, o.settle()
	}
	managed, err := o.claim(func() (*switchConflict, error) { return alone, nil })
	o.mu.Lock()
	defer o.mu.Unlock()
	defer func() { o.released = err == nil }()
	if err != nil || !managed {
		return false, err
	}
	var never nftables.Hold
	stood := false
	_, err = never.WithdrawIf(o.conn, fallbackScope, func(chains []string, rules []nftables.Installed) error {
		stood = holdsSwitch(chains)
		return refuseUnmarked(chains, rules)
	})
	if conflict, unmarked := errors.AsType[*switchConflict](err); unmarked {
		o.barred = true
		o.leave(conflict)
		return false, nil
	}
	if !stood && err == nil && alone != nil {
		// a claim takes no switch without chains, so this process held it already, for an exit that asks for it
		(&switchConflict{why: alone.why, fix: "the reconciler's first pass deletes them, and where none comes, " + alone.fix}).warn()
	}
	return stood && err == nil, err
}

// refuseUnmarked refuses the delete of a switch an older version wrote
func refuseUnmarked(chains []string, rules []nftables.Installed) error {
	if markOf(chains, rules) == switchOlder {
		return errUnmarked
	}
	return nil
}

// settle lets the switch go where none of its chains stands, for a process
// whose exit asks for none, or where it leaves alone an unmarked one or one it
// took for a reload alone
func (o *SwitchOwner) settle() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if !o.held {
		return nil
	}
	if !o.barred && !o.reserved {
		mark, err := o.mark()
		if err != nil || mark != switchAbsent {
			return err
		}
	}
	return o.unlock()
}

// Close lets the switch go and closes the socket, whose close alone deletes
// switchTable. What stands of the switch stays, marked.
func (o *SwitchOwner) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	var err error
	if o.conn != nil {
		err = o.conn.Close()
	}
	o.conn, o.unopened, o.held, o.doubted, o.barred, o.reserved = nil, net.ErrClosed, false, false, false, false
	return err
}

// lock makes switchTable, behind which the switch is barred until a read of its
// mark (mark). The kernel answers EPERM both to a process without CAP_NET_ADMIN,
// which cannot list the table either, and beside another socket's.
func (o *SwitchOwner) lock() error {
	o.reopen()
	if o.conn == nil {
		return refuseOwnership(o.unopened)
	}
	var err error
	for range 3 {
		if err = o.conn.Batch([]nftables.Request{nftables.OwnTable(unix.NFPROTO_INET, switchTable)}); err == nil {
			o.held, o.doubted, o.barred = true, false, true
			return nil
		}
		lock, listErr := nftables.TableOwnership(o.conn, unix.NFPROTO_INET, switchTable)
		switch {
		case listErr != nil:
			// the table may be this socket's, whose close deletes it, and the next use opens another (reopen)
			_ = o.conn.Close()
			o.conn, o.unopened, o.held, o.doubted = nil, listErr, false, false
			if errors.Is(listErr, unix.EPERM) {
				return fmt.Errorf("kernel: make %s, which needs CAP_NET_ADMIN: %w", lockWhere, err)
			}
			return refuseOwnership(err)
		case lock.Ours:
			// made by a request whose answer was lost
			o.held, o.doubted, o.barred = true, false, true
			return nil
		case lock.Owned:
			return errOwned
		case lock.Held:
			return errOwnerless
		}
		// a refusal by a table that is gone since is asked again
		if !errors.Is(err, unix.EPERM) && !errors.Is(err, unix.EEXIST) {
			return refuseOwnership(err)
		}
	}
	return refuseOwnership(err)
}

// lacksNFTables reports err as the refusal of a kernel without nf_tables, or of
// one too old for the request, by the error alone. It is for a socket that did
// not open and for a request that stays refused either way. Where the answer
// decides that no switch stands, withoutNFTables asks the kernel.
func lacksNFTables(err error) bool {
	return errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.EINVAL)
}

// refuseOwnership words why switchTable cannot be made, naming the kernel and
// what it lacks where it has no owned table, or no nf_tables at all
func refuseOwnership(err error) error {
	if !lacksNFTables(err) && !errors.Is(err, unix.EOPNOTSUPP) {
		return fmt.Errorf("kernel: make %s, which one instance holds to manage the kill switch: %w", lockWhere, err)
	}
	var name unix.Utsname
	_ = unix.Uname(&name)
	return fmt.Errorf("kernel: fallback = \"none\" needs an nftables table owned by a socket, which came with Linux 5.12, and Linux %s refuses one: %w",
		unix.ByteSliceToString(name.Release[:]), err)
}

// unlock deletes switchTable. A delete whose answer was lost may have landed,
// and another process may have made the table since, so past a refusal the table
// is this process's only where a listing says so. Where the listing fails too,
// the next use of the lock lists again (holds).
func (o *SwitchOwner) unlock() error {
	if !o.held {
		return nil
	}
	if err := o.conn.Batch([]nftables.Request{nftables.DeleteTable(unix.NFPROTO_INET, switchTable)}); err != nil && !errors.Is(err, unix.ENOENT) {
		lock, listErr := nftables.TableOwnership(o.conn, unix.NFPROTO_INET, switchTable)
		if o.doubted = listErr != nil; o.doubted || lock.Ours {
			return fmt.Errorf("kernel: delete %s: %w", lockWhere, err)
		}
	}
	o.held, o.doubted, o.barred, o.reserved = false, false, false, false
	return nil
}

// claimSwitch readies this process for a pass that asks for the switch, or for
// a pass or a withdrawal that takes one away, and is whether it manages it.
// Where it does not, Rules leaves the switch's rules out.
func (p *netlinkPlatform) claimSwitch(asked bool) (bool, error) {
	if asked {
		err := p.switched.Take()
		if _, conflict := errors.AsType[*switchConflict](err); conflict {
			// the write of the switch meets it too, and reports it
			err = nil
		}
		return p.switched.manages(), err
	}
	return p.switched.claim(p.rulesAlone)
}

func (p *netlinkPlatform) takeSwitch(asked bool) error { return p.switched.reserve(asked) }

func (p *netlinkPlatform) managesSwitch() bool { return p.switched.manages() }

func (p *netlinkPlatform) switchReserved() bool { return p.switched.waits() }

func (p *netlinkPlatform) switchManagedElsewhere() bool { return p.switched.elsewhere() }

func (p *netlinkPlatform) switchChains() (stand, older bool) { return p.switched.chains() }

// settleSwitch lets the switch go once neither a chain nor a rule of it is
// left, for a capability that asks for none, and as it stands past a reload that no pass took up
func (p *netlinkPlatform) settleSwitch() error {
	if p.switched.manages() {
		if alone, err := p.rulesAlone(); err != nil || alone != nil {
			return err
		}
	}
	return p.switched.settle()
}
