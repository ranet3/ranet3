// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package kernel

import (
	"errors"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"ranet3.com/pkgs/ranet3/internal/bubble"
)

// quietWindow is how long a test waits to be sure the watch signals nothing
// the settle window and a read are over well inside it
const quietWindow = 4 * watchSettle

// idleSweep is a sweep no test outlasts, for a watch whose test makes every read happen itself
const idleSweep = time.Hour

// testSweep is the sweep of a watch whose test waits on it
const testSweep = quietWindow / 2

// burstGap puts the second notification inside the first settle window
const burstGap = watchSettle / 4

func addrs(list ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(list))
	for _, s := range list {
		out = append(out, netip.MustParseAddr(s))
	}
	return addressSet(out)
}

// each family's default and addresses are compared on their own, and only what moved is reported
func TestNetworkChangeReportsWhatMovedPerFamily(t *testing.T) {
	wifi := DefaultRoute{Interface: "en0", Gateway: netip.MustParseAddr("192.168.1.1")}
	before := NetworkState{
		IPv4: NetworkFamily{Default: wifi, Addresses: addrs("192.168.1.20")},
		IPv6: NetworkFamily{Addresses: addrs("2001:db8::20")},
	}
	if moved := (NetworkChange{Before: before, After: before}).Families(); moved != nil {
		t.Errorf("one state against itself moved %+v", moved)
	}
	after := before
	after.IPv4 = NetworkFamily{
		Default:   DefaultRoute{Interface: "en7", Gateway: netip.MustParseAddr("10.0.0.1")},
		Addresses: addrs("10.0.0.20", "192.168.1.20"),
	}
	moved := NetworkChange{Before: before, After: after}.Families()
	if len(moved) != 1 || moved[0].Family != FamilyIPv4 {
		t.Fatalf("a move of IPv4 alone reported %+v", moved)
	}
	if !moved[0].DefaultMoved() || moved[0].DefaultBefore != wifi || moved[0].DefaultAfter.Interface != "en7" {
		t.Errorf("the default moved as %+v", moved[0])
	}
	if !slices.Equal(moved[0].Added, addrs("10.0.0.20")) || moved[0].Removed != nil {
		t.Errorf("the addresses moved as added %v removed %v", moved[0].Added, moved[0].Removed)
	}
}

// scriptedHost is a host whose state a test sets, read the way a platform's reader is
// each queued failure fails one read, and a standing failure fails every read while it is set
type scriptedHost struct {
	mu       sync.Mutex
	state    NetworkState
	failures []error
	standing error
	reads    int
}

func (h *scriptedHost) set(state NetworkState) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.state = state
}

func (h *scriptedHost) fail(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.failures = append(h.failures, err)
}

func (h *scriptedHost) failEvery(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.standing = err
}

func (h *scriptedHost) readCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.reads
}

func (h *scriptedHost) read() (NetworkState, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reads++
	if h.standing != nil {
		return NetworkState{}, h.standing
	}
	if len(h.failures) > 0 {
		err := h.failures[0]
		h.failures = h.failures[1:]
		return NetworkState{}, err
	}
	return h.state, nil
}

// startWatch opens a watch of host that follows the notify channel it returns and sweeps every sweep, closed when the test ends
func startWatch(t *testing.T, host *scriptedHost, sweep time.Duration) (*NetworkWatch, chan<- struct{}) {
	t.Helper()
	notify := make(chan struct{}, 1)
	w, err := newNetworkWatch(notify, host.read, func() error { return nil }, sweep)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close() })
	return w, notify
}

// errScriptedRead is a read of the host that failed, as a dump the kernel could not allocate fails
var errScriptedRead = errors.New("kernel: dump addresses: no buffer space available")

func withAddress(address string) NetworkState {
	return NetworkState{IPv4: NetworkFamily{Addresses: addrs(address)}}
}

// a notification that leaves the state as it was signals nothing, and one that moves it signals once
// a change the reader has not taken yet is merged with the next, and one the next undoes goes
func TestNetworkWatchSignalsOnlyAMovedState(t *testing.T) {
	first, second, third, fourth := withAddress("192.0.2.1"), withAddress("192.0.2.2"), withAddress("192.0.2.3"), withAddress("192.0.2.4")
	host := &scriptedHost{state: first}
	w, notify := startWatch(t, host, idleSweep)
	poke := func() {
		select {
		case notify <- struct{}{}:
		default:
		}
	}
	quiet := func(step string) {
		t.Helper()
		select {
		case change := <-w.Changes():
			t.Fatalf("%s signaled %+v", step, change)
		case <-time.After(quietWindow):
		}
	}
	signaled := func(step string, before, after NetworkState) {
		t.Helper()
		select {
		case change := <-w.Changes():
			if !slices.Equal(change.Before.IPv4.Addresses, before.IPv4.Addresses) || !slices.Equal(change.After.IPv4.Addresses, after.IPv4.Addresses) {
				t.Fatalf("%s signaled %v to %v, want %v to %v", step, change.Before.IPv4.Addresses, change.After.IPv4.Addresses,
					before.IPv4.Addresses, after.IPv4.Addresses)
			}
		case <-time.After(quietWindow):
			t.Fatalf("%s signaled nothing", step)
		}
	}
	// lastIs waits until the watch has signaled after, whether or not anything took it
	lastIs := func(after NetworkState) {
		t.Helper()
		waitFor(t, func() bool {
			_, last := w.State()
			return slices.Equal(last.After.IPv4.Addresses, after.IPv4.Addresses)
		})
	}
	// delivered waits for one more read, which the watch's one goroutine makes only once it has delivered, or dropped as undone,
	// what the read before it signaled
	delivered := func() {
		t.Helper()
		reads := host.readCount()
		poke()
		waitFor(t, func() bool { return host.readCount() > reads })
	}

	poke()
	quiet("a notification leaving the state alone")
	host.set(second)
	poke()
	signaled("a new address", first, second)
	if current, last := w.State(); !slices.Equal(current.IPv4.Addresses, second.IPv4.Addresses) || last.At.IsZero() {
		t.Errorf("the watch reports %v and a last change at %v", current.IPv4.Addresses, last.At)
	}
	poke()
	quiet("a repeated notification")

	host.set(third)
	poke()
	lastIs(third)
	host.set(fourth)
	poke()
	lastIs(fourth)
	delivered()
	signaled("two changes nothing took between", second, fourth)

	host.set(first)
	poke()
	lastIs(first)
	host.set(fourth)
	poke()
	lastIs(fourth)
	delivered()
	quiet("a change undone before anything took it")
}

// two notifications inside one settle window read the final state once and signal one change
func TestNetworkWatchCoalescesBurstWithinSettleWindow(t *testing.T) {
	bubble.Run(func(t *testing.T) {
		first, second := withAddress("192.0.2.4"), withAddress("192.0.2.2")
		last := withAddress("192.0.2.3")
		host := &scriptedHost{state: first}
		notify := make(chan struct{})
		w, err := newNetworkWatch(notify, host.read, func() error { return nil }, idleSweep)
		if err != nil {
			t.Fatal(err)
		}
		defer w.Close()

		checkWaiting := func(step string) {
			t.Helper()
			if reads := host.readCount(); reads != 1 {
				t.Fatalf("%s: the burst was read before the settle window ended: %d reads, want 1", step, reads)
			}
			if current, change := w.State(); !slices.Equal(current.IPv4.Addresses, first.IPv4.Addresses) || !change.At.IsZero() {
				t.Fatalf("%s: the watch read %v and signaled %+v before settling", step, current.IPv4.Addresses, change)
			}
			select {
			case change := <-w.Changes():
				t.Fatalf("%s: the watch signaled %+v before settling", step, change)
			default:
			}
		}

		host.set(second)
		notify <- struct{}{}
		synctest.Wait()
		checkWaiting("first notification taken")

		time.Sleep(burstGap)
		host.set(last)
		notify <- struct{}{}
		synctest.Wait()
		checkWaiting("second notification taken")

		time.Sleep(watchSettle - burstGap - watchSettle/8)
		checkWaiting("before the settle deadline")
		time.Sleep(watchSettle / 8)
		synctest.Wait()
		if reads := host.readCount(); reads != 2 {
			t.Fatalf("the burst made %d host reads, want the initial read and one settled read", reads)
		}
		if current, change := w.State(); !slices.Equal(current.IPv4.Addresses, last.IPv4.Addresses) ||
			!slices.Equal(change.Before.IPv4.Addresses, first.IPv4.Addresses) ||
			!slices.Equal(change.After.IPv4.Addresses, last.IPv4.Addresses) {
			t.Fatalf("the burst ended at %v, and the last read changed %v to %v, want %v to %v",
				current.IPv4.Addresses, change.Before.IPv4.Addresses, change.After.IPv4.Addresses,
				first.IPv4.Addresses, last.IPv4.Addresses)
		}
		select {
		case change := <-w.Changes():
			if !slices.Equal(change.Before.IPv4.Addresses, first.IPv4.Addresses) ||
				!slices.Equal(change.After.IPv4.Addresses, last.IPv4.Addresses) {
				t.Fatalf("the burst signaled %v to %v, want %v to %v", change.Before.IPv4.Addresses, change.After.IPv4.Addresses,
					first.IPv4.Addresses, last.IPv4.Addresses)
			}
		case <-time.After(quietWindow):
			t.Fatal("the burst signaled nothing")
		}
		select {
		case change := <-w.Changes():
			t.Fatalf("the rest of the burst signaled %+v", change)
		case <-time.After(quietWindow):
		}
	})(t)
}

// a link that comes up with no address, a network's length that moves under the same address, a far end that moves under the same local
// address, a link made anew under its name and its address, and one that becomes a broadcast link each signal though the default and the
// addresses stay
// the reconciler derives rules from the links, so a change holding links alone reaches the reader
func TestNetworkWatchSignalsALinkAlone(t *testing.T) {
	uplink := NetworkFamily{Addresses: addrs("198.51.100.10"), Links: []Link{{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/24")}}}}
	first := NetworkState{IPv4: uplink}
	bridged := first
	bridged.IPv4.Links = append(slices.Clone(uplink.Links), Link{Name: "veth1"})
	narrowed := first
	narrowed.IPv4.Links = []Link{{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/25")}}}
	pointToPoint := first
	pointToPoint.IPv4.Links = []Link{{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}, Peers: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/28")}}}
	farEndMoved := first
	farEndMoved.IPv4.Links = []Link{{Name: "eth0", Prefixes: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}, Peers: []netip.Prefix{netip.MustParsePrefix("203.0.113.16/28")}}}
	remade := first
	remade.IPv4.Links = []Link{{Name: "eth0", Index: 7, Prefixes: uplink.Links[0].Prefixes}}
	broadcast := first
	broadcast.IPv4.Links = []Link{{Name: "eth0", Index: 7, Broadcast: true, Prefixes: uplink.Links[0].Prefixes}}
	host := &scriptedHost{state: first}
	w, notify := startWatch(t, host, idleSweep)
	for _, step := range []struct {
		name  string
		state NetworkState
	}{{"a link with no address", bridged}, {"the link gone", first}, {"a network's length", narrowed}, {"a point-to-point far end", pointToPoint}, {"the far end alone", farEndMoved}, {"the first state again", first}, {"the link made anew", remade}, {"the link a broadcast one", broadcast}} {
		host.set(step.state)
		notify <- struct{}{}
		select {
		case change := <-w.Changes():
			moved := change.Families()
			if len(moved) != 1 || moved[0].PathMoved() || !moved[0].LinksMoved() || !sameLinks(moved[0].LinksAfter, step.state.IPv4.Links) {
				t.Errorf("%s signaled %+v", step.name, moved)
			}
		case <-time.After(quietWindow):
			t.Fatalf("%s signaled nothing", step.name)
		}
	}
}

// a read that fails is read again on the backoff, and the change it missed is signaled once a read succeeds
// nothing else wakes the watch here, as nothing does after a move that has settled
func TestNetworkWatchReadsAgainAfterAFailedRead(t *testing.T) {
	first, second := withAddress("192.0.2.1"), withAddress("192.0.2.2")
	host := &scriptedHost{state: first}
	w, notify := startWatch(t, host, idleSweep)
	host.fail(errScriptedRead)
	host.set(second)
	notify <- struct{}{}
	select {
	case change := <-w.Changes():
		if !slices.Equal(change.Before.IPv4.Addresses, first.IPv4.Addresses) || !slices.Equal(change.After.IPv4.Addresses, second.IPv4.Addresses) {
			t.Errorf("the change read again went from %v to %v", change.Before.IPv4.Addresses, change.After.IPv4.Addresses)
		}
	case <-time.After(minRetryInterval + quietWindow):
		t.Fatalf("a change whose first read failed was not signaled within a retry, after %d reads", host.readCount())
	}
	if current, _ := w.State(); !slices.Equal(current.IPv4.Addresses, second.IPv4.Addresses) {
		t.Errorf("the watch reads %v after the retry", current.IPv4.Addresses)
	}
}

// backoffWindow is how long a test counts the reads of a host whose every read fails
const backoffWindow = 9 * minRetryInterval / 2

// maxReadsIn bounds from above the reads a window holds of a source read immediate times with no wait and then on a backoff
// doubling from minRetryInterval, as the immediate reads plus one for each doubling no longer than the window on its own
func maxReadsIn(window time.Duration, immediate int) int {
	reads := immediate
	for wait := minRetryInterval; wait <= window; wait *= 2 {
		reads++
	}
	return reads
}

// a host whose every read fails is read on a backoff doubling from minRetryInterval, notifications or not
func TestNetworkWatchBacksOffWhileReadsFail(t *testing.T) {
	host := &scriptedHost{state: withAddress("192.0.2.1")}
	_, notify := startWatch(t, host, idleSweep)
	host.failEvery(errScriptedRead)
	notify <- struct{}{}
	waitFor(t, func() bool { return host.readCount() >= 2 })
	failed := host.readCount()
	for end := time.Now().Add(backoffWindow); time.Now().Before(end); time.Sleep(burstGap) {
		select {
		case notify <- struct{}{}:
		default:
		}
	}
	if reads, limit := host.readCount()-failed+1, maxReadsIn(backoffWindow, 1); reads > limit {
		t.Errorf("a host failing every read was read %d times in %v, want at most %d", reads, backoffWindow, limit)
	}
}

// a streak of failed reads that ended leaves no backoff behind, so a later streak reads again after minRetryInterval and not after
// the longer backoff the first streak doubled to
func TestNetworkWatchStartsItsBackoffOverAfterARead(t *testing.T) {
	first, second, third := withAddress("192.0.2.1"), withAddress("192.0.2.2"), withAddress("192.0.2.3")
	host := &scriptedHost{state: first}
	w, notify := startWatch(t, host, idleSweep)
	host.fail(errScriptedRead)
	host.fail(errScriptedRead)
	host.set(second)
	notify <- struct{}{}
	select {
	case <-w.Changes():
	case <-time.After(3*minRetryInterval + quietWindow):
		t.Fatalf("a change whose first two reads failed was not signaled within two retries, after %d reads", host.readCount())
	}
	host.fail(errScriptedRead)
	host.set(third)
	notify <- struct{}{}
	select {
	case change := <-w.Changes():
		if !slices.Equal(change.After.IPv4.Addresses, third.IPv4.Addresses) {
			t.Errorf("the later streak's read again signaled the addresses %v", change.After.IPv4.Addresses)
		}
	case <-time.After(minRetryInterval + quietWindow):
		t.Fatal("a later streak's first read again waited out the backoff of the streak before it")
	}
}

// closeBudget is how soon Close returns while the watch or a monitor waits out a backoff, well under its first delay
const closeBudget = minRetryInterval / 4

// awaitClose fails the test unless shut returns within closeBudget
func awaitClose(t *testing.T, shut func() error) {
	t.Helper()
	closed := make(chan error, 1)
	go func() { closed <- shut() }()
	select {
	case <-closed:
	case <-time.After(closeBudget):
		t.Fatalf("Close waited out the backoff, more than %v", closeBudget)
	}
}

// Close ends the wait for a retry at once, and the watch's goroutine ends with it
func TestNetworkWatchClosesWhileRetrying(t *testing.T) {
	host := &scriptedHost{state: withAddress("192.0.2.1")}
	notify := make(chan struct{}, 1)
	released := 0
	w, err := newNetworkWatch(notify, host.read, func() error { released++; return nil }, idleSweep)
	if err != nil {
		t.Fatal(err)
	}
	host.failEvery(errScriptedRead)
	notify <- struct{}{}
	// each failure leaves the watch waiting out a backoff of at least minRetryInterval, which Close must end at once
	waitFor(t, func() bool { return host.readCount() >= 3 })
	awaitClose(t, w.Close)
	select {
	case <-w.done:
	default:
		t.Error("the watch's goroutine still runs after Close returned")
	}
	if released != 1 {
		t.Errorf("Close released %d times", released)
	}
}

// the watch's health turns failing at a failed read, counts each failure after it without waking again or moving the time of the
// first, and clears once a read succeeds, which wakes once more
func TestNetworkWatchKeepsItsReadHealth(t *testing.T) {
	host := &scriptedHost{state: withAddress("192.0.2.1")}
	w, notify := startWatch(t, host, idleSweep)
	opened := w.Health()
	if opened.Failing() || opened.ReadAt.IsZero() {
		t.Fatalf("a watch that just read the host reports %+v", opened)
	}
	host.fail(errScriptedRead)
	host.fail(errScriptedRead)
	notify <- struct{}{}
	select {
	case <-w.HealthChanged():
	case <-time.After(quietWindow):
		t.Fatal("a failed read did not wake the health's follower")
	}
	failed := w.Health()
	if !failed.Failing() || failed.Failures != 1 || !errors.Is(failed.Err, errScriptedRead) || failed.FailingSince.IsZero() || failed.ReadAt != opened.ReadAt {
		t.Errorf("after a failed read the watch reports %+v", failed)
	}
	var again WatchHealth
	waitFor(t, func() bool { again = w.Health(); return again.Failures == 2 })
	if !again.FailingSince.Equal(failed.FailingSince) {
		t.Errorf("a second failure moved the streak's first failure from %v to %v", failed.FailingSince, again.FailingSince)
	}
	select {
	case <-w.HealthChanged():
		t.Error("a second failure woke the health's follower again")
	default:
	}
	select {
	case <-w.HealthChanged():
	case <-time.After(2*minRetryInterval + quietWindow):
		t.Fatal("a read that succeeded after failures did not wake the health's follower")
	}
	if health := w.Health(); health.Failing() || health.Err != nil || !health.FailingSince.IsZero() || !health.ReadAt.After(opened.ReadAt) {
		t.Errorf("after a read that succeeded the watch reports %+v", health)
	}
}

func TestNetworkWatchSnapshotKeepsReadTimeWithState(t *testing.T) {
	first := withAddress("192.0.2.1")
	second := withAddress("192.0.2.2")
	firstRead := time.Unix(1, 0)
	secondRead := time.Unix(2, 0)
	w := &NetworkWatch{current: first, health: WatchHealth{ReadAt: firstRead}}
	check := func(want NetworkState, readAt time.Time) {
		t.Helper()
		current, _, health := w.Snapshot()
		if !slices.Equal(current.IPv4.Addresses, want.IPv4.Addresses) || !health.ReadAt.Equal(readAt) {
			t.Errorf("state %v read at %v, want %v read at %v", current.IPv4.Addresses, health.ReadAt, want.IPv4.Addresses, readAt)
		}
	}
	check(first, firstRead)
	w.mu.Lock()
	w.current = second
	w.health = WatchHealth{ReadAt: secondRead}
	w.mu.Unlock()
	check(second, secondRead)
}

// a sweep of a host that holds still signals nothing, and one of a host that moved with no notification signals the move once
// a sweep that finds nothing moved records no change either
func TestNetworkWatchSweepsWithoutANotification(t *testing.T) {
	first, second := withAddress("192.0.2.1"), withAddress("192.0.2.2")
	host := &scriptedHost{state: first}
	w, _ := startWatch(t, host, testSweep)
	select {
	case change := <-w.Changes():
		t.Fatalf("a sweep of a host holding still signaled %+v", change.Families())
	case <-time.After(3 * testSweep):
	}
	if reads := host.readCount(); reads < 3 {
		t.Fatalf("the host was read %d times in three sweeps", reads)
	}
	if _, last := w.State(); !last.At.IsZero() {
		t.Fatalf("sweeps of a host holding still recorded a change at %v", last.At)
	}
	host.set(second)
	select {
	case change := <-w.Changes():
		if !slices.Equal(change.Before.IPv4.Addresses, first.IPv4.Addresses) || !slices.Equal(change.After.IPv4.Addresses, second.IPv4.Addresses) {
			t.Errorf("the sweep signaled %v to %v", change.Before.IPv4.Addresses, change.After.IPv4.Addresses)
		}
	case <-time.After(testSweep + quietWindow):
		t.Fatal("a host that moved with no notification signaled nothing within a sweep")
	}
	select {
	case change := <-w.Changes():
		t.Errorf("the move signaled again: %+v", change.Families())
	case <-time.After(2 * testSweep):
	}
}

// cappedWindow is how long a test counts the reads of a watch whose sweep is shorter than minRetryInterval
const cappedWindow = 6 * testSweep

// the backoff of a watch whose reads keep failing stops doubling at the sweep, so the host is read at least once a sweep, less one
// read for a slow machine
func TestNetworkWatchReadsAFailingHostEverySweep(t *testing.T) {
	host := &scriptedHost{state: withAddress("192.0.2.1")}
	w, notify := startWatch(t, host, testSweep)
	host.failEvery(errScriptedRead)
	notify <- struct{}{}
	waitFor(t, func() bool { return w.Health().Failing() })
	want := int(cappedWindow/testSweep) - 1
	for deadline := time.Now().Add(cappedWindow); w.Health().Failures < want && time.Now().Before(deadline); {
		time.Sleep(waitPoll)
	}
	if failures := w.Health().Failures; failures < want {
		t.Errorf("a host failing every read was read %d times in %v, want at least %d", failures, cappedWindow, want)
	}
}

// a watch closes once however often it is asked, and releases what the platform opened
func TestNetworkWatchClosesOnce(t *testing.T) {
	released := 0
	w, err := newNetworkWatch(make(chan struct{}), (&scriptedHost{}).read, func() error { released++; return nil }, idleSweep)
	if err != nil {
		t.Fatal(err)
	}
	_ = w.Close()
	_ = w.Close()
	if released != 1 {
		t.Errorf("two closes released %d times", released)
	}
}
