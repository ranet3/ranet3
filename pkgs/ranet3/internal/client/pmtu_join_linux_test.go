// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/events"
	"ranet3.com/pkgs/ranet3/internal/netstack"
)

// joinRig is a path driver whose mux sends to far, a socket on loopback that takes a message of several datagrams whole
func joinRig(t *testing.T) (*pathDriver, *net.UDPConn) {
	t.Helper()
	far, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = far.Close() })
	raw, err := far.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var optionErr error
	if err := raw.Control(func(fd uintptr) { optionErr = unix.SetsockoptInt(int(fd), unix.SOL_UDP, unix.UDP_GRO, 1) }); err != nil || optionErr != nil {
		t.Fatal(err, optionErr)
	}
	mux, err := loopbackHub(t).NewMux(net.IPv4(127, 0, 0, 1), far.LocalAddr().(*net.UDPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mux.Close() })
	return newPathDriver(mux, nil, events.New(), &probeTotals{}, driverProbeTimeout, confirmInterval), far
}

// arrived is the sizes of the messages far holds by now
// loopback mostly delivers a message before its send returns, but may leave it to the softirq thread of a busy cpu, so a message can arrive later and never earlier
func arrived(far *net.UDPConn) (sizes []int) {
	raw, err := far.SyscallConn()
	if err != nil {
		return nil
	}
	buf := make([]byte, 1<<16)
	_ = raw.Read(func(fd uintptr) bool {
		for {
			n, _, err := unix.Recvfrom(int(fd), buf, unix.MSG_DONTWAIT)
			if err != nil {
				return true
			}
			sizes = append(sizes, n)
		}
	})
	return sizes
}

// sum is the bytes of messages of sizes
func sum(sizes []int) (total int) {
	for _, size := range sizes {
		total += size
	}
	return total
}

// the transmit tells the mux whether a batch may share messages over its reads, as the sender's turn has it, and before the batch goes, so no more batches have arrived than it was told of
// each packet here is reserved as the one before it was sent, so all go in one wake, which lasts into the third turn
func TestTransmitTellsTheMuxTheSendersTurn(t *testing.T) {
	d, far := joinRig(t)
	var told []bool
	gone, late := 0, 0
	d.join = func(on bool) {
		if gone += len(arrived(far)); gone > len(told) {
			late++
		}
		told = append(told, on)
	}
	d.peer = netstack.NewPeer("example/bravo-1:0@0", func(int) (netstack.BatchSealer, error) {
		return func(raw [][]byte, _ []byte, out [][]byte) ([][]byte, error) { return append(out[:0], raw...), nil }, nil
	}, d.transmit, nil)
	done := make(chan struct{})
	var send func(left int)
	send = func(left int) {
		place, err := d.peer.ReserveRawOrDrop(make([]byte, 64), 41)
		if err != nil {
			t.Errorf("no place with %d packets left: %v", left, err)
			close(done)
			return
		}
		place.OnResult(func(error) {
			if left == 1 {
				close(done)
				return
			}
			send(left - 1)
		})
		_ = place.Send()
	}
	send(600)
	select {
	case <-done:
	case <-time.After(convergeBudget):
		t.Error("the wake's packets did not all go")
	}
	d.peer.Close()
	if got := slices.Compact(told); !slices.Equal(got, []bool{true, false, true}) {
		t.Errorf("the mux was told to join %v in turn over the wake, want it told to join, not to and to again", got)
	}
	if late != 0 {
		t.Errorf("%d of %d times the mux was told once more batches had arrived than it was told of, want it told ahead of each", late, len(told))
	}
}

// what a driver tells the mux reaches the mux's own sends
// each batch's datagrams are awaited whole before their messages are counted, as loopback may deliver them late
func TestDriverTellsItsOwnMuxWhetherToJoin(t *testing.T) {
	const size, count = 100, 8
	d, far := joinRig(t)
	for _, turn := range []struct {
		join bool
		want []int
	}{{true, []int{count * size}}, {false, slices.Repeat([]int{size}, count)}, {true, []int{count * size}}} {
		packets := make([][]byte, count)
		for i := range packets {
			packets[i] = make([]byte, size)
		}
		d.join(turn.join)
		if err := d.mux.SendESPBatch(packets); err != nil {
			t.Fatal(err)
		}
		var got []int
		for deadline := time.Now().Add(convergeBudget); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			if got = append(got, arrived(far)...); sum(got) >= count*size {
				break
			}
		}
		if !slices.Equal(got, turn.want) {
			t.Errorf("%d datagrams of %d bytes apart in memory arrived as messages of %v bytes with join %v, want %v", count, size, got, turn.join, turn.want)
		}
	}
}
