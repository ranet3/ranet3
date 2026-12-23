// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type pair struct {
	From, To netip.Addr
}

type load struct {
	Run                              uint32
	Packets, Seconds, Size, Segments int
	Overload                         bool
	Pairs                            []pair
}

func (l load) validate() error {
	if l.Seconds < 1 || l.Seconds > maxSeconds || l.Packets < 1 || l.Packets > maxRate*l.Seconds ||
		(l.Size != 64 && l.Size != 1400) || (l.Segments != 1 && l.Segments != maxSegments) ||
		len(l.Pairs) == 0 || len(l.Pairs) > maxPairs {
		return errors.New("invalid load")
	}
	for _, p := range l.Pairs {
		for _, a := range []netip.Addr{p.From, p.To} {
			if !a.Is6() || a.Is4In6() || a.IsUnspecified() || a.IsMulticast() {
				return errors.New("expected IPv6 unicast")
			}
		}
	}
	return nil
}

func (l load) offset(position uint64) time.Duration {
	hi, lo := bits.Mul64(position, uint64(l.Seconds)*uint64(time.Second))
	ns, _ := bits.Div64(hi, lo, uint64(l.Packets))
	return time.Duration(ns)
}

func share(total uint64, i int) uint64 {
	return (total + uint64(flows-1-i)) / flows
}

func option(conn *net.UDPConn, name, value int) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var failed error
	err = raw.Control(func(fd uintptr) {
		failed = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, name, value)
	})
	return errors.Join(err, failed)
}

type result struct {
	measurement
	InWindow uint64        `json:"sent_in_window"`
	Sent     [flows]uint64 `json:"sent"`
	Elapsed  time.Duration `json:"elapsed_ns"`
	MaxLag   time.Duration `json:"max_lag_ns"`
}

type schedule struct {
	overload bool
	last     time.Time
	lag      time.Duration
	inWindow uint64
}

func (s *schedule) admit(due, now, end time.Time, n uint64) bool {
	// At overload a worker falls behind any schedule. Its lag then counts from its last write, also where the window
	// ends before the next one.
	if s.overload && (s.last.After(due) || !now.Before(end)) {
		due = s.last
	}
	s.last = now
	s.lag = max(s.lag, now.Sub(due))
	if s.lag > maxLag || s.overload && !now.Before(end) {
		return false
	}
	if now.Before(end) {
		s.inWindow += n
	}
	return true
}

func (r *result) account(pacing []schedule) {
	for _, worker := range pacing {
		r.MaxLag = max(r.MaxLag, worker.lag)
		r.InWindow += worker.inWindow
	}
}

func (l load) pairIndex(seq uint64, flow int) int {
	return (int(seq)/l.Segments*flows + flow) % len(l.Pairs)
}

func cpu() (int64, error) {
	var r unix.Rusage
	err := unix.Getrusage(unix.RUSAGE_SELF, &r)
	return r.Utime.Nano() + r.Stime.Nano(), err
}

// senderCPUs gives each worker a CPU of its own, since two that spin on one CPU take turns of a scheduler tick or more
func senderCPUs(workers int) ([]int, error) {
	var allowed unix.CPUSet
	if err := unix.SchedGetaffinity(0, &allowed); err != nil {
		return nil, err
	}
	if n := allowed.Count(); n < workers {
		return nil, fmt.Errorf("%d sender threads need a CPU each, %d available", workers, n)
	}
	var cpus []int
	for cpu := 0; len(cpus) < workers; cpu++ {
		if allowed.IsSet(cpu) {
			cpus = append(cpus, cpu)
		}
	}
	return cpus, nil
}

func (l load) send(in *json.Decoder, out *json.Encoder) error {
	workers := min(flows, runtime.GOMAXPROCS(0))
	cpus, err := senderCPUs(workers)
	if err != nil {
		return err
	}
	payload := l.Size - 48
	var all []*net.UDPConn
	var sockets [flows][]*net.UDPConn
	for i := range flows {
		for _, p := range l.Pairs {
			local := net.UDPAddrFromAddrPort(netip.AddrPortFrom(p.From, uint16(firstPort+flows+i)))
			remote := net.UDPAddrFromAddrPort(netip.AddrPortFrom(p.To, uint16(firstPort+i)))
			conn, err := net.DialUDP("udp6", local, remote)
			if err != nil {
				return err
			}
			defer conn.Close()
			if err := conn.SetWriteBuffer(bufferSize); err != nil {
				return err
			}
			if l.Segments > 1 {
				if err := option(conn, unix.UDP_SEGMENT, payload); err != nil {
					return err
				}
			}
			sockets[i] = append(sockets[i], conn)
			all = append(all, conn)
		}
	}
	var r result
	start, err := r.begin(in, out, all)
	if err != nil {
		return err
	}
	var group sync.WaitGroup
	var failures [flows]error
	length := time.Duration(l.Seconds) * time.Second
	end := start.Add(length)
	var pacing [flows]schedule
	for w := range workers {
		pacing[w] = schedule{overload: l.Overload, last: start}
		group.Go(func() {
			// never unlocked, so the bound thread ends with the worker
			runtime.LockOSThread()
			var own unix.CPUSet
			own.Set(cpus[w])
			if err := unix.SchedSetaffinity(0, &own); err != nil {
				failures[w] = err
				return
			}
			buf := make([]byte, payload*l.Segments)
			for k := w; k < l.Packets; k += flows * l.Segments {
				for i := w; i < flows; i += workers {
					seq := r.Sent[i]
					left := share(uint64(l.Packets), i) - seq
					if left == 0 {
						continue
					}
					n := min(left, uint64(l.Segments))
					width := min(uint64(flows*l.Segments), uint64(l.Packets)-seq*flows)
					position := seq*flows + width*uint64(i)/flows
					due := start.Add(l.offset(position))
					for wait := time.Until(due); wait > 0; wait = time.Until(due) {
						if wait > spin {
							time.Sleep(wait - spin)
						}
					}
					for j := range int(n) {
						header(buf[j*payload:], l.Run, uint32(i), seq+uint64(j))
					}
					conn := sockets[i][l.pairIndex(seq, i)]
					if !pacing[w].admit(due, time.Now(), end, n) {
						return
					}
					if _, err := conn.Write(buf[:int(n)*payload]); err != nil {
						failures[i] = err
						return
					}
					r.Sent[i] += n
				}
			}
		})
	}
	group.Wait()
	r.Elapsed = max(length, time.Since(start))
	r.account(pacing[:workers])
	time.Sleep(time.Until(end))
	if err := errors.Join(failures[:]...); err != nil {
		return err
	}
	if err := r.finish(all); err != nil {
		return err
	}
	return out.Encode(r)
}

type arrivals struct {
	measurement
	Flows [flows]counts `json:"flows"`
}

func (l load) receive(in *json.Decoder, out *json.Encoder) error {
	var sockets [flows]*net.UDPConn
	var counters [flows]*counter
	var failures [flows]error
	var r arrivals
	var group sync.WaitGroup
	payload := l.Size - 48
	for i := range flows {
		conn, err := net.ListenUDP("udp6", &net.UDPAddr{Port: firstPort + i})
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := conn.SetReadBuffer(bufferSize); err != nil {
			return err
		}
		sockets[i] = conn
		c := newCounter(l.Run, uint32(i), share(uint64(l.Packets), i))
		counters[i] = c
	}
	start, err := r.begin(in, out, sockets[:])
	if err != nil {
		return err
	}
	end := start.Add(time.Duration(l.Seconds) * time.Second)
	for i, conn := range sockets {
		if err := conn.SetReadDeadline(end.Add(drain)); err != nil {
			return err
		}
		c := counters[i]
		c.last = start
		group.Go(func() {
			buf := make([]byte, payload+1)
			for {
				n, from, err := conn.ReadFromUDPAddrPort(buf)
				if err != nil {
					if !errors.Is(err, os.ErrDeadlineExceeded) {
						failures[i] = err
					}
					return
				}
				if n < headerSize || n != payload && binary.BigEndian.Uint32(buf) == l.Run {
					failures[i] = errors.New("unexpected datagram length")
					return
				}
				previous := c.Unique
				c.record(buf, end, time.Now())
				if c.Unique > previous {
					index := l.pairIndex(binary.BigEndian.Uint64(buf[8:]), i)
					if len(l.Pairs) > 1 && from.Addr() != l.Pairs[index].From {
						failures[i] = errors.New("unexpected pair")
						return
					}
					c.Pairs |= 1 << index
				}
			}
		})
	}
	group.Wait()
	if err := errors.Join(failures[:]...); err != nil {
		return err
	}
	if err := r.finish(sockets[:]); err != nil {
		return err
	}
	var sent []uint64
	if err := in.Decode(&sent); err != nil {
		return err
	}
	if len(sent) != flows {
		return errors.New("missing flow counts")
	}
	for i, c := range counters {
		r.Flows[i], err = c.finish(sent[i], end)
		if err != nil {
			return err
		}
	}
	return out.Encode(r)
}

func run() error {
	in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	var l load
	if err := in.Decode(&l); err != nil {
		return err
	}
	if err := l.validate(); err != nil {
		return err
	}
	switch os.Args[1] {
	case "send":
		return l.send(in, out)
	case "receive":
		return l.receive(in, out)
	}
	return errors.New("expected send or receive")
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "expected send or receive")
		os.Exit(2)
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
