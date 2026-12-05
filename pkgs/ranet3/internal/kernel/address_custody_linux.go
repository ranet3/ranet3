// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package kernel

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"golang.org/x/sys/unix"

	"ranet3.com/pkgs/ranet3/internal/netlink"
)

// addrWatch is a subscription to the kernel's address notifications, which watches an address of ours from just before its
// creation until its delete
type addrWatch interface {
	// read returns every notification queued since the last read and waits for none, and fails where the kernel dropped any for want
	// of room, ENOBUFS
	read() ([]netlink.Message, error)
	Close() error
}

// addrSocket is the running kernel's addrWatch, a nonblocking rtnetlink socket in the IPv4 and IPv6 address groups
type addrSocket struct{ fd int }

func openAddrSocket() (addrWatch, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("kernel: open an address notification socket: %w", err)
	}
	groups := uint32(unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: groups}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("kernel: join the address notification groups: %w", err)
	}
	return &addrSocket{fd: fd}, nil
}

func (s *addrSocket) read() ([]netlink.Message, error) {
	return readAddrNotifications(func(buf []byte) (int, error) {
		n, _, err := unix.Recvfrom(s.fd, buf, 0)
		return n, err
	})
}

// readAddrNotifications reads datagrams with recv until it would block, and parses each into the messages it holds
func readAddrNotifications(recv func([]byte) (int, error)) ([]netlink.Message, error) {
	var out []netlink.Message
	buf := make([]byte, addrWatchReadSize)
	for {
		n, err := recv(buf)
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case errors.Is(err, unix.EAGAIN):
			return out, nil
		case err != nil:
			return out, err
		}
		// each message's data points into what it was parsed from, which the next read writes over
		messages, err := netlink.ParseMessages(slices.Clone(buf[:n]))
		if err != nil {
			return out, err
		}
		out = append(out, messages...)
	}
}

func (s *addrSocket) Close() error { return unix.Close(s.fd) }

// addrCustody is the evidence that the entry at an address is the one AddAddr made: the subscription joined before the request,
// and for IPv4 the creation stamp the kernel echoed to that request under seq and pid
type addrCustody struct {
	stamp    uint32
	seq, pid uint32
	watch    addrWatch
	// touched is set once a read found a notification that ends the claim, or failed
	touched bool
}

// observe reads the custody's subscription and marks the entry touched where a notification naming prefix on p's tun ends the
// claim, or the read fails, a dropped notification among the causes, whose error it returns
func (c *addrCustody) observe(p *netlinkPlatform, prefix netip.Prefix) error {
	if c.touched {
		return nil
	}
	messages, err := c.watch.read()
	for _, message := range messages {
		if message.Kind != unix.RTM_NEWADDR && message.Kind != unix.RTM_DELADDR {
			continue
		}
		decoded := message
		decoded.Kind = unix.RTM_NEWADDR
		if got, ok := p.decodeAddr(decoded); !ok || got != prefix {
			continue
		}
		switch {
		case message.Kind == unix.RTM_DELADDR:
			// the entry is gone, and whatever holds the prefix since is another's
			c.touched = true
		case prefix.Addr().Is6():
			// the end of the entry's own DAD, or another writer's change to it, which leaves it the entry the request made
		case message.Seq != c.seq || message.Pid != c.pid:
			// IPv4 posts nothing of its own past the creation, so this is another writer's change
			c.touched = true
		}
	}
	if err != nil {
		c.touched = true
	}
	return err
}
