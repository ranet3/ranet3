// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type measurement struct {
	Procs  int    `json:"gomaxprocs"`
	Start  int64  `json:"start_ns"`
	Before uint64 `json:"socket_before"`
	After  uint64 `json:"socket_after"`
	CPU    int64  `json:"cpu_ns"`
	Digest string `json:"sha256"`
}

func socketDrops(sockets []*net.UDPConn) (uint64, error) {
	inodes := make(map[string]bool, len(sockets))
	for _, conn := range sockets {
		raw, err := conn.SyscallConn()
		if err != nil {
			return 0, err
		}
		var stat unix.Stat_t
		var failed error
		err = raw.Control(func(fd uintptr) { failed = unix.Fstat(int(fd), &stat) })
		if err := errors.Join(err, failed); err != nil {
			return 0, err
		}
		inodes[strconv.FormatUint(stat.Ino, 10)] = true
	}
	data, err := os.ReadFile("/proc/self/net/udp6")
	if err != nil {
		return 0, err
	}
	var drops uint64
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) < 13 || !inodes[fields[9]] {
			continue
		}
		n, err := strconv.ParseUint(fields[len(fields)-1], 10, 64)
		if err != nil {
			return 0, err
		}
		drops += n
		delete(inodes, fields[9])
	}
	if len(inodes) != 0 {
		return 0, errors.New("missing UDP socket counters")
	}
	return drops, nil
}

func (m *measurement) begin(in *json.Decoder, out *json.Encoder, sockets []*net.UDPConn) (time.Time, error) {
	m.Procs = runtime.GOMAXPROCS(0)
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		return time.Time{}, err
	}
	defer file.Close()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return time.Time{}, err
	}
	m.Digest = fmt.Sprintf("%x", h.Sum(nil))
	if m.Before, err = socketDrops(sockets); err != nil {
		return time.Time{}, err
	}
	if err := out.Encode(m.Digest); err != nil {
		return time.Time{}, err
	}
	if err := in.Decode(&m.Start); err != nil {
		return time.Time{}, err
	}
	// Convert the shared wall clock start once. Use monotonic time through the drain.
	now := time.Now()
	start := now.Add(time.Duration(m.Start - now.UnixNano()))
	if !start.After(now) {
		return time.Time{}, errors.New("missed start of measurement")
	}
	m.CPU, err = cpu()
	return start, err
}

func (m *measurement) finish(sockets []*net.UDPConn) error {
	after, err := cpu()
	if err != nil {
		return err
	}
	m.CPU = after - m.CPU
	m.After, err = socketDrops(sockets)
	return err
}
