// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"errors"
	"net/netip"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/netstack"
	"ranet3.com/pkgs/ranet3/srv6"
)

type restoreTun struct {
	routeTun
	size        int
	unavailable bool
	reads       int
	writes      []int
	seen        []*srv6.SteerTable
	set         func(int) error
	read        func()
}

func (d *restoreTun) MTU() (int, error) {
	d.reads++
	if d.read != nil {
		d.read()
	}
	if d.unavailable {
		return 0, errors.New("tun mtu unavailable")
	}
	return d.size, nil
}

func restoreClient(t *testing.T, prior *srv6.SteerTable, size int) (*Client, *restoreTun) {
	t.Helper()
	dev := &restoreTun{size: size}
	var mesh *netstack.Mesh
	mesh = netstack.NewOnDeviceWithMTU(dev, func(_ string, mtu int) error {
		dev.writes = append(dev.writes, mtu)
		dev.seen = append(dev.seen, mesh.Steering())
		if dev.set != nil {
			return dev.set(mtu)
		}
		dev.size = mtu
		dev.unavailable = false
		return nil
	})
	t.Cleanup(func() { mesh.Close() })
	mesh.SetSteering(prior)
	return &Client{Mesh: mesh}, dev
}

func restorePath(t *testing.T, count int) *srv6.SteerTable {
	t.Helper()
	path := []netip.Addr{prepareExitMatrixAddr(2), prepareExitMatrixAddr(3), prepareExitMatrixAddr(4)}
	if count < 1 || count > len(path) {
		t.Fatalf("invalid exit path length %d", count)
	}
	var base *srv6.SteerTable
	table, err := base.WithDefault(prepareExitMatrixAddr(1), path[:count])
	if err != nil {
		t.Fatal(err)
	}
	return table
}
