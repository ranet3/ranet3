// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"net/netip"
	"reflect"
	"slices"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/internal/kernel"
	"ranet3.com/pkgs/ranet3/schema"
)

func TestCompareExitSourcedInputs(t *testing.T) {
	prefix := func(last byte) schema.Prefix {
		return schema.Prefix{Prefix: netip.PrefixFrom(prepareExitMatrixAddr(last), 128)}
	}

	// Qualified nondefault routes exercise the comparison independently of file validation.
	base := func() *config.Config {
		c := prepareExitMatrixConfig(&exitchoice.File{})
		c.Cap.Table.ID = 1000
		c.Cap.Table.Sourced = &kernel.Sourced{To: []schema.Prefix{prefix(2)}}
		c.Cap.Route = &babel.Routes{Announce: []schema.Announce{
			{Prefix: prefix(7)},
			{Prefix: prefix(3), From: prefix(4)},
		}}
		return c
	}

	for _, tc := range []struct {
		name           string
		edit           func(*config.Config)
		sourced, table bool
	}{
		{"default reconcile interval", func(c *config.Config) {
			c.Cap.Table.Reconcile = schema.Duration(kernel.DefaultReconcileInterval)
		}, true, true},
		{"longer reconcile interval", func(c *config.Config) {
			c.Cap.Table.Reconcile = schema.Duration(2 * kernel.DefaultReconcileInterval)
		}, false, false},
		{"derived sourced ID", func(c *config.Config) {
			c.Cap.Table.Sourced.ID = c.Cap.Table.ID + 1
		}, true, true},
		{"different sourced ID", func(c *config.Config) {
			c.Cap.Table.Sourced.ID = c.Cap.Table.ID + 2
		}, false, false},
		{"address order", func(c *config.Config) {
			slices.Reverse(c.Cap.Table.Addresses)
		}, true, true},
		{"announcement order", func(c *config.Config) {
			slices.Reverse(c.Cap.Route.Announce)
		}, true, true},
		{"unassigned own prefix", func(c *config.Config) {
			c.Cap.Route.Announce[0].Prefix = prefix(6)
		}, false, true},
		{"ownership only", func(c *config.Config) {
			c.Cap.Route.Announce[0].From = prefix(5)
		}, false, true},
		{"qualified destination", func(c *config.Config) {
			c.Cap.Route.Announce[1].Prefix = prefix(6)
		}, false, true},
		{"qualified source", func(c *config.Config) {
			c.Cap.Route.Announce[1].From = prefix(5)
		}, true, true},
		{"exit default only", func(c *config.Config) {
			c.Cap.Exit.Default = new("auto")
		}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			edited := func() *config.Config {
				c := base()
				tc.edit(c)
				return c
			}
			check := func(before, after func() *config.Config) {
				t.Helper()
				old, next := before(), after()
				if got := sameSourcedInputs(old, next); got != tc.sourced {
					t.Errorf("sameSourcedInputs() = %t, want %t", got, tc.sourced)
				}
				if !reflect.DeepEqual(old, before()) || !reflect.DeepEqual(next, after()) {
					t.Fatal("sameSourcedInputs changed a configuration")
				}
				if got := sameTable(old, next); got != tc.table {
					t.Errorf("sameTable() = %t, want %t", got, tc.table)
				}
			}
			check(base, edited)
			check(edited, base)
		})
	}
}
