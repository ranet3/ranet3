// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !linux || android

package client

import (
	"runtime"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/internal/babel"
	"ranet3.com/pkgs/ranet3/internal/config"
)

// a cap.route announcement that counts as a default is refused at the start and at a reload, naming the prefix, the platform and what this build carries,
// and a refused reload keeps the announcements in force
func TestCountedAnnouncementIsRefusedHereAtTheStartAndAtReload(t *testing.T) {
	cfg, privateKey, document := runtimeFixture(t)
	cfg.Cap.Route = &babel.Routes{Announce: announce("::/0")}
	dir := signedRuntimeFixture(t, cfg, privateKey, document)
	result, err := LoadTrust(cfg, dir, nil, nil, nil)
	reason := result.Failure
	if err != nil {
		reason = err.Error()
	}
	for _, want := range []string{"cap.route announces ::/0", runtime.GOOS, carriedText(carriesEgress)} {
		if result.Applies || !strings.Contains(reason, want) {
			t.Errorf("the start refused announcing ::/0 with %+v, %v, which does not name %q", result, err, want)
		}
	}

	c, path, _, _ := reloadOf(t, func(*config.Config) {})
	before := c.config().Cap.Route
	next := *c.config()
	next.Cap.Route = &babel.Routes{Announce: announce("fd00::/8")}
	writeConfig(t, path, &next)
	err = c.ReloadFrom(path)
	for _, want := range []string{"cap.route announces fd00::/8", runtime.GOOS, carriedText(carriesEgress)} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("a reload announcing fd00::/8 was refused with %v, which does not name %q", err, want)
		}
	}
	if c.config().Cap.Route != before {
		t.Errorf("a refused reload put cap.route %+v in force", c.config().Cap.Route)
	}
}
