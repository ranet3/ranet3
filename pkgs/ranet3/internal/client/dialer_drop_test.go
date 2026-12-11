// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

package client

import (
	"sync"
	"testing"
	"time"

	"ranet3.com/pkgs/ranet3/ike"
)

// droppingMesh runs alpha dialing bravo, which answers and never dials, until each end holds the one session
// and writes alpha's config without dial.to, so a reload from it stops the dialer while bravo stays in the trust document
func droppingMesh(t *testing.T, closeAt func(*ike.Session)) (alpha, bravo *loopbackNode) {
	t.Helper()
	alpha, bravo = newLoopbackMesh(t)
	quiet := *bravo.cfg
	quiet.Dial.To = nil
	setServingConfig(bravo.client, &quiet)
	if closeAt != nil {
		alpha.client.sessions.close = closeAt
	}
	run(t, alpha, bravo)
	waitFor(t, convergeBudget, "both ends established", func() bool {
		return len(alpha.client.sessions.paths()) == 1 && len(bravo.client.sessions.paths()) == 1
	})
	next := *alpha.cfg
	next.Dial.To = nil
	writeConfig(t, alpha.configPath, &next)
	return alpha, bravo
}

// a reload whose config no longer dials bravo stops alpha's dialer, and the session it served closes with a Delete bravo hears
// RFC 7296 section 2.4: "In this case, an IKE endpoint SHOULD send a Delete payload indicating that it has closed the IKE SA unless the other endpoint is no longer responding."
// without it bravo holds the session until its own liveness check gives up, 72 to 82 seconds later
func TestReloadDroppingADialerDeletesItsSession(t *testing.T) {
	alpha, bravo := droppingMesh(t, nil)
	reloaded := make(chan error, 1)
	go func() { reloaded <- alpha.client.ReloadFrom(alpha.configPath) }()
	select {
	case err := <-reloaded:
		if err != nil {
			t.Fatalf("the reload without dial.to was refused: %v", err)
		}
	case <-time.After(convergeBudget):
		t.Fatal("the reload did not return once the session of the dialer it stopped had closed")
	}
	if paths := dialerPaths(alpha.client); len(paths) != 0 {
		t.Fatalf("the reload left the dialers %v, so this proves nothing", paths)
	}
	waitFor(t, convergeBudget, "bravo to hear the Delete of alpha's session", recordedWith(bravo, "ike.session.ended", "the peer deleted the IKE SA"))
}

// a reload that stops a dialer returns only once the close of its session has returned, so nothing of that close outlives the dialer
// the close here ends the session's mux first and then holds, as closeSession releases the ESP SPIs after the mux
func TestReloadDroppingADialerWaitsForItsSessionsClose(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	var enter, free sync.Once
	defer free.Do(func() { close(release) })
	alpha, _ := droppingMesh(t, func(sess *ike.Session) {
		_ = sess.Mux().Close()
		enter.Do(func() { close(entered) })
		<-release
		closeSession(sess)
	})
	reloaded := make(chan error, 1)
	go func() { reloaded <- alpha.client.ReloadFrom(alpha.configPath) }()
	select {
	case <-entered:
	case <-time.After(convergeBudget):
		t.Fatal("the reload closed no session of the dialer it stopped")
	}
	select {
	case err := <-reloaded:
		t.Fatalf("the reload returned while the close of its stopped dialer's session was still running: %v", err)
	case <-time.After(sweepHeld):
	}
	free.Do(func() { close(release) })
	select {
	case err := <-reloaded:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(convergeBudget):
		t.Fatal("the reload did not return once the close had")
	}
}
