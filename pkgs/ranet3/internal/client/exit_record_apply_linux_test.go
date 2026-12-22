// SPDX-FileCopyrightText: 2026 Yifei Sun
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux && !android

package client

import (
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"ranet3.com/pkgs/ranet3/control"
	"ranet3.com/pkgs/ranet3/internal/config"
	"ranet3.com/pkgs/ranet3/internal/exitchoice"
	"ranet3.com/pkgs/ranet3/schema"
)

const recordApplyKept = "config: the reload is applied, but the saved exit choice did not end: exit choice not removed: exit record is not a regular file"

func recordApplyBlock(cfg *config.Config) {
	near, far := schema.MustAddr("3fff:b:0:306::3"), schema.MustAddr("3fff:b:0:206::1")
	cfg.Cap.Exit = &exitchoice.File{
		Paths:   map[string][]schema.Addr{"near": {near}, "far": {near, far}},
		Default: new("near"),
	}
}

func recordApplyOff(cfg *config.Config) { cfg.Cap.Exit = nil }

func recordApplyReload(t *testing.T) (*Client, func(func(*config.Config)) error, *exitLeafRecorder) {
	t.Helper()
	c, path, recorder, _ := exitLeafReload(t, func(old *config.Config) {
		exitLeafStart(old)
		old.Cap.Table.Addresses = []schema.Prefix{schema.MustPrefix("192.0.2.2/24"), schema.MustPrefix("3fff::2/20")}
		recordApplyBlock(old)
	})
	segmentsOf(t, c)
	c.SetConfigPath(path)
	return c, func(change func(*config.Config)) error {
		t.Helper()
		next := *c.config()
		if change != nil {
			change(&next)
		}
		writeConfig(t, path, &next)
		_, err := c.Reload(context.Background())
		return err
	}, recorder
}

// recordApplyStuck leaves a directory in place of the record, which End refuses to remove.
func recordApplyStuck(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "exit"), 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestReloadRemovingCapExitEndsTheSavedChoice(t *testing.T) {
	c, reload, _ := recordApplyReload(t)
	c.record = reloadRecordSave(t, &exitchoice.Choice{Kind: "path", Name: "far"})
	dir := c.record.dir
	selects := func(state, name string) {
		t.Helper()
		if got := c.requested.resolution; got.State != state || got.Name != name {
			t.Fatalf("the node selects %s %q, want %s %q", got.State, got.Name, state, name)
		}
	}

	if err := reload(nil); err != nil {
		t.Fatal(err)
	}
	selects("path", "far")
	if saved, _, err := exitchoice.Load(dir); err != nil || saved == nil {
		t.Fatalf("a reload that keeps cap.exit left the record %v, %v", saved, err)
	}

	if err := reload(recordApplyOff); err != nil {
		t.Fatalf("a reload removing cap.exit: %v", err)
	}
	selects("off", "")
	if saved, _, err := exitchoice.Load(dir); err != nil || saved != nil {
		t.Errorf("a reload removing cap.exit left the record %v, %v", saved, err)
	}
	if want := (exitRecord{dir: dir}); !reflect.DeepEqual(c.record, want) {
		t.Errorf("a reload removing cap.exit keeps %+v, want %+v", c.record, want)
	}
	if attrs := lastReload(t, c.events); attrs["applied"] != "cap.exit" || attrs["state"] != "" || attrs["err"] != "" {
		t.Errorf("the reload was recorded as %v, want cap.exit applied alone", attrs)
	}

	for range 2 {
		if err := reload(recordApplyBlock); err != nil {
			t.Fatal(err)
		}
		selects("path", "near")
	}
}

func TestReloadRemovingCapExitIsAppliedWhereTheChoiceDoesNotEnd(t *testing.T) {
	c, reload, _ := recordApplyReload(t)
	dir := recordApplyStuck(t)
	c.record = exitRecord{dir: dir}
	for _, applied := range []string{"cap.exit", ""} {
		err := reload(recordApplyOff)
		if err == nil || err.Error() != recordApplyKept {
			t.Fatalf("the reload answered %v, want %q", err, recordApplyKept)
		}
		if c.config().Cap.Exit != nil || c.requested.resolution.State != "off" {
			t.Fatal("the reload did not apply the file without cap.exit")
		}
		attrs := lastReload(t, c.events)
		if attrs["applied"] != applied || attrs["state"] != control.ReloadApplied || attrs["err"] != recordApplyKept || attrs["stage"] != "" {
			t.Errorf("the reload was recorded as %v, want state applied with the error and %q applied", attrs, applied)
		}
		if status := c.Status().Reload; status != nil {
			t.Errorf("the status shows a reload that ended within its wait as %+v", status)
		}
	}

	if err := os.Remove(filepath.Join(dir, "exit")); err != nil {
		t.Fatal(err)
	}
	if err := reload(nil); err != nil {
		t.Fatalf("the choice could end, and the reload answered %v", err)
	}
	want := map[string]string{"path": *c.configPath.Load()}
	if attrs := lastReload(t, c.events); !maps.Equal(attrs, want) {
		t.Errorf("the reload that ended the choice was recorded as %v, want %v", attrs, want)
	}
}

func TestRefusedReloadRemovingCapExitKeepsTheSavedChoice(t *testing.T) {
	c, reload, recorder := recordApplyReload(t)
	record := reloadRecordSave(t, &exitchoice.Choice{Kind: "path", Name: "far"})
	c.record = record
	if err := reload(nil); err != nil {
		t.Fatal(err)
	}
	recorder.refusal = errors.New("refused")
	if err := reload(recordApplyOff); !errors.Is(err, recorder.refusal) {
		t.Fatalf("the reload answered %v, want %v", err, recorder.refusal)
	}
	saved, _, err := exitchoice.Load(record.dir)
	if err != nil || !reflect.DeepEqual(saved, record.saved) || !reflect.DeepEqual(c.record, record) {
		t.Errorf("a refused reload left the record %v, %v and keeps %+v", saved, err, c.record)
	}
}

func TestPendingReloadIsAppliedWhereTheChoiceDoesNotEnd(t *testing.T) {
	held := pendingReloadOf(t, func(c *Client, _ *reconcilerStandIn, _ *config.Config) {
		c.record = exitRecord{dir: recordApplyStuck(t), outcome: "not removed"}
	})
	answerReload(t, held.c, held.answer, nil)
	attrs, pending := nextReload(t, held.c, held.following)
	if pending || !strings.Contains(attrs["applied"], "cap.table") || attrs["state"] != control.ReloadApplied ||
		attrs["err"] != recordApplyKept || attrs["stage"] != "" {
		t.Errorf("the confirmed reload was recorded as %v with a reload pending %t, want applied with the error", attrs, pending)
	}
	status := held.c.Status().Reload
	if status == nil || status.State != control.ReloadApplied || status.At.IsZero() || status.Error != recordApplyKept {
		t.Errorf("the status shows the confirmed reload as %+v, want applied with the error", status)
	}
	if held.c.config() == held.old {
		t.Error("the confirmed reload did not store its configuration")
	}
}
